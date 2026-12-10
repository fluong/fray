package client

import (
	"strings"
)

// API Gateway (REST v1 / HTTP·WebSocket v2) and Lambda function URL internet
// entries. Mirrors the ALB path: inferred public_client → edge flow → network
// boundary, plus entry → backend integration flows.
//
// Outbound HTTP/HTTP_PROXY integrations to the internet emit flows to a shared
// inferred external_http_endpoint peer (B-07).

const (
	externalHTTPSignalType = "external_egress"
	externalHTTPSignalName = "http"
)

//
// REST API resource policies (inline or aws_api_gateway_rest_api_policy) set
// resource_policy_* attributes and gate the public_client edge on world exposure.

func awsAPIGatewayElement(r planResource) *Element {
	name, _ := r.values["name"].(string)
	attrs := map[string]any{"public": true}
	el := &Element{
		Name: DisplayName(r.address, name, "api_gateway"), Type: "process", Kind: "api_gateway", Provider: "aws",
		Provenance: "iac",
		Evidence:   Evidence{Addresses: []string{r.address}},
		Attributes: attrs,
	}
	if r.typ == "aws_api_gateway_rest_api" {
		el.ProviderSubtype = "rest_api"
	}
	return el
}

func awsLambdaFunctionElement(r planResource) *Element {
	name, _ := r.values["function_name"].(string)
	return &Element{
		Name: DisplayName(r.address, name, "serverless_function"), Type: "process", Kind: "serverless_function", Provider: "aws",
		Provenance: "iac",
		Evidence:   Evidence{Addresses: []string{r.address}},
	}
}

// awsAPIEntries appends public_client edge flows and backend flows for REST,
// HTTP/WebSocket APIs, and Lambda function URLs. public may be nil; a new
// inferred public_client is created on first entry.
func awsAPIEntries(
	resources []planResource,
	idx configIndex,
	byAddr map[string]*Element,
	public **Element,
	extra *[]*Element,
	addInside func(*Element),
) (flows []*Flow, warnings []string) {
	ensurePublic := func() *Element {
		if *public != nil {
			return *public
		}
		el := &Element{
			Name: "Public client", Type: "external_entity", Kind: "public_client",
			Provenance: "inferred",
			Evidence:   Evidence{Signals: []Signal{{Type: "network_ingress", Name: "0.0.0.0/0"}}},
		}
		*extra = append(*extra, el)
		*public = el
		return el
	}
	ensureLambda := func(fn planResource) *Element {
		if el := byAddr[fn.address]; el != nil {
			return el
		}
		el := awsLambdaFunctionElement(fn)
		*extra = append(*extra, el)
		byAddr[fn.address] = el
		return el
	}

	for _, api := range resources {
		if api.typ != "aws_api_gateway_rest_api" {
			continue
		}
		if !restAPIInternetEntry(api, resources, idx, byAddr) {
			continue
		}
		apiEl := byAddr[api.address]
		if apiEl == nil {
			continue
		}
		pub := ensurePublic()
		flow := &Flow{
			From: pub.canonicalKey(), To: apiEl.canonicalKey(),
			DataClass: "unknown", Transport: "tls",
		}
		if scope, cause, ok := restAPIEdgeAuth(api, resources, idx); ok {
			flow.AuthzScope = scope
			flow.AuthzGrants = normalizeAuthzGrants(scope)
			if cause != "" {
				flow.Causes = map[string]string{"authz_scope": cause}
			}
		}
		flows = append(flows, flow)
		addInside(apiEl)
		for _, f := range restAPIBackendFlows(api, apiEl, resources, idx, ensureLambda, &warnings) {
			flows = append(flows, f)
			if to := byAddrElement(byAddr, f.To); to != nil {
				addInside(to)
			}
		}
	}

	for _, api := range resources {
		if api.typ != "aws_apigatewayv2_api" {
			continue
		}
		if !httpAPIInternetEntry(api) {
			continue
		}
		apiEl := byAddr[api.address]
		if apiEl == nil {
			continue
		}
		pub := ensurePublic()
		flow := &Flow{
			From: pub.canonicalKey(), To: apiEl.canonicalKey(),
			DataClass: "unknown", Transport: "tls",
		}
		if scope, cause, ok := httpAPIEdgeAuth(api, resources, idx); ok {
			flow.AuthzScope = scope
			flow.AuthzGrants = normalizeAuthzGrants(scope)
			if cause != "" {
				flow.Causes = map[string]string{"authz_scope": cause}
			}
		}
		flows = append(flows, flow)
		addInside(apiEl)
		for _, f := range httpAPIBackendFlows(api, apiEl, resources, idx, ensureLambda, &warnings) {
			flows = append(flows, f)
			if to := byAddrElement(byAddr, f.To); to != nil {
				addInside(to)
			}
		}
	}

	for _, url := range resources {
		if url.typ != "aws_lambda_function_url" {
			continue
		}
		fn, ok := resolveLambdaFromURL(url, resources, idx)
		if !ok {
			warnings = append(warnings, "unresolved function for "+url.address)
			continue
		}
		fnEl := ensureLambda(fn)
		pub := ensurePublic()
		flow := &Flow{
			From: pub.canonicalKey(), To: fnEl.canonicalKey(),
			DataClass: "unknown", Transport: "tls",
		}
		switch strings.ToUpper(stringAttr(url.values["authorization_type"])) {
		case "NONE":
			flow.AuthzScope = "public"
			flow.AuthzGrants = normalizeAuthzGrants("public")
			flow.Causes = map[string]string{"authz_scope": url.address}
		case "AWS_IAM":
			flow.AuthzScope = "authenticated"
			flow.AuthzGrants = normalizeAuthzGrants("authenticated")
			flow.Causes = map[string]string{"authz_scope": url.address}
		}
		flows = append(flows, flow)
		addInside(fnEl)
	}
	flows = append(flows, awsAPIOutboundHTTPFlows(resources, idx, byAddr, extra, addInside)...)
	return flows, warnings
}

func byAddrElement(byAddr map[string]*Element, canonicalOrAddr string) *Element {
	for _, el := range byAddr {
		if el.canonicalKey() == canonicalOrAddr {
			return el
		}
	}
	return nil
}

// restAPIInternetEntry is true for EDGE/REGIONAL APIs with a stage when there is
// no resource policy, or the classified policy allows any principal (world).
func restAPIInternetEntry(api planResource, resources []planResource, idx configIndex, byAddr map[string]*Element) bool {
	if !restAPIHasPublicEndpointType(api) {
		return false
	}
	if !restAPIHasStage(api, resources, idx) {
		return false
	}
	if !restAPIHasAnyPolicy(api, resources, idx) {
		return true
	}
	el := byAddr[api.address]
	if el == nil || el.Attributes == nil {
		return false
	}
	world, ok := el.Attributes["resource_policy_world_principal"]
	if !ok {
		return false
	}
	w, _ := world.(bool)
	return w
}

func restAPIHasPolicy(api planResource) bool {
	raw, ok := api.values["policy"]
	if !ok || raw == nil {
		return false
	}
	if s, is := raw.(string); is {
		return strings.TrimSpace(s) != ""
	}
	return true
}

func restAPIHasPublicEndpointType(api planResource) bool {
	for _, t := range restAPIEndpointTypes(api) {
		if t == "EDGE" || t == "REGIONAL" {
			return true
		}
	}
	return false
}

func restAPIEndpointTypes(api planResource) []string {
	var out []string
	for _, block := range asList(api.values["endpoint_configuration"]) {
		m, ok := block.(map[string]any)
		if !ok {
			continue
		}
		for _, t := range asList(m["types"]) {
			if s, ok := t.(string); ok && s != "" {
				out = append(out, strings.ToUpper(s))
			}
		}
	}
	return out
}

func restAPIHasStage(api planResource, resources []planResource, idx configIndex) bool {
	for _, r := range resources {
		switch r.typ {
		case "aws_api_gateway_stage":
			if refsAPI(r, idx, "rest_api_id", api) {
				return true
			}
		case "aws_api_gateway_deployment":
			if refsAPI(r, idx, "rest_api_id", api) && stringAttr(r.values["stage_name"]) != "" {
				return true
			}
		}
	}
	return false
}

func httpAPIInternetEntry(api planResource) bool {
	if v, ok := api.values["disable_execute_api_endpoint"].(bool); ok && v {
		return false
	}
	return true
}

// restAPIEdgeAuth returns the edge authz_scope. ok is false when the scope
// must be omitted (CUSTOM, unparseable OpenAPI body, conflict body+methods).
func restAPIEdgeAuth(api planResource, resources []planResource, idx configIndex) (scope, cause string, ok bool) {
	methods := restAPIMethods(api, resources, idx)
	if raw, hasBody := apiOpenAPIBody(api); hasBody {
		if len(methods) > 0 {
			return "", "", false
		}
		return openAPIEdgeAuthFromBody(api.address, raw, false)
	}
	methods = withoutPreflightMethods(methods)
	if len(methods) == 0 {
		return "", "", false
	}
	return aggregateMethodAuth(methods)
}

// withoutPreflightMethods drops OPTIONS methods. Browsers send CORS preflight
// requests without credentials, so OPTIONS is NONE even on APIs whose real
// methods all require IAM or Cognito; it serves no application data.
func withoutPreflightMethods(methods []planResource) []planResource {
	var out []planResource
	for _, m := range methods {
		if strings.EqualFold(stringAttr(m.values["http_method"]), "OPTIONS") {
			continue
		}
		out = append(out, m)
	}
	return out
}

// withoutPreflightRoutes drops "OPTIONS /path" routes, for the same reason as
// withoutPreflightMethods.
func withoutPreflightRoutes(routes []planResource) []planResource {
	var out []planResource
	for _, r := range routes {
		key := strings.ToUpper(strings.TrimSpace(stringAttr(r.values["route_key"])))
		if strings.HasPrefix(key, "OPTIONS ") {
			continue
		}
		out = append(out, r)
	}
	return out
}

// webSocketConnectRoutes keeps the $connect route. On a WebSocket API only
// $connect can carry authorization; every other route runs on a connection
// that $connect already admitted and is always NONE.
func webSocketConnectRoutes(routes []planResource) []planResource {
	var out []planResource
	for _, r := range routes {
		if stringAttr(r.values["route_key"]) == "$connect" {
			out = append(out, r)
		}
	}
	return out
}

func httpAPIEdgeAuth(api planResource, resources []planResource, idx configIndex) (scope, cause string, ok bool) {
	routes := httpAPIRoutes(api, resources, idx)
	if strings.EqualFold(stringAttr(api.values["protocol_type"]), "WEBSOCKET") {
		// No $connect route: whether connections are authorized is unknown.
		routes = webSocketConnectRoutes(routes)
		if len(routes) == 0 {
			return "", "", false
		}
		return aggregateRouteAuth(routes)
	}
	if raw, hasBody := apiOpenAPIBody(api); hasBody {
		if len(routes) > 0 {
			return "", "", false
		}
		return openAPIEdgeAuthFromBody(api.address, raw, true)
	}
	routes = withoutPreflightRoutes(routes)
	if len(routes) == 0 {
		return "", "", false
	}
	return aggregateRouteAuth(routes)
}

func aggregateMethodAuth(methods []planResource) (scope, cause string, ok bool) {
	hasNone, hasIdentity, hasCustom, hasUnknown := false, false, false, false
	noneCause := ""
	for _, m := range methods {
		auth := strings.ToUpper(stringAttr(m.values["authorization"]))
		switch auth {
		case "NONE", "":
			// Empty authorization defaults to NONE in the AWS provider.
			hasNone = true
			if noneCause == "" {
				noneCause = m.address
			}
		case "AWS_IAM", "COGNITO_USER_POOLS":
			hasIdentity = true
		case "CUSTOM":
			hasCustom = true
		default:
			hasUnknown = true
		}
	}
	if hasNone {
		return "public", noneCause, true
	}
	if hasCustom || hasUnknown {
		return "", "", false
	}
	if hasIdentity {
		return "authenticated", "", true
	}
	return "", "", false
}

func aggregateRouteAuth(routes []planResource) (scope, cause string, ok bool) {
	hasNone, hasIdentity, hasCustom, hasUnknown := false, false, false, false
	noneCause := ""
	for _, r := range routes {
		auth := strings.ToUpper(stringAttr(r.values["authorization_type"]))
		switch auth {
		case "NONE", "":
			hasNone = true
			if noneCause == "" {
				noneCause = r.address
			}
		case "AWS_IAM", "JWT":
			hasIdentity = true
		case "CUSTOM":
			hasCustom = true
		default:
			hasUnknown = true
		}
	}
	if hasNone {
		return "public", noneCause, true
	}
	if hasCustom || hasUnknown {
		return "", "", false
	}
	if hasIdentity {
		return "authenticated", "", true
	}
	return "", "", false
}

func restAPIBackendFlows(
	api planResource, apiEl *Element, resources []planResource, idx configIndex,
	ensureLambda func(planResource) *Element, warnings *[]string,
) []*Flow {
	var flows []*Flow
	seen := map[string]bool{}
	for _, integ := range resources {
		if integ.typ != "aws_api_gateway_integration" || !refsAPI(integ, idx, "rest_api_id", api) {
			continue
		}
		f, ok := integrationBackendFlow(apiEl, integ, resources, idx, ensureLambda, warnings)
		if !ok {
			continue
		}
		key := f.From + "\n" + f.To + "\n" + f.Transport
		if seen[key] {
			continue
		}
		seen[key] = true
		flows = append(flows, f)
	}
	return flows
}

func httpAPIBackendFlows(
	api planResource, apiEl *Element, resources []planResource, idx configIndex,
	ensureLambda func(planResource) *Element, warnings *[]string,
) []*Flow {
	var flows []*Flow
	seen := map[string]bool{}
	for _, integ := range resources {
		if integ.typ != "aws_apigatewayv2_integration" || !refsAPI(integ, idx, "api_id", api) {
			continue
		}
		f, ok := integrationBackendFlow(apiEl, integ, resources, idx, ensureLambda, warnings)
		if !ok {
			continue
		}
		key := f.From + "\n" + f.To + "\n" + f.Transport
		if seen[key] {
			continue
		}
		seen[key] = true
		flows = append(flows, f)
	}
	return flows
}

func integrationBackendFlow(
	apiEl *Element, integ planResource, resources []planResource, idx configIndex,
	ensureLambda func(planResource) *Element, warnings *[]string,
) (*Flow, bool) {
	transport, kind := integrationTransport(integ)
	switch kind {
	case "lambda":
		fn, ok := resolveLambdaFromIntegration(integ, resources, idx)
		if !ok {
			*warnings = append(*warnings, "unresolved Lambda integration on "+integ.address)
			return nil, false
		}
		fnEl := ensureLambda(fn)
		return &Flow{
			From: apiEl.canonicalKey(), To: fnEl.canonicalKey(),
			DataClass: "unknown", Transport: transport,
		}, true
	case "http":
		// Outbound HTTP flows are emitted by awsAPIOutboundHTTPFlows.
		return nil, false
	case "vpc_link":
		// TODO: when a VPC_LINK resolves to exactly one load_balancer in the
		// plan (aws_api_gateway_vpc_link.target_arns / aws_apigatewayv2_vpc_link
		// + integration_uri listener ARN), emit API → LB with transport from
		// the integration (https→tls, http→plaintext, else unknown). Until
		// then, no peer → no backend flow.
		return nil, false
	default:
		return nil, false
	}
}

// integrationTransport classifies an API Gateway integration.
// kind is "lambda", "aws_service", "http", "vpc_link", or "".
// Only "lambda" currently produces a backend flow (see integrationBackendFlow);
// "aws_service" (SQS, DynamoDB, Step Functions, S3 …) produces none.
// HTTP and VPC_LINK kinds are retained for unit tests and the VPC_LINK TODO.
func integrationTransport(integ planResource) (transport, kind string) {
	typ := strings.ToUpper(stringAttr(integ.values["integration_type"]))
	if typ == "" {
		typ = strings.ToUpper(stringAttr(integ.values["type"]))
	}
	conn := strings.ToUpper(stringAttr(integ.values["connection_type"]))
	if conn == "VPC_LINK" || typ == "VPC_LINK" {
		return "unknown", "vpc_link"
	}
	switch typ {
	case "AWS", "AWS_PROXY":
		if !integrationTargetsLambda(integ) {
			return "tls", "aws_service"
		}
		return "tls", "lambda"
	case "HTTP", "HTTP_PROXY":
		uri := stringAttr(integ.values["uri"])
		if uri == "" {
			uri = stringAttr(integ.values["integration_uri"])
		}
		return httpURITransport(uri), "http"
	default:
		return "", ""
	}
}

// integrationTargetsLambda is false when an AWS or AWS_PROXY integration
// visibly targets another AWS service: an HTTP API integration_subtype
// (SQS-SendMessage, StepFunctions-StartExecution …) or a known URI that is not
// a Lambda ARN. An unknown URI still counts as Lambda, the common case.
func integrationTargetsLambda(integ planResource) bool {
	if stringAttr(integ.values["integration_subtype"]) != "" {
		return false
	}
	uri := stringAttr(integ.values["uri"])
	if uri == "" {
		uri = stringAttr(integ.values["integration_uri"])
	}
	return uri == "" || strings.Contains(uri, ":lambda:")
}

func httpURITransport(uri string) string {
	u := strings.ToLower(strings.TrimSpace(uri))
	switch {
	case strings.HasPrefix(u, "https://"):
		return "tls"
	case strings.HasPrefix(u, "http://"):
		return "plaintext"
	default:
		return ""
	}
}

func externalHTTPEndpointElement() *Element {
	return &Element{
		Name:       "External HTTP endpoint",
		Type:       "external_entity",
		Kind:       "external_http_endpoint",
		Provenance: "inferred",
		Evidence: Evidence{
			Signals: []Signal{{Type: externalHTTPSignalType, Name: externalHTTPSignalName}},
		},
	}
}

// qualifyingOutboundHTTPIntegration is true for REST HTTP/HTTP_PROXY and v2
// HTTP_PROXY with INTERNET (or absent) connection_type.
func qualifyingOutboundHTTPIntegration(integ planResource) bool {
	switch integ.typ {
	case "aws_api_gateway_integration", "aws_apigatewayv2_integration":
	default:
		return false
	}
	_, kind := integrationTransport(integ)
	if kind != "http" {
		return false
	}
	if integ.typ == "aws_apigatewayv2_integration" {
		typ := strings.ToUpper(stringAttr(integ.values["integration_type"]))
		if typ != "HTTP_PROXY" {
			return false
		}
	}
	conn := strings.ToUpper(stringAttr(integ.values["connection_type"]))
	return conn != "VPC_LINK"
}

func outboundIntegrationTransport(integ planResource) string {
	if integ.attrAfterUnknown("uri") || integ.attrAfterUnknown("integration_uri") {
		return "unknown"
	}
	uri := stringAttr(integ.values["uri"])
	if uri == "" {
		uri = stringAttr(integ.values["integration_uri"])
	}
	if uri == "" {
		return "unknown"
	}
	if t := httpURITransport(uri); t != "" {
		return t
	}
	return "unknown"
}

func apiElementForIntegration(
	integ planResource, resources []planResource, idx configIndex, byAddr map[string]*Element,
) (*Element, bool) {
	switch integ.typ {
	case "aws_api_gateway_integration":
		for _, api := range resources {
			if api.typ != "aws_api_gateway_rest_api" || !refsAPI(integ, idx, "rest_api_id", api) {
				continue
			}
			if el := byAddr[api.address]; el != nil {
				return el, true
			}
		}
	case "aws_apigatewayv2_integration":
		for _, api := range resources {
			if api.typ != "aws_apigatewayv2_api" || !refsAPI(integ, idx, "api_id", api) {
				continue
			}
			if el := byAddr[api.address]; el != nil {
				return el, true
			}
		}
	}
	return nil, false
}

func awsAPIOutboundHTTPFlows(
	resources []planResource,
	idx configIndex,
	byAddr map[string]*Element,
	extra *[]*Element,
	addInside func(*Element),
) []*Flow {
	var peer *Element
	ensurePeer := func() *Element {
		if peer != nil {
			return peer
		}
		peer = externalHTTPEndpointElement()
		*extra = append(*extra, peer)
		return peer
	}
	var flows []*Flow
	seen := map[string]bool{}
	for _, integ := range resources {
		if !qualifyingOutboundHTTPIntegration(integ) {
			continue
		}
		apiEl, ok := apiElementForIntegration(integ, resources, idx, byAddr)
		if !ok {
			continue
		}
		if seen[integ.address] {
			continue
		}
		seen[integ.address] = true
		transport := outboundIntegrationTransport(integ)
		flows = append(flows, &Flow{
			From:          apiEl.canonicalKey(),
			To:            ensurePeer().canonicalKey(),
			DataClass:     "unknown",
			Transport:     transport,
			identityClass: integ.address,
			Causes:        map[string]string{"transport": integ.address},
		})
		addInside(apiEl)
	}
	return flows
}

// refsAPI reports whether r's attr references api directly. Only an API in r's
// own module instance can match: two modules that each declare
// aws_api_gateway_rest_api.this are different APIs.
func refsAPI(r planResource, idx configIndex, attr string, api planResource) bool {
	_, _, name, ok := splitResourceAddress(api.address)
	if !ok || moduleInstancePrefix(r.address) != moduleInstancePrefix(api.address) {
		return false
	}
	for _, ref := range idx.attrRefs(r.address, attr) {
		if containsManagedResource(ref, api.typ, name) {
			return true
		}
	}
	return false
}

func resolveLambdaFromURL(url planResource, resources []planResource, idx configIndex) (planResource, bool) {
	for _, ref := range idx.attrRefs(url.address, "function_name") {
		if fn, ok := findLambdaByRef(ref, url, resources); ok {
			return fn, true
		}
	}
	name := stringAttr(url.values["function_name"])
	if name == "" {
		return planResource{}, false
	}
	return findLambdaByNameOrARN(name, resources)
}

func resolveLambdaFromIntegration(integ planResource, resources []planResource, idx configIndex) (planResource, bool) {
	for _, attr := range []string{"uri", "integration_uri"} {
		for _, ref := range idx.attrRefs(integ.address, attr) {
			if fn, ok := findLambdaByRef(ref, integ, resources); ok {
				return fn, true
			}
		}
	}
	uri := stringAttr(integ.values["uri"])
	if uri == "" {
		uri = stringAttr(integ.values["integration_uri"])
	}
	if fn, ok := findLambdaByNameOrARN(uri, resources); ok {
		return fn, true
	}
	return planResource{}, false
}

// findLambdaByRef returns the aws_lambda_function that ref, written in from's
// configuration, names. The function must be in from's module instance.
func findLambdaByRef(ref string, from planResource, resources []planResource) (planResource, bool) {
	fromMod := moduleInstancePrefix(from.address)
	for _, r := range resources {
		if r.typ != "aws_lambda_function" || moduleInstancePrefix(r.address) != fromMod {
			continue
		}
		_, _, name, ok := splitResourceAddress(r.address)
		if !ok {
			continue
		}
		if containsManagedResource(ref, "aws_lambda_function", name) {
			return r, true
		}
	}
	return planResource{}, false
}

func findLambdaByNameOrARN(nameOrARN string, resources []planResource) (planResource, bool) {
	needle := nameOrARN
	if i := strings.Index(needle, ":function:"); i >= 0 {
		rest := needle[i+len(":function:"):]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			rest = rest[:j]
		}
		needle = rest
	}
	var hits []planResource
	for _, r := range resources {
		if r.typ != "aws_lambda_function" {
			continue
		}
		fn, _ := r.values["function_name"].(string)
		if fn == needle || r.address == needle || strings.HasSuffix(r.address, "."+needle) {
			hits = append(hits, r)
		}
	}
	if len(hits) == 1 {
		return hits[0], true
	}
	return planResource{}, false
}
