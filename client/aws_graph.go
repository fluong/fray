package client

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type exprSet struct {
	refs      map[string][]string
	constants map[string]any
	// raw keeps the original expression tree per attribute so nested block
	// lists (e.g. ingress[i].security_groups) can be attributed per index.
	raw map[string]any
}

type configIndex struct {
	resources map[string]exprSet
	calls     map[string]exprSet
	outputs   map[string]exprSet // module call address → output name → refs
	iamHCL    iamPolicyHCLIndex  // root-module literal jsonencode IAM policies from .tf
}

func (idx configIndex) attrRefs(address, attr string) []string {
	key, ok := resourceKey(address)
	if !ok {
		return nil
	}
	return idx.resources[key].refs[attr]
}

func (idx configIndex) attrConstant(address, attr string) any {
	key, ok := resourceKey(address)
	if !ok {
		return nil
	}
	return idx.resources[key].constants[attr]
}

// sameModule reports whether address lives in module.
// Root (module == "") matches only root-module addresses. Named modules use
// prefix match so nested addresses under module.x.module.y.… are included,
// matching the pre-Bedrock HasPrefix(addr, module+".") semantics after
// data-source normalisation (module.x.data.T.n → module.x.T.n).
func sameModule(address, module string) bool {
	normalized := strings.ReplaceAll(address, ".data.", ".")
	normalized = strings.TrimPrefix(normalized, "data.")
	if module == "" {
		m, _, _, ok := splitResourceAddress(normalized)
		return ok && m == ""
	}
	return strings.HasPrefix(normalized, module+".")
}

func (idx configIndex) callRefs(moduleAddr string) []string {
	set := idx.calls[moduleAddr]
	var out []string
	for _, refs := range set.refs {
		out = append(out, refs...)
	}
	return out
}

func (idx configIndex) callConstant(moduleAddr, attr string) any {
	return idx.calls[moduleAddr].constants[attr]
}

func indexConfig(plan []byte) (configIndex, error) {
	var root struct {
		Configuration struct {
			RootModule map[string]any `json:"root_module"`
		} `json:"configuration"`
	}
	dec := json.NewDecoder(bytes.NewReader(plan))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return configIndex{}, err
	}
	idx := configIndex{
		resources: map[string]exprSet{},
		calls:     map[string]exprSet{},
		outputs:   map[string]exprSet{},
	}
	if root.Configuration.RootModule != nil {
		walkModule(root.Configuration.RootModule, "", &idx)
	}
	return idx, nil
}

func walkModule(mod map[string]any, prefix string, idx *configIndex) {
	for _, raw := range asList(mod["resources"]) {
		r, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		addr, _ := r["address"].(string)
		full := addr
		if prefix != "" {
			full = prefix + "." + addr
		}
		key, ok := resourceKey(full)
		if !ok {
			continue
		}
		idx.resources[key] = parseExprs(r["expressions"])
	}
	calls, _ := mod["module_calls"].(map[string]any)
	for name, raw := range calls {
		call, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		full := "module." + name
		if prefix != "" {
			full = prefix + "." + full
		}
		idx.calls[full] = parseExprs(call["expressions"])
		if child, ok := call["module"].(map[string]any); ok {
			indexModuleOutputs(child, full, idx)
			walkModule(child, full, idx)
		}
	}
}

func parseExprs(v any) exprSet {
	set := exprSet{
		refs:      map[string][]string{},
		constants: map[string]any{},
		raw:       map[string]any{},
	}
	m, ok := v.(map[string]any)
	if !ok {
		return set
	}
	for attr, raw := range m {
		set.raw[attr] = raw
		var refs []string
		collectRefs(raw, &refs)
		if len(refs) > 0 {
			set.refs[attr] = refs
		}
		if em, ok := raw.(map[string]any); ok {
			if cv, ok := em["constant_value"]; ok {
				set.constants[attr] = cv
			}
		}
	}
	return set
}

func collectRefs(v any, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for _, r := range asList(t["references"]) {
			if s, ok := r.(string); ok {
				*out = append(*out, s)
			}
		}
		for _, child := range t {
			collectRefs(child, out)
		}
	case []any:
		for _, child := range t {
			collectRefs(child, out)
		}
	}
}

// loadDataResources collects data sources from a terraform show -json plan.
//
// Plan JSON (format_version 1.x) stores data.* values in two places:
//   - resource_changes with mode=data — reads that still run during apply, or
//     whose results depend on unknown managed values
//   - prior_state.values.root_module(.child_modules)* — data sources Terraform
//     already resolved during planning (every argument known; common for
//     aws_iam_policy_document with only literals)
//
// See https://developer.hashicorp.com/terraform/internals/json-format
// (resource_changes, prior_state). resource_changes wins on address collision.
func loadDataResources(plan []byte) ([]planResource, error) {
	var root struct {
		ResourceChanges []struct {
			Address string `json:"address"`
			Mode    string `json:"mode"`
			Type    string `json:"type"`
			Change  struct {
				After map[string]any `json:"after"`
			} `json:"change"`
		} `json:"resource_changes"`
		PriorState *struct {
			Values *struct {
				RootModule *stateModule `json:"root_module"`
			} `json:"values"`
		} `json:"prior_state"`
	}
	dec := json.NewDecoder(bytes.NewReader(plan))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	byAddr := map[string]planResource{}
	var order []string
	add := func(addr, typ string, values map[string]any) {
		if addr == "" || typ == "" || values == nil {
			return
		}
		if _, exists := byAddr[addr]; exists {
			return
		}
		byAddr[addr] = planResource{address: addr, typ: typ, values: values}
		order = append(order, addr)
	}
	for _, r := range root.ResourceChanges {
		if r.Mode != "data" || r.Change.After == nil {
			continue
		}
		add(r.Address, r.Type, r.Change.After)
	}
	if root.PriorState != nil && root.PriorState.Values != nil && root.PriorState.Values.RootModule != nil {
		collectPriorStateData(root.PriorState.Values.RootModule, add)
	}
	out := make([]planResource, 0, len(order))
	for _, addr := range order {
		out = append(out, byAddr[addr])
	}
	return out, nil
}

// stateModule is prior_state.values.root_module / child_modules shape.
type stateModule struct {
	Resources    []stateResource `json:"resources"`
	ChildModules []stateModule   `json:"child_modules"`
}

type stateResource struct {
	Address string         `json:"address"`
	Mode    string         `json:"mode"`
	Type    string         `json:"type"`
	Values  map[string]any `json:"values"`
}

func collectPriorStateData(mod *stateModule, add func(addr, typ string, values map[string]any)) {
	if mod == nil {
		return
	}
	for _, r := range mod.Resources {
		if r.Mode != "data" || r.Values == nil {
			continue
		}
		add(r.Address, r.Type, r.Values)
	}
	for i := range mod.ChildModules {
		collectPriorStateData(&mod.ChildModules[i], add)
	}
}

func resourceKey(address string) (string, bool) {
	normalized := strings.ReplaceAll(address, ".data.", ".")
	normalized = strings.TrimPrefix(normalized, "data.")
	mod, typ, name, ok := splitResourceAddress(normalized)
	if !ok {
		return "", false
	}
	return resourceAddress(mod, typ, name), true
}

func underType(resources []planResource, module, typ string) []planResource {
	var out []planResource
	for _, r := range resources {
		if r.typ != typ {
			continue
		}
		if module == "" || strings.HasPrefix(r.address, module+".") {
			out = append(out, r)
		}
	}
	return out
}

func oneSibling(bucket planResource, resources []planResource, typ string, idx configIndex) (planResource, bool) {
	mod, _, _, ok := splitResourceAddress(bucket.address)
	if !ok {
		return planResource{}, false
	}
	cands := underType(resources, mod, typ)
	if len(cands) == 1 {
		return cands[0], true
	}
	if len(cands) == 0 {
		return planResource{}, false
	}
	var hits []planResource
	for _, c := range cands {
		for _, refs := range [][]string{idx.attrRefs(c.address, "bucket"), idx.attrRefs(c.address, "bucket_id")} {
			for _, ref := range refs {
				if containsResource(ref, "aws_s3_bucket", localTypeName(bucket.address)) {
					hits = append(hits, c)
				}
			}
		}
	}
	hits = uniqueResources(hits)
	if len(hits) == 1 {
		return hits[0], true
	}
	return planResource{}, false
}

func localTypeName(address string) string {
	_, _, name, ok := splitResourceAddress(address)
	if !ok {
		return ""
	}
	return name
}

func versioningStatus(values map[string]any) string {
	for _, item := range asList(values["versioning_configuration"]) {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if s, ok := m["status"].(string); ok {
			return s
		}
	}
	return ""
}

func publicAccessBlocked(values map[string]any) (bool, bool) {
	flags := []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"}
	all := true
	for _, f := range flags {
		v, ok := values[f].(bool)
		if !ok {
			return false, false
		}
		if !v {
			all = false
		}
	}
	return all, true
}

func ownership(values map[string]any) string {
	for _, item := range asList(values["rule"]) {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if s, ok := m["object_ownership"].(string); ok {
			return s
		}
	}
	return ""
}

func encrypted(values map[string]any) bool {
	for _, rule := range asList(values["rule"]) {
		m, ok := rule.(map[string]any)
		if !ok {
			continue
		}
		for _, d := range asList(m["apply_server_side_encryption_by_default"]) {
			dm, ok := d.(map[string]any)
			if ok && dm["sse_algorithm"] != nil && dm["sse_algorithm"] != "" {
				return true
			}
		}
	}
	return false
}

// bucketAudit reports whether S3 object reads are audit-logged for bucket.
//
// Outcomes (caller combines with owned_by_this_root):
//   - aws_s3_bucket_logging references this bucket → true, known
//   - aws_cloudtrail (enable_logging not false) selects this bucket for
//     S3 object data events that include reads → true, known
//   - Only WriteOnly / readOnly=false selectors cover the bucket → known=false
//     (reads may not be logged; omit regardless of ownership)
//   - No covering logging or trail → false, known (caller emits false only
//     when owned_by_this_root; otherwise omits → FR-023 unverified)
func bucketAudit(bucket planResource, resources []planResource, idx configIndex) (audit bool, known bool) {
	if bucketLogged(bucket, resources, idx) {
		return true, true
	}
	sawWriteOnly := false
	for _, r := range resources {
		if r.typ != "aws_cloudtrail" {
			continue
		}
		if v, ok := r.values["enable_logging"].(bool); ok && !v {
			continue
		}
		reads, writeOnly := trailCoversBucketDataEvents(r, bucket, idx)
		if reads {
			return true, true
		}
		if writeOnly {
			sawWriteOnly = true
		}
	}
	if sawWriteOnly {
		return false, false
	}
	return false, true
}

func bucketLogged(bucket planResource, resources []planResource, idx configIndex) bool {
	name := localTypeName(bucket.address)
	for _, r := range resources {
		if r.typ != "aws_s3_bucket_logging" {
			continue
		}
		for _, ref := range idx.attrRefs(r.address, "bucket") {
			if containsResource(ref, "aws_s3_bucket", name) {
				return true
			}
		}
	}
	return false
}

// trailCoversBucketDataEvents reports whether a trail's event selectors cover
// S3 object data events for bucket. reads=true means read (or All) coverage;
// writeOnly=true means only WriteOnly / readOnly=false coverage was found.
func trailCoversBucketDataEvents(trail, bucket planResource, idx configIndex) (reads, writeOnly bool) {
	for _, raw := range asList(trail.values["event_selector"]) {
		sel, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if !eventSelectorCoversBucket(sel, trail, bucket, idx) {
			continue
		}
		switch strings.ToLower(stringAttr(sel["read_write_type"])) {
		case "writeonly":
			writeOnly = true
		default:
			// All, ReadOnly, or unset (AWS default All).
			reads = true
		}
	}
	for _, raw := range asList(trail.values["advanced_event_selector"]) {
		sel, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		covers, includeReads := advancedSelectorCoversBucket(sel, trail, bucket, idx)
		if !covers {
			continue
		}
		if includeReads {
			reads = true
		} else {
			writeOnly = true
		}
	}
	return reads, writeOnly
}

func eventSelectorCoversBucket(sel map[string]any, trail, bucket planResource, idx configIndex) bool {
	var values []string
	hasS3Object := false
	for _, dr := range asList(sel["data_resource"]) {
		m, ok := dr.(map[string]any)
		if !ok {
			continue
		}
		if stringAttr(m["type"]) != "AWS::S3::Object" {
			continue
		}
		hasS3Object = true
		values = append(values, stringList(m["values"])...)
	}
	if !hasS3Object {
		return false
	}
	if s3ObjectARNCoversBucket(values, bucket) {
		return true
	}
	// Computed ARNs: configuration references on event_selector name this bucket.
	return trailSelectorRefsBucket(trail, bucket, "event_selector", idx) && len(values) == 0
}

func advancedSelectorCoversBucket(sel map[string]any, trail, bucket planResource, idx configIndex) (covers, includeReads bool) {
	var (
		isData, isS3Object bool
		arnEquals          []string
		arnStarts          []string
		arnNotStarts       []string
		arnNotEquals       []string
		readOnlyEquals     []string
		hasARNFilter       bool
	)
	for _, raw := range asList(sel["field_selector"]) {
		fs, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		switch stringAttr(fs["field"]) {
		case "eventCategory":
			for _, v := range stringList(fs["equals"]) {
				if v == "Data" {
					isData = true
				}
			}
		case "resources.type":
			for _, v := range stringList(fs["equals"]) {
				if v == "AWS::S3::Object" {
					isS3Object = true
				}
			}
		case "resources.ARN":
			hasARNFilter = true
			arnEquals = append(arnEquals, stringList(fs["equals"])...)
			arnStarts = append(arnStarts, stringList(fs["starts_with"])...)
			arnNotStarts = append(arnNotStarts, stringList(fs["not_starts_with"])...)
			arnNotEquals = append(arnNotEquals, stringList(fs["not_equals"])...)
		case "readOnly":
			readOnlyEquals = append(readOnlyEquals, stringList(fs["equals"])...)
		}
	}
	if !isData || !isS3Object {
		return false, false
	}
	if hasARNFilter {
		included := advancedARNIncludesBucket(arnEquals, arnStarts, arnNotStarts, arnNotEquals, bucket)
		if !included && !trailSelectorRefsBucket(trail, bucket, "advanced_event_selector", idx) {
			return false, false
		}
	}
	// No resources.ARN filter ⇒ all S3 objects in the account.
	return true, advancedIncludesReads(readOnlyEquals)
}

func advancedARNIncludesBucket(equals, starts, notStarts, notEquals []string, bucket planResource) bool {
	name := s3BucketName(bucket)
	if name == "" {
		return false
	}
	prefix := "arn:aws:s3:::" + name + "/"
	arn := "arn:aws:s3:::" + name
	// Exclusion-only filter: start included, then apply not_*.
	included := len(equals) == 0 && len(starts) == 0
	for _, v := range equals {
		if v == prefix || v == arn || s3ObjectARNCoversBucket([]string{v}, bucket) {
			included = true
		}
	}
	for _, v := range starts {
		if v == prefix || v == arn || v == arn+"/" || strings.HasPrefix(prefix, v) || s3ObjectARNCoversBucket([]string{v}, bucket) {
			included = true
		}
	}
	for _, v := range notStarts {
		if v == prefix || v == arn || v == arn+"/" || strings.HasPrefix(prefix, v) {
			included = false
		}
	}
	for _, v := range notEquals {
		if v == prefix || v == arn {
			included = false
		}
	}
	return included
}

func advancedIncludesReads(readOnlyEquals []string) bool {
	if len(readOnlyEquals) == 0 {
		return true
	}
	for _, v := range readOnlyEquals {
		if strings.EqualFold(v, "true") {
			return true
		}
	}
	// Only false → write events only.
	return false
}

func s3ObjectARNCoversBucket(values []string, bucket planResource) bool {
	name := s3BucketName(bucket)
	prefix := "arn:aws:s3:::" + name + "/"
	arn := "arn:aws:s3:::" + name
	for _, v := range values {
		switch {
		case v == "arn:aws:s3" || v == "arn:aws:s3:::":
			return true
		case name != "" && (v == prefix || v == arn || v == arn+"/" || strings.HasPrefix(v, prefix)):
			return true
		case name != "" && strings.HasPrefix(prefix, v) && strings.HasPrefix(v, "arn:aws:s3:::"):
			// starts_with value that is a prefix of our bucket ARN prefix.
			return true
		}
	}
	return false
}

func s3BucketName(bucket planResource) string {
	if s, ok := bucket.values["bucket"].(string); ok && s != "" {
		return s
	}
	if s, ok := bucket.values["bucket_prefix"].(string); ok && s != "" {
		return s
	}
	return ""
}

func trailSelectorRefsBucket(trail, bucket planResource, attr string, idx configIndex) bool {
	name := localTypeName(bucket.address)
	for _, ref := range idx.attrRefs(trail.address, attr) {
		if containsResource(ref, "aws_s3_bucket", name) {
			return true
		}
	}
	return false
}

func secretRotated(secret planResource, resources []planResource, idx configIndex) bool {
	_, _, name, ok := splitResourceAddress(secret.address)
	if !ok {
		return false
	}
	for _, r := range resources {
		if r.typ != "aws_secretsmanager_secret_rotation" {
			continue
		}
		for _, ref := range idx.attrRefs(r.address, "secret_id") {
			if containsResource(ref, "aws_secretsmanager_secret", name) {
				return true
			}
		}
	}
	return false
}

func containersFromPlan(task planResource) ([]containerSpec, bool) {
	// Unknown at plan time → omit (do not guess from HCL or partial values).
	if attrAfterUnknown(task, "container_definitions") {
		return nil, false
	}
	raw, ok := task.values["container_definitions"].(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, false
	}
	var defs []struct {
		Image   string `json:"image"`
		Secrets []struct {
			ValueFrom string `json:"valueFrom"`
		} `json:"secrets"`
	}
	if json.Unmarshal([]byte(raw), &defs) != nil {
		return nil, false
	}
	out := make([]containerSpec, 0, len(defs))
	for _, d := range defs {
		spec := containerSpec{}
		if d.Image != "" {
			spec.image = d.Image
			spec.imageOK = true
		}
		for _, s := range d.Secrets {
			if s.ValueFrom != "" {
				spec.secrets = append(spec.secrets, s.ValueFrom)
			}
		}
		out = append(out, spec)
	}
	return out, true
}

func imagePinned(specs []containerSpec) (bool, bool) {
	if len(specs) == 0 {
		return false, false
	}
	pinned := true
	for _, s := range specs {
		if !s.imageOK {
			return false, false
		}
		if !strings.Contains(s.image, "@sha256:") {
			pinned = false
		}
	}
	return pinned, true
}

func serviceMax(service planResource, resources []planResource, idx configIndex) (int, bool, string) {
	_, _, _, ok := splitResourceAddress(service.address)
	if !ok {
		return 0, false, ""
	}
	for _, r := range resources {
		if r.typ != "aws_appautoscaling_target" {
			continue
		}
		seen := map[string]bool{}
		for _, ref := range idx.attrRefs(r.address, "resource_id") {
			for _, svc := range resources {
				if svc.typ != "aws_ecs_service" {
					continue
				}
				_, st, sn, ok := splitResourceAddress(svc.address)
				if ok && containsResource(ref, st, sn) {
					seen[svc.address] = true
				}
			}
		}
		if !seen[service.address] {
			continue
		}
		if len(seen) != 1 {
			return 0, false, "ambiguous autoscaling target for " + service.address
		}
		if n, ok := number(r.values["max_capacity"]); ok {
			return n, true, ""
		}
	}
	return 0, false, ""
}

func ruleOnSG(rule, sg planResource, idx configIndex) bool {
	_, _, name, ok := splitResourceAddress(sg.address)
	if !ok {
		return false
	}
	for _, ref := range idx.attrRefs(rule.address, "security_group_id") {
		if containsResource(ref, "aws_security_group", name) {
			return true
		}
	}
	return false
}

func stringList(v any) []string {
	var out []string
	switch t := v.(type) {
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, t)
	}
	return out
}

// publicListener picks transport and edge authz_scope from this LB's listeners
// and their aws_lb_listener_rule resources. Caller already decided the LB is
// internet-exposed (attributes.public=true).
//
// scope is "public" when any default action or rule forwards to the app without
// an authenticate-cognito/authenticate-oidc step first (causeAddr is that
// listener or rule address); "authenticated" when every attributed app path is
// gated; "" when a path is undeterminable (dynamic/unknown actions) or when
// authenticated would apply but any plan-wide listener rule cannot be attributed
// to a specific listener (we cannot rule out an unauthenticated rule here).
// A visible anonymous path still yields public even if other rules are
// unattributable.
//
// Redirect-only and fixed-response actions do not make the entry anonymous for
// the app: they are ignored for authz_scope (neither public nor required to be
// authenticated). Cross-module listener_arn via module outputs is resolved with
// resolveModuleOutputResource.
func publicListener(lb planResource, resources []planResource, idx configIndex) (causeAddr, transport, scope string) {
	transport = "unknown"
	listeners := listenersFor(lb, resources, idx)
	if len(listeners) == 0 {
		return "", "unknown", ""
	}

	hasPublic, hasAuth, hasUnknown := false, false, false
	for _, ln := range listeners {
		switch strings.ToUpper(stringAttr(ln.values["protocol"])) {
		case "HTTP":
			transport = "plaintext"
		case "HTTPS", "TLS":
			if transport != "plaintext" {
				transport = "tls"
			}
		}

		switch classifyListenerActions(asList(ln.values["default_action"])) {
		case pathPublic:
			hasPublic = true
			if causeAddr == "" {
				causeAddr = ln.address
			}
		case pathAuthenticated:
			hasAuth = true
		case pathUnknown:
			hasUnknown = true
		}

		for _, rule := range listenerRulesFor(ln, resources, idx) {
			switch classifyListenerActions(asList(rule.values["action"])) {
			case pathPublic:
				hasPublic = true
				if causeAddr == "" {
					causeAddr = rule.address
				}
			case pathAuthenticated:
				hasAuth = true
			case pathUnknown:
				hasUnknown = true
			}
		}
	}

	if hasPublic {
		return causeAddr, transport, "public"
	}
	if hasUnknown {
		return "", transport, ""
	}
	if hasAuth {
		if hasUnattributedListenerRule(listeners, resources, idx) {
			return "", transport, ""
		}
		return "", transport, "authenticated"
	}
	return "", transport, ""
}

// pathClass is how a listener default action or listener rule affects edge authz.
type pathClass int

const (
	pathNeutral pathClass = iota
	pathPublic
	pathAuthenticated
	pathUnknown
)

// classifyListenerActions classifies ordered ALB actions for edge authz_scope.
// Forward without a prior authenticate-* step is public. Authenticate (with or
// without a following forward) is authenticated. Redirect and fixed-response
// alone are neutral. Unknown or dynamic action types are pathUnknown.
func classifyListenerActions(actions []any) pathClass {
	if len(actions) == 0 {
		return pathUnknown
	}
	ordered := orderedListenerActions(actions)
	seenAuth := false
	sawForward := false
	publicForward := false
	sawAuthAction := false
	for _, action := range ordered {
		m, ok := action.(map[string]any)
		if !ok {
			return pathUnknown
		}
		t := strings.ToLower(stringAttr(m["type"]))
		isAuth := t == "authenticate-cognito" || t == "authenticate-oidc" ||
			len(asList(m["authenticate_cognito"])) > 0 || len(asList(m["authenticate_oidc"])) > 0
		isForward := t == "forward" || stringAttr(m["target_group_arn"]) != "" ||
			len(asList(m["forward"])) > 0
		isRedirect := t == "redirect" || len(asList(m["redirect"])) > 0
		isFixed := t == "fixed-response" || len(asList(m["fixed_response"])) > 0
		switch {
		case isAuth:
			seenAuth = true
			sawAuthAction = true
		case isForward:
			sawForward = true
			if !seenAuth {
				publicForward = true
			}
		case isRedirect, isFixed:
			// Not app exposure for FR-001: ignore.
		default:
			return pathUnknown
		}
	}
	if publicForward {
		return pathPublic
	}
	if sawForward || sawAuthAction {
		return pathAuthenticated
	}
	return pathNeutral
}

func orderedListenerActions(actions []any) []any {
	type item struct {
		order int
		idx   int
		v     any
	}
	items := make([]item, 0, len(actions))
	for i, a := range actions {
		order := i + 1
		if m, ok := a.(map[string]any); ok {
			if n, ok := number(m["order"]); ok {
				order = n
			}
		}
		items = append(items, item{order: order, idx: i, v: a})
	}
	slices.SortFunc(items, func(a, b item) int {
		if a.order != b.order {
			return a.order - b.order
		}
		return a.idx - b.idx
	})
	out := make([]any, len(items))
	for i, it := range items {
		out[i] = it.v
	}
	return out
}

func listenersFor(lb planResource, resources []planResource, idx configIndex) []planResource {
	mod, _, name, ok := splitResourceAddress(lb.address)
	if !ok {
		return nil
	}
	var out []planResource
	for _, r := range resources {
		if r.typ != "aws_lb_listener" {
			continue
		}
		refs := idx.attrRefs(r.address, "load_balancer_arn")
		matched := false
		for _, ref := range refs {
			if containsResource(ref, "aws_lb", name) {
				matched = true
			}
		}
		rm, _, _, rok := splitResourceAddress(r.address)
		if !matched && rok && rm == mod && len(underType(resources, mod, "aws_lb")) == 1 {
			matched = true
		}
		if matched {
			out = append(out, r)
		}
	}
	return out
}

// listenerRulesFor returns aws_lb_listener_rule resources whose listener_arn
// resolves to ln (including via module outputs).
func listenerRulesFor(ln planResource, resources []planResource, idx configIndex) []planResource {
	var rules []planResource
	for _, r := range resources {
		if r.typ != "aws_lb_listener_rule" {
			continue
		}
		target, ok := resolveListenerRuleTarget(r, resources, idx)
		if ok && target.address == ln.address {
			rules = append(rules, r)
		}
	}
	return rules
}

// hasUnattributedListenerRule is true when an aws_lb_listener_rule in the plan
// cannot be resolved to exactly one aws_lb_listener and might attach to one of
// listeners. Used to withhold authenticated (not public) when an anonymous rule
// on these listeners cannot be ruled out.
func hasUnattributedListenerRule(listeners, resources []planResource, idx configIndex) bool {
	for _, r := range resources {
		if r.typ != "aws_lb_listener_rule" {
			continue
		}
		if _, ok := resolveListenerRuleTarget(r, resources, idx); ok {
			continue
		}
		if listenerRuleExcluded(r, listeners, idx) {
			continue
		}
		return true
	}
	return false
}

// listenerRuleExcluded is true when every listener_arn reference of rule is a
// direct managed aws_lb_listener reference naming none of listeners. References
// are module-local, so such a rule cannot attach to them. A module output, data
// source, local, variable or literal ARN can point anywhere and never excludes.
func listenerRuleExcluded(rule planResource, listeners []planResource, idx configIndex) bool {
	ruleMod, _, _, _ := splitResourceAddress(rule.address)
	meaningful := false
	for _, ref := range idx.attrRefs(rule.address, "listener_arn") {
		if isBareModuleRef(ref) {
			continue
		}
		meaningful = true
		if strings.HasPrefix(ref, "module.") || managedResourceNameFromRef(ref, "aws_lb_listener") == "" {
			return false
		}
		for _, ln := range listeners {
			if listenerRefPointsTo(ref, ln, ruleMod) {
				return false
			}
		}
	}
	return meaningful
}

// resolveListenerRuleTarget follows listener_arn references (direct resource or
// module output) to exactly one aws_lb_listener in the plan.
func resolveListenerRuleTarget(rule planResource, resources []planResource, idx configIndex) (planResource, bool) {
	refs := idx.attrRefs(rule.address, "listener_arn")
	ruleMod, _, _, _ := splitResourceAddress(rule.address)
	var hits []planResource
	seen := map[string]bool{}
	meaningful := false
	for _, ref := range refs {
		if isBareModuleRef(ref) {
			continue
		}
		meaningful = true
		if isModuleOutputRef(ref) {
			ln, ok := resolveModuleOutputResource(ref, "aws_lb_listener", idx, resources, 0)
			if !ok {
				return planResource{}, false
			}
			if !seen[ln.address] {
				seen[ln.address] = true
				hits = append(hits, ln)
			}
			continue
		}
		if strings.Contains(ref, "aws_lb_listener.") {
			found := false
			for _, r := range resources {
				if r.typ != "aws_lb_listener" || !listenerRefPointsTo(ref, r, ruleMod) {
					continue
				}
				found = true
				if !seen[r.address] {
					seen[r.address] = true
					hits = append(hits, r)
				}
			}
			if !found {
				return planResource{}, false
			}
			continue
		}
		return planResource{}, false
	}
	if !meaningful || len(hits) != 1 {
		return planResource{}, false
	}
	return hits[0], true
}

func listenerRefPointsTo(ref string, ln planResource, ruleMod string) bool {
	_, _, name, ok := splitResourceAddress(ln.address)
	if !ok || !containsManagedResource(ref, "aws_lb_listener", name) {
		return false
	}
	lnMod, _, _, _ := splitResourceAddress(ln.address)
	if strings.HasPrefix(ref, "module.") {
		return lnMod != "" && strings.HasPrefix(ref, lnMod+".")
	}
	return lnMod == ruleMod
}

// frontedService is a container_service reached from a public LB, with the
// transport for the LB→service hop.
type frontedService struct {
	el        *Element
	transport string
}

func servicesFronted(lb planResource, resources []planResource, elements []*Element, idx configIndex, warnings *[]string) []frontedService {
	mod, _, _, ok := splitResourceAddress(lb.address)
	if !ok {
		return nil
	}
	modEls := servicesFrontedByModule(lb, resources, elements, idx)
	// Ambiguity applies only to the module-ALB path (unchanged).
	if len(modEls) > 1 {
		*warnings = append(*warnings, "ambiguous service behind "+lb.address)
		modEls = nil
	}

	var plainHits []frontedService
	var unresolved bool
	// Plain path only when this LB is not a terraform-aws-modules/alb call.
	if len(targetGroupKeys(idx.callConstant(mod, "listeners"))) == 0 {
		plainHits, unresolved = servicesFrontedByPlain(lb, resources, elements, idx)
		if unresolved {
			*warnings = append(*warnings, "unresolvable target group behind "+lb.address)
		}
	}

	modTransport := targetTransport(lb, resources, idx)
	var out []frontedService
	seen := map[string]bool{}
	for _, el := range modEls {
		k := el.canonicalKey()
		out = append(out, frontedService{el: el, transport: modTransport})
		seen[k] = true
	}
	for _, hit := range plainHits {
		k := hit.el.canonicalKey()
		if seen[k] {
			continue // keep module result
		}
		seen[k] = true
		out = append(out, hit)
	}
	return out
}

// servicesFrontedByModule links an ALB to ECS via terraform-aws-modules/alb
// shape: module listeners[*].forward.target_group_key and sibling module
// calls that reference target_groups["key"].
func servicesFrontedByModule(lb planResource, resources []planResource, elements []*Element, idx configIndex) []*Element {
	mod, _, _, ok := splitResourceAddress(lb.address)
	if !ok {
		return nil
	}
	keys := targetGroupKeys(idx.callConstant(mod, "listeners"))
	if len(keys) == 0 {
		return nil
	}
	var hits []*Element
	for _, key := range keys {
		needle := "target_groups[\"" + key + "\"]"
		for module, set := range idx.calls {
			mentioned := false
			for _, refs := range set.refs {
				for _, ref := range refs {
					if strings.Contains(ref, mod+".") || strings.Contains(ref, mod+"[") || strings.HasPrefix(ref, mod) {
						if strings.Contains(ref, needle) {
							mentioned = true
						}
					}
				}
			}
			if !mentioned {
				continue
			}
			hits = append(hits, elementsUnder(elements, module, "container_service")...)
		}
	}
	return uniqueElements(hits)
}

// servicesFrontedByPlain links a public aws_lb to ECS services using plain
// resources: listener/rule forward → aws_lb_target_group ← ecs_service.load_balancer.
// Multiple attached services are all returned (not ambiguous).
func servicesFrontedByPlain(lb planResource, resources []planResource, elements []*Element, idx configIndex) ([]frontedService, bool) {
	tgs, unresolved := plainListenerTargetGroups(lb, resources, idx)
	if len(tgs) == 0 {
		return nil, unresolved
	}
	return ecsServicesOnTargetGroups(tgs, resources, elements, idx), unresolved
}

// plainListenerTargetGroups resolves aws_lb_target_group resources named by
// forward actions on this LB's listeners and listener rules. Cognito/OIDC
// authenticate steps are ignored; only forward targets count. Unresolvable
// forwards (var / data / module output / literal ARN) set unresolved.
func plainListenerTargetGroups(lb planResource, resources []planResource, idx configIndex) ([]planResource, bool) {
	lbMod, _, _, ok := splitResourceAddress(lb.address)
	if !ok {
		return nil, false
	}
	var out []planResource
	seen := map[string]bool{}
	unresolved := false
	add := func(tg planResource) {
		if seen[tg.address] {
			return
		}
		seen[tg.address] = true
		out = append(out, tg)
	}
	for _, ln := range listenersFor(lb, resources, idx) {
		if u := collectPlainTargetGroups(ln.address, "default_action", asList(ln.values["default_action"]), resources, idx, lbMod, add); u {
			unresolved = true
		}
		for _, rule := range listenerRulesFor(ln, resources, idx) {
			if u := collectPlainTargetGroups(rule.address, "action", asList(rule.values["action"]), resources, idx, lbMod, add); u {
				unresolved = true
			}
		}
	}
	return out, unresolved
}

func collectPlainTargetGroups(addr, attr string, valueActions []any, resources []planResource, idx configIndex, lbMod string, add func(planResource)) bool {
	key, ok := resourceKey(addr)
	if !ok {
		return false
	}
	raw := idx.resources[key].raw[attr]
	refs, unresolved, sawForward := forwardTargetGroupRefs(raw)
	if !sawForward {
		if valueActionsHaveForward(valueActions) {
			// Values show a forward but configuration has no forward expression
			// we can attribute — do not guess from literal ARNs.
			return true
		}
		return false
	}
	for _, ref := range refs {
		tg, ok := targetGroupInModule(ref, resources, lbMod)
		if !ok {
			unresolved = true
			continue
		}
		add(tg)
	}
	return unresolved
}

// forwardTargetGroupRefs walks listener/rule action expressions and returns
// aws_lb_target_group references from forward actions only.
func forwardTargetGroupRefs(raw any) (refs []string, unresolved, sawForward bool) {
	for _, m := range exprActionMaps(raw) {
		if !exprIsForwardAction(m) {
			continue
		}
		sawForward = true
		var part []string
		if v, ok := m["target_group_arn"]; ok {
			collectRefs(v, &part)
		}
		if v, ok := m["forward"]; ok {
			collectRefs(v, &part)
		}
		if len(part) == 0 {
			unresolved = true
			continue
		}
		gotTG := false
		for _, ref := range part {
			switch {
			case strings.Contains(ref, "aws_lb_target_group."):
				refs = append(refs, ref)
				gotTG = true
			case unresolvableTargetGroupRef(ref):
				unresolved = true
			}
		}
		if !gotTG {
			unresolved = true
		}
	}
	return uniqueStrings(refs), unresolved, sawForward
}

func exprActionMaps(raw any) []map[string]any {
	var out []map[string]any
	for _, item := range asList(raw) {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func exprIsForwardAction(m map[string]any) bool {
	if strings.EqualFold(exprStringConstant(m["type"]), "forward") {
		return true
	}
	if _, ok := m["forward"]; ok {
		return true
	}
	if _, ok := m["target_group_arn"]; ok {
		// Legacy shape: target_group_arn without type, or type elsewhere.
		// Exclude authenticate-only blocks that happen to nest unrelated fields.
		if exprIsAuthAction(m) {
			return false
		}
		return true
	}
	return false
}

func exprIsAuthAction(m map[string]any) bool {
	t := strings.ToLower(exprStringConstant(m["type"]))
	if t == "authenticate-cognito" || t == "authenticate-oidc" {
		return true
	}
	_, hasCog := m["authenticate_cognito"]
	_, hasOIDC := m["authenticate_oidc"]
	return hasCog || hasOIDC
}

func exprStringConstant(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		if s, ok := t["constant_value"].(string); ok {
			return s
		}
	}
	return ""
}

func valueActionsHaveForward(actions []any) bool {
	for _, a := range actions {
		m, ok := a.(map[string]any)
		if !ok {
			continue
		}
		t := strings.ToLower(stringAttr(m["type"]))
		if t == "forward" || stringAttr(m["target_group_arn"]) != "" || len(asList(m["forward"])) > 0 {
			return true
		}
	}
	return false
}

func unresolvableTargetGroupRef(ref string) bool {
	if strings.Contains(ref, "aws_lb_target_group.") {
		return false
	}
	if strings.HasPrefix(ref, "var.") || strings.Contains(ref, ".var.") {
		return true
	}
	if strings.HasPrefix(ref, "data.") || strings.Contains(ref, ".data.") {
		return true
	}
	// Module output (module.x.out) rather than module.x.aws_lb_target_group.y.
	if strings.HasPrefix(ref, "module.") && !strings.Contains(ref, ".aws_lb_target_group.") {
		return true
	}
	return false
}

func targetGroupInModule(ref string, resources []planResource, lbMod string) (planResource, bool) {
	var hits []planResource
	for _, r := range resources {
		if r.typ != "aws_lb_target_group" {
			continue
		}
		rMod, _, name, ok := splitResourceAddress(r.address)
		if !ok || rMod != lbMod || !containsResource(ref, "aws_lb_target_group", name) {
			continue
		}
		if strings.HasPrefix(ref, "module.") {
			if rMod == "" || !strings.HasPrefix(ref, rMod+".") {
				continue
			}
		}
		hits = append(hits, r)
	}
	if len(hits) != 1 {
		return planResource{}, false
	}
	return hits[0], true
}

func ecsServicesOnTargetGroups(tgs []planResource, resources []planResource, elements []*Element, idx configIndex) []frontedService {
	var hits []frontedService
	seen := map[string]bool{}
	for _, svc := range resources {
		if svc.typ != "aws_ecs_service" {
			continue
		}
		svcMod, _, _, ok := splitResourceAddress(svc.address)
		if !ok {
			continue
		}
		refs := idx.attrRefs(svc.address, "load_balancer")
		if len(refs) == 0 {
			continue
		}
		var attached []planResource
		for _, tg := range tgs {
			tgMod, _, name, ok := splitResourceAddress(tg.address)
			if !ok || tgMod != svcMod {
				// In-module refs are relative (no module. prefix); require the
				// service and target group to share a module address.
				continue
			}
			for _, ref := range refs {
				if !containsResource(ref, "aws_lb_target_group", name) {
					continue
				}
				if strings.HasPrefix(ref, "module.") {
					if tgMod == "" || !strings.HasPrefix(ref, tgMod+".") {
						continue
					}
				}
				attached = append(attached, tg)
				break
			}
		}
		if len(attached) == 0 {
			continue
		}
		el := elementForAddress(svc.address, elements)
		if el == nil || el.Kind != "container_service" {
			continue
		}
		k := el.canonicalKey()
		if seen[k] {
			continue
		}
		seen[k] = true
		hits = append(hits, frontedService{el: el, transport: transportFromTargetGroups(attached)})
	}
	return hits
}

// transportFromTargetGroups: HTTP → plaintext (wins); else HTTPS/TLS → tls;
// else unknown.
func transportFromTargetGroups(tgs []planResource) string {
	transport := "unknown"
	for _, r := range tgs {
		switch strings.ToUpper(stringAttr(r.values["protocol"])) {
		case "HTTP":
			return "plaintext"
		case "HTTPS", "TLS":
			transport = "tls"
		}
	}
	return transport
}

func targetGroupKeys(constant any) []string {
	m, ok := constant.(map[string]any)
	if !ok {
		return nil
	}
	var keys []string
	for _, raw := range m {
		lm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		fwd, ok := lm["forward"].(map[string]any)
		if !ok {
			continue
		}
		if k, ok := fwd["target_group_key"].(string); ok && k != "" {
			keys = append(keys, k)
		}
	}
	return uniqueStrings(keys)
}

func targetTransport(lb planResource, resources []planResource, idx configIndex) string {
	mod, _, _, ok := splitResourceAddress(lb.address)
	if !ok {
		return "unknown"
	}
	keys := targetGroupKeys(idx.callConstant(mod, "listeners"))
	transport := "unknown"
	if len(keys) > 0 {
		for _, r := range underType(resources, mod, "aws_lb_target_group") {
			key := forEachKey(r.address)
			if !containsString(keys, key) {
				continue
			}
			switch strings.ToUpper(stringAttr(r.values["protocol"])) {
			case "HTTP":
				return "plaintext"
			case "HTTPS", "TLS":
				transport = "tls"
			}
		}
		return transport
	}
	// Plain aws_lb path: protocol from listener-forwarded target groups.
	tgs, _ := plainListenerTargetGroups(lb, resources, idx)
	for _, r := range tgs {
		switch strings.ToUpper(stringAttr(r.values["protocol"])) {
		case "HTTP":
			return "plaintext"
		case "HTTPS", "TLS":
			transport = "tls"
		}
	}
	return transport
}

func forEachKey(address string) string {
	i := strings.LastIndex(address, `["`)
	if i < 0 {
		return ""
	}
	rest := address[i+2:]
	j := strings.Index(rest, `"]`)
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func elementsUnder(elements []*Element, module, kind string) []*Element {
	prefix := module + "."
	var out []*Element
	for _, el := range elements {
		if el.Kind != kind || len(el.Evidence.Addresses) != 1 {
			continue
		}
		if strings.HasPrefix(el.Evidence.Addresses[0], prefix) {
			out = append(out, el)
		}
	}
	return out
}

// taskDefinitionsInModule returns aws_ecs_task_definition resources in module
// (root when module == ""), using sameModule so sibling modules are excluded.
func taskDefinitionsInModule(resources []planResource, module string) []planResource {
	var out []planResource
	for _, r := range resources {
		if r.typ == "aws_ecs_task_definition" && sameModule(r.address, module) {
			out = append(out, r)
		}
	}
	return out
}

// taskAddress returns the sole task definition address in module, or "" when
// zero or many (Bedrock and other callers that still require uniqueness).
func taskAddress(resources []planResource, module string) string {
	tasks := taskDefinitionsInModule(resources, module)
	if len(tasks) != 1 {
		return ""
	}
	return tasks[0].address
}

// serviceTaskDefinition resolves svc.task_definition to one plan resource.
// Prefers configuration references; falls back to a sole task def in the same
// module (byte-compatible with the pre-B-44 single-task path). Ok=false when
// the service's task definition cannot be resolved uniquely.
func serviceTaskDefinition(svc planResource, resources []planResource, idx configIndex) (planResource, bool) {
	mod, _, _, _ := splitResourceAddress(svc.address)
	refs := idx.attrRefs(svc.address, "task_definition")
	seen := map[string]bool{}
	var found []planResource
	for _, ref := range refs {
		for _, r := range resources {
			if r.typ != "aws_ecs_task_definition" || seen[r.address] {
				continue
			}
			_, _, name, ok := splitResourceAddress(r.address)
			if !ok || !sameModule(r.address, mod) {
				continue
			}
			// Boundary match only (typ.name, then . / [ / end) so app does not
			// steal refs aimed at app_worker. Full-address strings.Contains is
			// wrong for that prefix case.
			if containsResource(ref, "aws_ecs_task_definition", name) {
				found = append(found, r)
				seen[r.address] = true
			}
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	if len(found) > 1 {
		return planResource{}, false
	}
	tasks := taskDefinitionsInModule(resources, mod)
	if len(tasks) == 1 {
		return tasks[0], true
	}
	return planResource{}, false
}

// secretElementsFromValueFrom resolves a container secrets valueFrom to secret
// store elements. module is the task definition's module path ("" = root).
// module.* refs use elementsFromRefs; unqualified refs resolve only within
// module (root↔root, module.x↔module.x). Literal ARNs match existing elements only.
func secretElementsFromValueFrom(ref, module string, resources []planResource, elements []*Element) ([]*Element, bool) {
	if ref == "" {
		return nil, false
	}
	if strings.HasPrefix(ref, "module.") {
		hits, amb := elementsFromRefs([]string{ref}, resources, elements, "aws_secretsmanager_secret")
		if amb {
			return nil, true
		}
		if len(hits) == 1 {
			return hits, false
		}
		if len(hits) > 1 {
			return nil, true
		}
	} else if !strings.HasPrefix(ref, "arn:") {
		// Unqualified address: same module only, boundary match on typ.name.
		var matched []*Element
		for _, r := range resources {
			if r.typ != "aws_secretsmanager_secret" || !sameModule(r.address, module) {
				continue
			}
			_, _, name, ok := splitResourceAddress(r.address)
			if !ok || !containsResource(ref, "aws_secretsmanager_secret", name) {
				continue
			}
			for _, el := range elements {
				if el.Kind == "secret_store" && len(el.Evidence.Addresses) == 1 && el.Evidence.Addresses[0] == r.address {
					matched = append(matched, el)
				}
			}
		}
		matched = uniqueElements(matched)
		if len(matched) == 1 {
			return matched, false
		}
		if len(matched) > 1 {
			return nil, true
		}
	}
	// Literal ARN: match only an existing secret_store element whose backing
	// resource already has a known ARN (or SM name) that covers this value.
	// Never invent elements; unknown/computed ARN → omit (no guess).
	if strings.HasPrefix(ref, "arn:") {
		matched := secretElementsMatchingLiteralARN(ref, resources, elements)
		if len(matched) == 1 {
			return matched, false
		}
		if len(matched) > 1 {
			return nil, true
		}
	}
	return nil, false
}

// secretElementsMatchingLiteralARN finds existing secret_store elements for a
// literal valueFrom ARN. Matches aws_secretsmanager_secret / aws_ssm_parameter
// when the plan already carries a known ARN equal to ref, or (Secrets Manager
// only) a known name matching the ARN name segment (incl. -?????? / -AbCdEf).
// Resources with after_unknown.arn are skipped — no guess from name alone.
func secretElementsMatchingLiteralARN(ref string, resources []planResource, elements []*Element) []*Element {
	var matched []*Element
	for _, el := range elements {
		if el.Kind != "secret_store" || len(el.Evidence.Addresses) != 1 {
			continue
		}
		addr := el.Evidence.Addresses[0]
		var r *planResource
		for i := range resources {
			if resources[i].address == addr {
				r = &resources[i]
				break
			}
		}
		if r == nil {
			continue
		}
		switch r.typ {
		case "aws_secretsmanager_secret", "aws_ssm_parameter":
		default:
			continue
		}
		if attrAfterUnknown(*r, "arn") {
			continue
		}
		if arn, ok := r.values["arn"].(string); ok && arn != "" && arn == ref {
			matched = append(matched, el)
			continue
		}
		if r.typ != "aws_secretsmanager_secret" {
			continue
		}
		name, _ := r.values["name"].(string)
		if name == "" {
			continue
		}
		parts := strings.SplitN(ref, ":", 6)
		if len(parts) < 6 || parts[2] != "secretsmanager" {
			continue
		}
		rest := parts[5]
		const prefix = "secret:"
		if !strings.HasPrefix(rest, prefix) {
			continue
		}
		namePat := rest[len(prefix):]
		if isSecretNameSuffixForm(namePat) && secretNamePatternMatches(namePat, name) {
			matched = append(matched, el)
		}
	}
	return uniqueElements(matched)
}

type iamStatement struct {
	actions      []string
	notActions   []string
	resources    []any
	notResources []any
	allow        bool
	condition    bool
	doc          string
}

// roleDocuments returns identity-policy documents for the given roles and
// whether any identity-policy source on those roles is unknown at plan time.
//
// Sources (union): aws_iam_role_policy_attachment → aws_iam_policy,
// aws_iam_policy_attachment (roles=… only; users/groups ignored — no workload
// graph for them), aws_iam_role_policy_attachments_exclusive,
// aws_iam_role_policies_exclusive, aws_iam_role_policy,
// aws_iam_role.inline_policy (only when config declares blocks), and
// aws_iam_role.managed_policy_arns in-plan aws_iam_policy refs.
//
// For each source: data.aws_iam_policy_document refs win; else a known policy
// JSON string is parsed into a synthetic doc; else the source is unknown.
// Bare after_unknown.inline_policy / managed_policy_arns with no config entries
// are ignored (provider-computed noise on empty roles).
func roleDocuments(module string, roleRefs []string, resources, data []planResource, idx configIndex) (docs []planResource, unknown bool, warnings []string) {
	roles := namedResources(roleRefs, "aws_iam_role")
	if len(roles) == 0 {
		return nil, false, nil
	}
	var out []planResource
	for _, att := range resources {
		if att.typ != "aws_iam_role_policy_attachment" || !sameModule(att.address, module) {
			continue
		}
		matched, unk := matchRoleAttr(module, att, "role", roles, resources, idx)
		if unk {
			unknown = true
		}
		if len(matched) == 0 {
			continue
		}
		got, unk := resolveAttachedPolicyARN(att, "policy_arn", module, resources, data, idx)
		out = append(out, got...)
		if unk {
			unknown = true
			warnings = append(warnings, unresolvedPolicyWarnings(module, matched, att, "policy_arn")...)
		}
	}
	got, unk, w := policyAttachmentDocs(module, roles, resources, data, idx)
	out = append(out, got...)
	warnings = append(warnings, w...)
	if unk {
		unknown = true
	}
	got, unk, w = rolePolicyAttachmentsExclusiveDocs(module, roles, resources, data, idx)
	out = append(out, got...)
	warnings = append(warnings, w...)
	if unk {
		unknown = true
	}
	got, unk = rolePoliciesExclusiveDocs(module, roles, resources, data, idx)
	out = append(out, got...)
	if unk {
		unknown = true
	}
	for _, rp := range resources {
		if rp.typ != "aws_iam_role_policy" || !sameModule(rp.address, module) {
			continue
		}
		matched, unk := matchRoleAttr(module, rp, "role", roles, resources, idx)
		if unk {
			unknown = true
		}
		if len(matched) == 0 {
			continue
		}
		got, unk := resolvePolicyContent(rp, "policy", module, data, resources, idx)
		out = append(out, got...)
		if unk {
			unknown = true
		}
	}
	for _, role := range resources {
		if role.typ != "aws_iam_role" || !sameModule(role.address, module) {
			continue
		}
		if !overlaps([]string{localTypeName(role.address)}, roles) {
			continue
		}
		got, unk := roleInlinePolicyDocs(role, module, resources, data, idx)
		out = append(out, got...)
		if unk {
			unknown = true
		}
		got, unk, w = roleManagedPolicyDocs(role, module, resources, data, idx)
		out = append(out, got...)
		warnings = append(warnings, w...)
		if unk {
			unknown = true
		}
	}
	return uniqueResources(out), unknown, warnings
}

// resolveAttachedPolicyARN resolves one attachment-like policy_arn / list
// attribute the same way aws_iam_role_policy_attachment does.
func resolveAttachedPolicyARN(holder planResource, arnAttr, module string, resources, data []planResource, idx configIndex) (docs []planResource, unknown bool) {
	polNames := namedResources(idx.attrRefs(holder.address, arnAttr), "aws_iam_policy")
	if len(polNames) == 0 {
		// Customer-managed and unrecognised AWS-managed ARNs are unknown.
		// Allowlisted and known-wide AWS-managed ARNs are recognised without
		// an in-plan document. An unknown ARN with no constant matches unread.
		if unreadableManagedPolicyARN(holder, arnAttr, idx) {
			return nil, true
		}
		if attrAfterUnknown(holder, arnAttr) && idx.attrConstant(holder.address, arnAttr) == nil {
			return nil, true
		}
		return nil, false
	}
	for _, polName := range polNames {
		pol, ok := findModuleResource(resources, module, "aws_iam_policy", polName)
		if !ok {
			unknown = true
			continue
		}
		got, unk := resolvePolicyContent(pol, "policy", module, data, resources, idx)
		docs = append(docs, got...)
		if unk {
			unknown = true
		}
	}
	return docs, unknown
}

// policyAttachmentDocs reads aws_iam_policy_attachment for the queried roles.
// Only the `roles` argument is considered (users/groups have no workload graph).
//
// Unknown-roles rule: when `roles` is after_unknown, configuration references
// name the roles the attachment could apply to — each overlapping role gets an
// unknown identity-policy source (scope omitted). If those references cannot
// be determined, every queried role in this module is marked unknown.
func policyAttachmentDocs(module string, roles []string, resources, data []planResource, idx configIndex) (docs []planResource, unknown bool, warnings []string) {
	for _, att := range resources {
		if att.typ != "aws_iam_policy_attachment" || !sameModule(att.address, module) {
			continue
		}
		if attrAfterUnknown(att, "roles") {
			roleNames := namedResources(idx.attrRefs(att.address, "roles"), "aws_iam_role")
			if len(roleNames) == 0 {
				unknown = true
				continue
			}
			if overlaps(roleNames, roles) {
				unknown = true
			}
			continue
		}
		matched, unk := matchRoleAttr(module, att, "roles", roles, resources, idx)
		if unk {
			unknown = true
		}
		if len(matched) == 0 {
			continue
		}
		got, unk := resolveAttachedPolicyARN(att, "policy_arn", module, resources, data, idx)
		docs = append(docs, got...)
		if unk {
			unknown = true
			warnings = append(warnings, unresolvedPolicyWarnings(module, matched, att, "policy_arn")...)
		}
	}
	return docs, unknown, warnings
}

func rolePolicyAttachmentsExclusiveDocs(module string, roles []string, resources, data []planResource, idx configIndex) (docs []planResource, unknown bool, warnings []string) {
	for _, ex := range resources {
		if ex.typ != "aws_iam_role_policy_attachments_exclusive" || !sameModule(ex.address, module) {
			continue
		}
		matched, unk := matchRoleAttr(module, ex, "role_name", roles, resources, idx)
		if unk {
			unknown = true
		}
		if len(matched) == 0 {
			continue
		}
		got, unk := resolveAttachedPolicyARN(ex, "policy_arns", module, resources, data, idx)
		docs = append(docs, got...)
		if unk {
			unknown = true
			warnings = append(warnings, unresolvedPolicyWarnings(module, matched, ex, "policy_arns")...)
		}
	}
	return docs, unknown, warnings
}

// rolePoliciesExclusiveDocs reads aws_iam_role_policies_exclusive: each
// policy_names entry must match an aws_iam_role_policy on that role in the
// plan. A name with no matching inline policy → unknown source.
func rolePoliciesExclusiveDocs(module string, roles []string, resources, data []planResource, idx configIndex) (docs []planResource, unknown bool) {
	for _, ex := range resources {
		if ex.typ != "aws_iam_role_policies_exclusive" || !sameModule(ex.address, module) {
			continue
		}
		matched, unk := matchRoleAttr(module, ex, "role_name", roles, resources, idx)
		if unk {
			unknown = true
		}
		if len(matched) == 0 {
			continue
		}
		if attrAfterUnknown(ex, "policy_names") && len(exclusivePolicyNames(ex, idx)) == 0 {
			unknown = true
			continue
		}
		for _, want := range exclusivePolicyNames(ex, idx) {
			rp, ok := findRolePolicyByName(resources, module, matched, want, idx)
			if !ok {
				unknown = true
				continue
			}
			got, unk := resolvePolicyContent(rp, "policy", module, data, resources, idx)
			docs = append(docs, got...)
			if unk {
				unknown = true
			}
		}
	}
	return docs, unknown
}

// matchRoleAttr decides which queried roles (terraform local names) an
// attachment-like role / roles / role_name attribute applies to.
//
// References to aws_iam_role.* attach as before. Literal role name strings:
//   - equal a queried role's known plan `name` → attach;
//   - match no role name in the plan → ignore (external role), unless a
//     queried role's name is unknown (name_prefix / computed), in which case
//     that role is marked unknown so scope is omitted rather than understated.
func matchRoleAttr(module string, holder planResource, roleAttr string, queried []string, resources []planResource, idx configIndex) (matched []string, unknown bool) {
	refNames := namedResources(idx.attrRefs(holder.address, roleAttr), "aws_iam_role")
	if overlaps(refNames, queried) {
		for _, q := range queried {
			if overlaps([]string{q}, refNames) {
				matched = append(matched, q)
			}
		}
	}
	for _, lit := range roleAttrLiterals(holder, roleAttr, idx) {
		knownHit := false
		for _, role := range resources {
			if role.typ != "aws_iam_role" || !sameModule(role.address, module) {
				continue
			}
			name, ok := roleKnownIAMName(role, idx)
			if !ok || name != lit {
				continue
			}
			knownHit = true
			local := localTypeName(role.address)
			if overlaps([]string{local}, queried) {
				matched = append(matched, local)
			}
		}
		if knownHit {
			continue
		}
		// Refs that name some other role: this literal is that role's name,
		// not an unknown name for the roles being queried. Applying it here
		// dropped authz_scope for every role in the plan when one attachment
		// used a known .name string and name_prefix was after_unknown.
		if len(refNames) > 0 && !overlaps(refNames, queried) {
			continue
		}
		// Literal matches no known role name in the plan.
		for _, q := range queried {
			role, ok := findModuleResource(resources, module, "aws_iam_role", q)
			if !ok {
				continue
			}
			if _, ok := roleKnownIAMName(role, idx); !ok {
				unknown = true
			}
		}
	}
	return uniqueStrings(matched), unknown
}

func roleAttrLiterals(holder planResource, roleAttr string, idx configIndex) []string {
	var out []string
	appendLit := func(v any) {
		switch t := v.(type) {
		case string:
			if s := strings.TrimSpace(t); s != "" {
				out = append(out, s)
			}
		case []any:
			for _, item := range t {
				if s, ok := item.(string); ok {
					if s = strings.TrimSpace(s); s != "" {
						out = append(out, s)
					}
				}
			}
		}
	}
	appendLit(holder.values[roleAttr])
	appendLit(idx.attrConstant(holder.address, roleAttr))
	return uniqueStrings(out)
}

// roleKnownIAMName returns the role's AWS name when known at plan time.
// A known name string wins over after_unknown name_prefix (the AWS provider
// leaves name_prefix unknown when name is set). name_prefix or an unknown
// name with no name string → not ok.
func roleKnownIAMName(role planResource, idx configIndex) (string, bool) {
	if !attrAfterUnknown(role, "name") {
		if s, ok := role.values["name"].(string); ok && strings.TrimSpace(s) != "" {
			return s, true
		}
		if s, ok := idx.attrConstant(role.address, "name").(string); ok && strings.TrimSpace(s) != "" {
			return s, true
		}
	}
	return "", false
}

func qualifiedRole(module, local string) string {
	if module == "" {
		return "aws_iam_role." + local
	}
	return module + ".aws_iam_role." + local
}

func unresolvedPolicyWarnings(module string, roles []string, holder planResource, attr string) []string {
	var out []string
	for _, role := range roles {
		out = append(out, "authz_scope omitted for "+qualifiedRole(module, role)+": "+holder.address+" "+attr+" is not an in-plan policy")
	}
	return out
}

// awsManagedPolicyAllowlist is the only AWS-managed policy ARNs that do not
// make a role's authz_scope unknown. Each grants no s3, secretsmanager, ssm,
// kms, rds, rds-db, dynamodb, or bedrock data-plane action:
//
//   - service-role/AmazonECSTaskExecutionRolePolicy: ECR image pull
//     (ecr:GetAuthorizationToken, BatchGetImage, …) and logs:CreateLogStream /
//     logs:PutLogEvents. Task-definition secrets need a separate policy.
//   - CloudWatchLogsFullAccess: logs:* plus cloudwatch:GenerateQuery. Log
//     administration, not object, secret, or database access.
//   - AWSXRayDaemonWriteAccess: xray:PutTraceSegments, PutTelemetryRecords,
//     and GetSampling*. Trace upload only.
//
// Every other arn:aws:iam::aws:policy/ ARN (AmazonS3FullAccess,
// AmazonBedrockFullAccess, AmazonRDSFullAccess, …) is unreadable here and
// omits scope on that role.
var awsManagedPolicyAllowlist = map[string]struct{}{
	"arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy": {},
	"arn:aws:iam::aws:policy/CloudWatchLogsFullAccess":                      {},
	"arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess":                      {},
}

// iamWideAll marks a known-wide AWS managed policy that grants Resource "*"
// on every Fray data-plane service we derive authz_scope for.
const iamWideAll = "*"

const (
	iamServiceS3             = "s3"
	iamServiceSecretsManager = "secretsmanager"
	iamServiceSSM            = "ssm"
	iamServiceKMS            = "kms"
	iamServiceRDS            = "rds"
	iamServiceRDSDB          = "rds-db"
	iamServiceDynamoDB       = "dynamodb"
	iamServiceBedrock        = "bedrock"
	iamServiceSQS            = "sqs"
	iamServiceSNS            = "sns"
)

// knownWideAWSManagedPolicies maps AWS-managed ARNs we recognise to the
// data-plane services they grant on Resource "*". These are not in-plan
// documents but still widen IAM-derived authz_scope to account on matching
// flows (account is the broadest IAM scope; inline narrow grants never narrow
// below a known-wide attachment on the same role).
//
//   - AmazonBedrockFullAccess: bedrock:* and bedrock-agent* on "*".
//   - AmazonS3FullAccess: s3:* on bucket and object ARNs (account-wide S3).
//   - SecretsManagerReadWrite: secretsmanager:* on "*".
//   - AdministratorAccess: Action "*" on Resource "*" (all services below).
var knownWideAWSManagedPolicies = map[string][]string{
	"arn:aws:iam::aws:policy/AmazonBedrockFullAccess":      {iamServiceBedrock},
	"arn:aws:iam::aws:policy/AmazonDynamoDBFullAccess":     {iamServiceDynamoDB},
	"arn:aws:iam::aws:policy/AmazonDynamoDBReadOnlyAccess": {iamServiceDynamoDB},
	"arn:aws:iam::aws:policy/AmazonS3FullAccess":           {iamServiceS3},
	"arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess":       {iamServiceS3},
	"arn:aws:iam::aws:policy/SecretsManagerReadWrite":      {iamServiceSecretsManager},
	"arn:aws:iam::aws:policy/AmazonSQSFullAccess":          {iamServiceSQS},
	"arn:aws:iam::aws:policy/AmazonSNSFullAccess":          {iamServiceSNS},
	"arn:aws:iam::aws:policy/AdministratorAccess":          {iamWideAll},
}

func awsManagedPolicyAllowed(arn string) bool {
	_, ok := awsManagedPolicyAllowlist[strings.TrimSpace(arn)]
	return ok
}

func awsManagedPolicyKnownWide(arn string) ([]string, bool) {
	svcs, ok := knownWideAWSManagedPolicies[strings.TrimSpace(arn)]
	return svcs, ok
}

func knownWideCovers(services []string, service string) bool {
	for _, s := range services {
		if s == iamWideAll || s == service {
			return true
		}
	}
	return false
}

// unreadableManagedPolicyARN reports a constant policy ARN whose document is
// not in the plan and is neither allowlisted nor a known-wide AWS managed policy.
func unreadableManagedPolicyARN(holder planResource, arnAttr string, idx configIndex) bool {
	vals := append(policyARNStrings(holder.values[arnAttr]), policyARNStrings(idx.attrConstant(holder.address, arnAttr))...)
	for _, s := range vals {
		if awsManagedPolicyAllowed(s) {
			continue
		}
		if _, wide := awsManagedPolicyKnownWide(s); wide {
			continue
		}
		return true
	}
	return false
}

// roleKnownWideGrant reports whether a matched role carries a known-wide
// AWS-managed policy ARN for service (attachments or managed_policy_arns).
func roleKnownWideGrant(module string, roleRefs []string, resources []planResource, idx configIndex, service string) (cause string, ok bool) {
	roles := namedResources(roleRefs, "aws_iam_role")
	if len(roles) == 0 {
		return "", false
	}
	for _, att := range resources {
		if att.typ != "aws_iam_role_policy_attachment" || !sameModule(att.address, module) {
			continue
		}
		matched, _ := matchRoleAttr(module, att, "role", roles, resources, idx)
		if len(matched) == 0 {
			continue
		}
		for _, arn := range policyARNStringsOnHolder(att, "policy_arn", idx) {
			if svcs, wide := awsManagedPolicyKnownWide(arn); wide && knownWideCovers(svcs, service) {
				return att.address, true
			}
		}
	}
	for _, role := range resources {
		if role.typ != "aws_iam_role" || !sameModule(role.address, module) {
			continue
		}
		if !overlaps([]string{localTypeName(role.address)}, roles) {
			continue
		}
		for _, arn := range policyARNStringsOnHolder(role, "managed_policy_arns", idx) {
			if svcs, wide := awsManagedPolicyKnownWide(arn); wide && knownWideCovers(svcs, service) {
				return role.address + " managed_policy_arns", true
			}
		}
	}
	return "", false
}

func policyARNStringsOnHolder(holder planResource, arnAttr string, idx configIndex) []string {
	return append(policyARNStrings(holder.values[arnAttr]), policyARNStrings(idx.attrConstant(holder.address, arnAttr))...)
}

// widenScopeWithKnownWide returns account scope when wideCause is set and
// account is broader than the derived scope (or derived scope is empty).
func widenScopeWithKnownWide(scope, cause, wideCause string) (outScope string, grants []string, outCause string) {
	if wideCause == "" {
		if scope == "" {
			return "", nil, ""
		}
		return scope, normalizeAuthzGrants(scope), cause
	}
	if scope == "" || authzRank["account"] > authzRank[scope] {
		return "account", normalizeAuthzGrants("account"), wideCause
	}
	return scope, normalizeAuthzGrants(scope), cause
}

func omittedScopeRole(module string, roleRefs []string) string {
	roles := namedResources(roleRefs, "aws_iam_role")
	if len(roles) != 1 {
		return ""
	}
	return qualifiedRole(module, roles[0])
}

func policyARNStrings(v any) []string {
	switch t := v.(type) {
	case string:
		if s := strings.TrimSpace(t); s != "" {
			return []string{s}
		}
	case []any:
		var out []string
		for _, item := range t {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	}
	return nil
}

func exclusivePolicyNames(ex planResource, idx configIndex) []string {
	var names []string
	for _, ref := range idx.attrRefs(ex.address, "policy_names") {
		if n := namedResources([]string{ref}, "aws_iam_role_policy"); len(n) > 0 {
			names = append(names, n...)
			continue
		}
	}
	appendStrings := func(v any) {
		switch t := v.(type) {
		case string:
			if s := strings.TrimSpace(t); s != "" {
				names = append(names, s)
			}
		case []any:
			for _, item := range t {
				if s, ok := item.(string); ok {
					if s = strings.TrimSpace(s); s != "" {
						names = append(names, s)
					}
				}
			}
		}
	}
	appendStrings(ex.values["policy_names"])
	appendStrings(idx.attrConstant(ex.address, "policy_names"))
	return uniqueStrings(names)
}

func findRolePolicyByName(resources []planResource, module string, roleNames []string, want string, idx configIndex) (planResource, bool) {
	for _, rp := range resources {
		if rp.typ != "aws_iam_role_policy" || !sameModule(rp.address, module) {
			continue
		}
		matched, _ := matchRoleAttr(module, rp, "role", roleNames, resources, idx)
		if len(matched) == 0 {
			continue
		}
		if localTypeName(rp.address) == want {
			return rp, true
		}
		if name, _ := rp.values["name"].(string); name == want {
			return rp, true
		}
		if name, _ := idx.attrConstant(rp.address, "name").(string); name == want {
			return rp, true
		}
	}
	return planResource{}, false
}

// resolvePolicyContent reads holder.policyAttr: data.aws_iam_policy_document
// refs first, else a known JSON string, else a qualifying root-module
// jsonencode({...}) from .tf when moduleDir was provided at parse time.
func resolvePolicyContent(holder planResource, policyAttr, module string, data, resources []planResource, idx configIndex) (docs []planResource, unknown bool) {
	docNames := namedResources(idx.attrRefs(holder.address, policyAttr), "aws_iam_policy_document")
	if len(docNames) > 0 {
		var found []planResource
		for _, docName := range docNames {
			for _, d := range data {
				if d.typ != "aws_iam_policy_document" || !sameModule(d.address, module) {
					continue
				}
				if dataName(d.address) == docName {
					found = append(found, d)
				}
			}
		}
		if len(found) == 0 {
			return nil, true
		}
		return found, false
	}
	if s, ok := holder.values[policyAttr].(string); ok && strings.TrimSpace(s) != "" {
		syn, ok := syntheticDocFromPolicyJSON(holder.address, s)
		if !ok {
			return nil, true // malformed JSON
		}
		return []planResource{syn}, false
	}
	if syn, ok := resolvePolicyFromHCL(holder.address, holder.address, module, resources, idx); ok {
		return []planResource{syn}, false
	}
	return nil, true
}

func roleInlinePolicyDocs(role planResource, module string, resources, data []planResource, idx configIndex) (docs []planResource, unknown bool) {
	if !hasConfigAttr(idx, role.address, "inline_policy") {
		// Bare after_unknown.inline_policy with no config blocks: ignore.
		return nil, false
	}
	// Data-doc refs anywhere under inline_policy expressions.
	for _, docName := range namedResources(idx.attrRefs(role.address, "inline_policy"), "aws_iam_policy_document") {
		matched := false
		for _, d := range data {
			if d.typ != "aws_iam_policy_document" || !sameModule(d.address, module) {
				continue
			}
			if dataName(d.address) == docName {
				docs = append(docs, d)
				matched = true
			}
		}
		if !matched {
			unknown = true
		}
	}
	vals := asList(role.values["inline_policy"])
	if len(vals) == 0 {
		// Config declares blocks but planned values are absent/unknown.
		if len(docs) == 0 {
			unknown = true
		}
		return docs, unknown
	}
	for i, raw := range vals {
		m, ok := raw.(map[string]any)
		if !ok {
			unknown = true
			continue
		}
		s, _ := m["policy"].(string)
		if strings.TrimSpace(s) == "" {
			if len(namedResources(idx.attrRefs(role.address, "inline_policy"), "aws_iam_policy_document")) == 0 {
				var cause string
				if name, _ := m["name"].(string); name != "" {
					cause = role.address + "#inline_policy." + name
					if syn, ok := resolvePolicyFromHCL(cause, cause, module, resources, idx); ok {
						docs = append(docs, syn)
						continue
					}
				}
				unknown = true
			}
			continue
		}
		var cause string
		if name, _ := m["name"].(string); name != "" {
			cause = role.address + "#inline_policy." + name
		} else {
			cause = role.address + "#inline_policy[" + strconv.Itoa(i) + "]"
		}
		syn, ok := syntheticDocFromPolicyJSON(cause, s)
		if !ok {
			unknown = true
			continue
		}
		docs = append(docs, syn)
	}
	return docs, unknown
}

func roleManagedPolicyDocs(role planResource, module string, resources, data []planResource, idx configIndex) (docs []planResource, unknown bool, warnings []string) {
	if !hasConfigAttr(idx, role.address, "managed_policy_arns") {
		// Bare after_unknown.managed_policy_arns with no config: ignore.
		return nil, false, nil
	}
	polNames := namedResources(idx.attrRefs(role.address, "managed_policy_arns"), "aws_iam_policy")
	for _, polName := range polNames {
		pol, ok := findModuleResource(resources, module, "aws_iam_policy", polName)
		if !ok {
			unknown = true
			continue
		}
		got, unk := resolvePolicyContent(pol, "policy", module, data, resources, idx)
		docs = append(docs, got...)
		if unk {
			unknown = true
		}
	}
	// Allowlisted AWS-managed ARNs are not documents. Any other constant ARN
	// (customer-managed, or a wide AWS-managed policy) omits scope on this role.
	if unreadableManagedPolicyARN(role, "managed_policy_arns", idx) {
		unknown = true
		warnings = append(warnings, unresolvedPolicyWarnings(module, []string{localTypeName(role.address)}, role, "managed_policy_arns")...)
	}
	// If config has managed_policy_arns but nothing resolved to an in-plan
	// policy, and the attribute is after_unknown without only-constant ARNs,
	// mark unknown.
	if len(polNames) == 0 && len(docs) == 0 && attrAfterUnknown(role, "managed_policy_arns") {
		if !managedPolicyArnsOnlyConstants(idx, role.address) {
			unknown = true
		}
	}
	return docs, unknown, warnings
}

func hasConfigAttr(idx configIndex, address, attr string) bool {
	key, ok := resourceKey(address)
	if !ok {
		return false
	}
	set := idx.resources[key]
	if _, ok := set.raw[attr]; ok {
		return true
	}
	if len(set.refs[attr]) > 0 {
		return true
	}
	if _, ok := set.constants[attr]; ok {
		return true
	}
	return false
}

func managedPolicyArnsOnlyConstants(idx configIndex, address string) bool {
	key, ok := resourceKey(address)
	if !ok {
		return false
	}
	raw := idx.resources[key].raw["managed_policy_arns"]
	if raw == nil {
		return false
	}
	// True when every leaf is a constant_value string (no references).
	return exprOnlyConstants(raw) && len(idx.resources[key].refs["managed_policy_arns"]) == 0
}

func exprOnlyConstants(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["constant_value"]; ok {
			return true
		}
		if _, ok := t["references"]; ok {
			return false
		}
		for _, child := range t {
			if !exprOnlyConstants(child) {
				return false
			}
		}
		return true
	case []any:
		if len(t) == 0 {
			return false
		}
		for _, child := range t {
			if !exprOnlyConstants(child) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func findModuleResource(resources []planResource, module, typ, name string) (planResource, bool) {
	for _, r := range resources {
		if r.typ != typ || !sameModule(r.address, module) {
			continue
		}
		if localTypeName(r.address) == name {
			return r, true
		}
	}
	return planResource{}, false
}

func attrAfterUnknown(r planResource, attr string) bool {
	if r.afterUnknown == nil {
		return false
	}
	v, ok := r.afterUnknown[attr]
	if !ok {
		return false
	}
	switch t := v.(type) {
	case bool:
		return t
	default:
		return t != nil
	}
}

// syntheticDocFromPolicyJSON maps an IAM policy JSON string into the statement
// shape docStatements / docDenyStatements already read from data sources.
// Principal is preserved for resource-policy classification; Sid and Version
// are ignored. Malformed JSON → ok=false.
func syntheticDocFromPolicyJSON(cause, raw string) (planResource, bool) {
	var top map[string]any
	if err := json.Unmarshal([]byte(raw), &top); err != nil {
		return planResource{}, false
	}
	var stmts []any
	for _, item := range policyStatementList(top["Statement"]) {
		st, ok := item.(map[string]any)
		if !ok {
			continue
		}
		stmts = append(stmts, normalizeIAMJSONStatement(st))
	}
	return planResource{
		address: cause,
		typ:     "aws_iam_policy_document",
		values:  map[string]any{"statement": stmts},
	}, true
}

func policyStatementList(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	case map[string]any:
		return []any{t}
	default:
		return nil
	}
}

func normalizeIAMJSONStatement(st map[string]any) map[string]any {
	norm := map[string]any{}
	if v, ok := firstKey(st, "Effect", "effect"); ok {
		norm["effect"] = v
	}
	if v, ok := firstKey(st, "Action", "action"); ok {
		norm["actions"] = asStringListAny(v)
	}
	if v, ok := firstKey(st, "NotAction", "not_action", "NotActions", "not_actions"); ok {
		norm["not_actions"] = asStringListAny(v)
	}
	if v, ok := firstKey(st, "Resource", "resource", "Resources", "resources"); ok {
		norm["resources"] = asStringListAny(v)
	}
	if v, ok := firstKey(st, "NotResource", "not_resource", "NotResources", "not_resources"); ok {
		norm["not_resources"] = asStringListAny(v)
	}
	if v, ok := firstKey(st, "Condition", "condition"); ok {
		norm["condition"] = v
	}
	if v, ok := firstKey(st, "Principal", "principal"); ok {
		norm["principal"] = v
	}
	return norm
}

func firstKey(m map[string]any, keys ...string) (any, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v, true
		}
	}
	return nil, false
}

func asStringListAny(v any) []any {
	switch t := v.(type) {
	case string:
		return []any{t}
	case []any:
		return t
	default:
		var out []any
		for _, s := range stringList(v) {
			out = append(out, s)
		}
		return out
	}
}

func dataName(address string) string {
	normalized := strings.ReplaceAll(address, ".data.", ".")
	normalized = strings.TrimPrefix(normalized, "data.")
	_, _, name, ok := splitResourceAddress(normalized)
	if !ok {
		return ""
	}
	return name
}

func namedResources(refs []string, typ string) []string {
	needle := typ + "."
	var names []string
	for _, ref := range refs {
		i := strings.Index(ref, needle)
		if i < 0 {
			continue
		}
		rest := ref[i+len(needle):]
		if j := strings.IndexAny(rest, ".["); j >= 0 {
			rest = rest[:j]
		}
		if rest != "" {
			names = append(names, rest)
		}
	}
	return uniqueStrings(names)
}

func docStatements(doc planResource) []iamStatement {
	var out []iamStatement
	for _, raw := range asList(doc.values["statement"]) {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		effect, _ := m["effect"].(string)
		if strings.EqualFold(effect, "Deny") {
			continue
		}
		out = append(out, iamStatement{
			actions:      stringList(m["actions"]),
			notActions:   stringList(m["not_actions"]),
			resources:    asList(m["resources"]),
			notResources: asList(m["not_resources"]),
			allow:        true,
			condition:    conditionPresent(m["condition"]),
			doc:          doc.address,
		})
	}
	return out
}

// docDenyStatements returns Deny statements (Effect=Deny) from a policy document.
func docDenyStatements(doc planResource) []iamStatement {
	var out []iamStatement
	for _, raw := range asList(doc.values["statement"]) {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		effect, _ := m["effect"].(string)
		if !strings.EqualFold(effect, "Deny") {
			continue
		}
		out = append(out, iamStatement{
			actions:      stringList(m["actions"]),
			notActions:   stringList(m["not_actions"]),
			resources:    asList(m["resources"]),
			notResources: asList(m["not_resources"]),
			allow:        false,
			condition:    conditionPresent(m["condition"]),
			doc:          doc.address,
		})
	}
	return out
}

func conditionPresent(v any) bool {
	switch t := v.(type) {
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	default:
		return false
	}
}

func grantsAction(st iamStatement, match func(string) bool) bool {
	for _, a := range st.actions {
		if match(a) {
			return true
		}
	}
	return false
}

func secretAction(a string) bool {
	lower := strings.ToLower(strings.TrimSpace(a))
	return lower == "*" || lower == "secretsmanager:*" || lower == "secretsmanager:getsecretvalue"
}

func s3Action(a string) bool {
	lower := strings.ToLower(strings.TrimSpace(a))
	return lower == "*" || lower == "s3:*" || strings.HasPrefix(lower, "s3:")
}

// rdsAction matches data-plane DB access actions. Control-plane rds:* is out.
func rdsAction(a string) bool {
	lower := strings.ToLower(strings.TrimSpace(a))
	return lower == "*" ||
		strings.HasPrefix(lower, "rds-db:") ||
		strings.HasPrefix(lower, "rds-data:")
}

func nullResources(resources []any) bool {
	if len(resources) == 0 {
		return false
	}
	for _, r := range resources {
		if r != nil {
			return false
		}
	}
	return true
}

func resourcesFullyKnown(resources []any) bool {
	if len(resources) == 0 {
		return false
	}
	for _, r := range resources {
		s, ok := r.(string)
		if !ok || s == "" {
			return false
		}
	}
	return true
}

func awsSecretScope(sec *Element, docs []planResource, callRefs []string, resources []planResource, elements []*Element) (scope string, grants []string, cause string) {
	account := false
	covers := false
	accountCause, coverCause := "", ""
	resolved, ambiguous := elementsFromRefs(callRefs, resources, elements, "aws_secretsmanager_secret")
	for _, doc := range docs {
		for _, st := range docStatements(doc) {
			if !grantsAction(st, secretAction) {
				continue
			}
			if nullResources(st.resources) {
				// Null resources rely on module call refs; skip when ambiguous.
				if !ambiguous {
					for _, hit := range resolved {
						if hit.canonicalKey() == sec.canonicalKey() {
							covers = true
							coverCause = st.doc
						}
					}
				}
				continue
			}
			// Known ARN strings (including name-* suffix forms): classify each.
			if resourcesFullyKnown(st.resources) {
				for _, raw := range st.resources {
					arn, _ := raw.(string)
					acc, match := classifySecretARN(arn, sec, resources)
					if acc {
						account = true
						accountCause = st.doc
					}
					if match {
						covers = true
						coverCause = st.doc
					}
				}
			}
		}
	}
	var scopes []string
	if covers {
		scopes = append(scopes, "resource")
		cause = coverCause
	}
	if account {
		scopes = append(scopes, "account")
		cause = accountCause // broadest wins for cause
	}
	grants = normalizeAuthzGrants(scopes...)
	return effectiveAuthzScope(grants), grants, cause
}

// ensureS3GrantPolicyCause keeps authz_scope cause on the granting IAM policy or
// data document, not the bucket To-element address.
func ensureS3GrantPolicyCause(flowCause string, bucket *Element, docs []planResource, resources []planResource, elements []*Element) string {
	if bucket == nil || len(bucket.Evidence.Addresses) == 0 {
		return flowCause
	}
	bucketAddr := bucket.Evidence.Addresses[0]
	if flowCause != "" && flowCause != bucketAddr {
		return flowCause
	}
	for _, doc := range docs {
		for _, st := range docStatements(doc) {
			if !grantsAction(st, s3Action) {
				continue
			}
			if !resourcesFullyKnown(st.resources) {
				continue
			}
			for _, raw := range st.resources {
				arn, _ := raw.(string)
				_, el := classifyS3ARN(arn, resources, elements)
				if el != nil && el.canonicalKey() == bucket.canonicalKey() {
					return st.doc
				}
			}
		}
	}
	return flowCause
}

func bucketsFromDocs(docs []planResource, callRefs []string, resources []planResource, elements []*Element) (hits []*Element, grants, actions []string, cause string, ambiguous bool, actionWarn string) {
	resolved, amb := elementsFromRefs(callRefs, resources, elements, "aws_s3_bucket")
	if amb {
		return nil, nil, nil, "", true, ""
	}
	account := false
	covers := false
	accountCause, coverCause := "", ""
	matched := map[string]*Element{}
	var actionSet []string
	actionsUnknown := false
	for _, doc := range docs {
		for _, st := range docStatements(doc) {
			if !grantsAction(st, s3Action) && len(st.notActions) == 0 {
				continue
			}
			classified, unknown, warn := classifyS3WriteActions(st)
			if unknown {
				actionsUnknown = true
				if actionWarn == "" {
					actionWarn = warn
				}
			} else {
				actionSet = mergeAuthzActions(actionSet, classified)
			}
			if !grantsAction(st, s3Action) {
				continue
			}
			if nullResources(st.resources) && len(resolved) > 0 {
				covers = true
				coverCause = st.doc
				continue
			}
			// Known ARN strings: object-key wildcards stay resource-scoped to
			// the bucket; wildcards in the bucket name are account-wide.
			if resourcesFullyKnown(st.resources) {
				for _, raw := range st.resources {
					arn, _ := raw.(string)
					acc, el := classifyS3ARN(arn, resources, elements)
					if acc {
						account = true
						accountCause = st.doc
						continue
					}
					if el != nil {
						covers = true
						coverCause = st.doc
						matched[el.canonicalKey()] = el
					}
				}
			}
		}
	}
	var scopes []string
	if covers {
		scopes = append(scopes, "resource")
		cause = coverCause
	}
	if account {
		scopes = append(scopes, "account")
		cause = accountCause
	}
	grants = normalizeAuthzGrants(scopes...)
	if len(grants) == 0 {
		return nil, nil, nil, "", false, ""
	}
	if actionsUnknown {
		actionSet = nil
	}
	if len(matched) == 1 && len(resolved) == 0 {
		for _, el := range matched {
			return []*Element{el}, grants, actionSet, cause, false, actionWarn
		}
	}
	if len(matched) > 1 && len(resolved) == 0 {
		var els []*Element
		for _, el := range matched {
			els = append(els, el)
		}
		return els, grants, actionSet, cause, false, actionWarn
	}
	if len(resolved) != 1 {
		return nil, grants, actionSet, cause, len(resolved) > 1, actionWarn
	}
	return resolved, grants, actionSet, cause, false, actionWarn
}

// classifySecretARN classifies a Secrets Manager Resource ARN.
// Account: bare "*", wildcards in region/account, or wildcards before/inside
// the secret name (secret:*, secret:prod/*, …).
// Resource: exact ARN/name match, or suffix forms name-*, name-??????
// when <name> equals the target secret's name. Bare name* (no hyphen) omits.
func classifySecretARN(arn string, sec *Element, resources []planResource) (account, covers bool) {
	if arn == "" {
		return false, false
	}
	if arn == "*" {
		return true, false
	}
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) >= 6 && parts[2] == "secretsmanager" {
		if strings.ContainsAny(parts[3], "*?") || strings.ContainsAny(parts[4], "*?") {
			return true, false
		}
		rest := parts[5] // "secret:<name…>"
		const prefix = "secret:"
		if !strings.HasPrefix(rest, prefix) {
			return strings.ContainsAny(arn, "*?"), false
		}
		namePat := rest[len(prefix):]
		if secretNamePatternAccountWide(namePat) {
			return true, false
		}
		target := secretTargetName(sec, resources)
		if isSecretNameBarePrefixStar(namePat) {
			// secret:<name>* with no hyphen — prefix could match other secrets.
			return false, false
		}
		if isSecretNameSuffixForm(namePat) {
			if target != "" && secretNamePatternMatches(namePat, target) {
				return false, true
			}
			// Exact planned ARN equality against values["arn"].
			if !strings.ContainsAny(namePat, "*?") {
				for _, r := range resources {
					if r.typ != "aws_secretsmanager_secret" {
						continue
					}
					if len(sec.Evidence.Addresses) != 1 || sec.Evidence.Addresses[0] != r.address {
						continue
					}
					if a, ok := r.values["arn"].(string); ok && a != "" && (a == arn || strings.HasPrefix(arn, a) || strings.HasPrefix(a, arn)) {
						return false, true
					}
				}
			}
			// Well-formed name/-* form for a different secret: no cover.
			return false, false
		}
		if strings.ContainsAny(namePat, "*?") {
			return true, false
		}
		return false, false
	}
	if strings.ContainsAny(arn, "*?") {
		return true, false
	}
	return false, false
}

// secretNamePatternAccountWide reports wildcards before/inside the name
// (secret:*, secret:prod/*, secret:*foo), as opposed to suffix forms like
// <name>-* (where <name> may itself contain '/').
func secretNamePatternAccountWide(pat string) bool {
	if pat == "" || pat == "*" {
		return true
	}
	if strings.HasPrefix(pat, "*") || strings.HasPrefix(pat, "?") {
		return true
	}
	// Wildcard as its own path segment (prod/*, a/*/b), not a suffix on a name.
	if strings.Contains(pat, "/*") || strings.Contains(pat, "/?") {
		return true
	}
	return false
}

// isSecretNameBarePrefixStar reports secret:<name>* with no hyphen before the
// wildcard (prefix could match other secrets, including ones outside the plan).
func isSecretNameBarePrefixStar(pat string) bool {
	if !strings.HasSuffix(pat, "*") || strings.HasSuffix(pat, "-*") {
		return false
	}
	base := pat[:len(pat)-1]
	return base != "" && !strings.ContainsAny(base, "*?")
}

// isSecretNameSuffixForm reports exact names and hyphenated trailing-wildcard
// forms (<name>, <name>-*, <name>-??????), not account-wide globs or bare name*.
func isSecretNameSuffixForm(pat string) bool {
	if pat == "" || secretNamePatternAccountWide(pat) || isSecretNameBarePrefixStar(pat) {
		return false
	}
	i := strings.IndexAny(pat, "*?")
	if i < 0 {
		return true // exact name or name-AbCdEf
	}
	rest := pat[i:]
	return i > 0 && pat[i-1] == '-' && onlyWildcards(rest)
}

// secretNamePatternMatches reports forms that pin a concrete secret name:
// <name>, <name>-<suffix>, <name>-*, <name>-??????.
func secretNamePatternMatches(pat, name string) bool {
	if name == "" || pat == "" || strings.ContainsAny(name, "*?") {
		return false
	}
	if pat == name {
		return true
	}
	if !strings.HasPrefix(pat, name) {
		return false
	}
	suffix := pat[len(name):]
	switch {
	case suffix == "-*":
		return true
	case strings.HasPrefix(suffix, "-") && onlyQuestionMarks(suffix[1:]):
		return true
	case strings.HasPrefix(suffix, "-") && onlyWildcards(suffix[1:]):
		return true
	case strings.HasPrefix(suffix, "-") && !strings.ContainsAny(suffix, "*?"):
		return true // planned ARN form name-AbCdEf
	default:
		return false
	}
}

func onlyQuestionMarks(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '?' {
			return false
		}
	}
	return true
}

func onlyWildcards(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '*' && s[i] != '?' {
			return false
		}
	}
	return true
}

func secretTargetName(sec *Element, resources []planResource) string {
	for _, r := range resources {
		if r.typ != "aws_secretsmanager_secret" {
			continue
		}
		if len(sec.Evidence.Addresses) != 1 || sec.Evidence.Addresses[0] != r.address {
			continue
		}
		if name, ok := r.values["name"].(string); ok && name != "" {
			return name
		}
	}
	return ""
}

// awsDBScope classifies IAM grants for a compute → relational_db flow.
// Broadest wins; grants that name a different instance are ignored.
func awsDBScope(dest *Element, docs []planResource, idx configIndex, resources []planResource, elements []*Element) (scope string, grants []string, cause string) {
	_ = elements
	account := false
	covers := false
	accountCause, coverCause := "", ""
	for _, doc := range docs {
		for _, st := range docStatements(doc) {
			if !grantsAction(st, rdsAction) {
				continue
			}
			if resourcesFullyKnown(st.resources) {
				for _, raw := range st.resources {
					arn, _ := raw.(string)
					acc, match := classifyRDSdbARN(arn, dest, resources)
					if acc {
						account = true
						accountCause = st.doc
					}
					if match {
						covers = true
						coverCause = st.doc
					}
				}
				continue
			}
			// Null or partially unknown resources: accept only when the policy
			// doc config references this destination's resource_id /
			// cluster_resource_id / arn (plan-time unknown values).
			if docRefsDBResource(doc, dest, idx) {
				covers = true
				coverCause = st.doc
			}
		}
	}
	var scopes []string
	if covers {
		scopes = append(scopes, "resource")
		cause = coverCause
	}
	if account {
		scopes = append(scopes, "account")
		cause = accountCause
	}
	grants = normalizeAuthzGrants(scopes...)
	return effectiveAuthzScope(grants), grants, cause
}

// classifyRDSdbARN classifies an RDS data-plane Resource ARN for dest.
// For dbuser ARNs, only the dbi-resource-id segment decides: wildcard → account,
// this instance → resource (region/account/user wildcards ignored), other → omit.
// Bare "*" and non-dbuser rds-db ARNs with wildcards → account.
// A grant naming a different instance returns (false, false) — ignore.
func classifyRDSdbARN(arn string, dest *Element, resources []planResource) (account, covers bool) {
	if arn == "" {
		return false, false
	}
	if arn == "*" {
		return true, false
	}
	destRes, ok := planResourceByElement(dest, resources)
	if !ok {
		if strings.ContainsAny(arn, "*?") {
			return true, false
		}
		return false, false
	}
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) >= 6 && parts[2] == "rds-db" {
		rest := parts[5]
		if !strings.HasPrefix(rest, "dbuser:") {
			if strings.ContainsAny(rest, "*?") {
				return true, false
			}
			return false, false
		}
		body := rest[len("dbuser:"):]
		dbiID, _, _ := strings.Cut(body, "/")
		if strings.ContainsAny(dbiID, "*?") {
			return true, false
		}
		want := dbResourceID(destRes)
		if want == "" {
			return false, false
		}
		if dbiID == want {
			return false, true
		}
		return false, false
	}
	if len(parts) >= 6 && parts[2] == "rds" {
		if strings.ContainsAny(parts[3], "*?") || strings.ContainsAny(parts[4], "*?") {
			return true, false
		}
		rest := parts[5]
		if strings.ContainsAny(rest, "*?") {
			return true, false
		}
		if matchRDSDataARN(rest, destRes) {
			return false, true
		}
		return false, false
	}
	if strings.ContainsAny(arn, "*?") {
		return true, false
	}
	return false, false
}

func dbResourceID(r planResource) string {
	switch r.typ {
	case "aws_db_instance":
		if id, ok := r.values["resource_id"].(string); ok {
			return id
		}
	case "aws_rds_cluster":
		if id, ok := r.values["cluster_resource_id"].(string); ok {
			return id
		}
	}
	return ""
}

// matchRDSDataARN matches "cluster:<id>" / "db:<id>" against the destination.
func matchRDSDataARN(rest string, dest planResource) bool {
	kind, id, ok := strings.Cut(rest, ":")
	if !ok || id == "" {
		return false
	}
	switch kind {
	case "cluster":
		if dest.typ != "aws_rds_cluster" {
			return false
		}
		for _, key := range []string{"cluster_identifier", "id", "arn"} {
			if v, ok := dest.values[key].(string); ok && v != "" && (v == id || strings.HasSuffix(v, ":"+id) || strings.HasSuffix(v, ":cluster:"+id)) {
				return true
			}
		}
		if arn, ok := dest.values["arn"].(string); ok && arn == "arn:aws:rds:::"+rest {
			return true
		}
		// Full ARN passed as rest already split — compare cluster id field.
		if cid, ok := dest.values["cluster_identifier"].(string); ok && cid == id {
			return true
		}
	case "db":
		if dest.typ != "aws_db_instance" {
			return false
		}
		for _, key := range []string{"identifier", "id"} {
			if v, ok := dest.values[key].(string); ok && v == id {
				return true
			}
		}
	}
	return false
}

// docRefsDBResource reports whether a policy document's config references the
// destination DB's resource_id, cluster_resource_id, or arn (plan-unknown values).
func docRefsDBResource(doc planResource, dest *Element, idx configIndex) bool {
	if dest == nil || len(dest.Evidence.Addresses) != 1 {
		return false
	}
	_, typ, name, ok := splitResourceAddress(dest.Evidence.Addresses[0])
	if !ok || (typ != "aws_db_instance" && typ != "aws_rds_cluster") {
		return false
	}
	for _, ref := range idx.attrRefs(doc.address, "statement") {
		if !containsResource(ref, typ, name) {
			continue
		}
		if strings.Contains(ref, ".resource_id") ||
			strings.Contains(ref, ".cluster_resource_id") ||
			strings.Contains(ref, typ+"."+name+".arn") ||
			strings.HasSuffix(ref, typ+"."+name) {
			return true
		}
	}
	return false
}

func planResourceByElement(el *Element, resources []planResource) (planResource, bool) {
	if el == nil || len(el.Evidence.Addresses) != 1 {
		return planResource{}, false
	}
	addr := el.Evidence.Addresses[0]
	for _, r := range resources {
		if r.address == addr {
			return r, true
		}
	}
	return planResource{}, false
}

// classifyS3ARN classifies an S3 Resource ARN.
// Object-key wildcards (bucket/*, bucket/prefix*) → resource for that bucket.
// Wildcards in the bucket name (arn:aws:s3:::*, app-*, */*) → account.
func classifyS3ARN(arn string, resources []planResource, elements []*Element) (account bool, el *Element) {
	if arn == "" {
		return false, nil
	}
	if arn == "*" {
		return true, nil
	}
	bucket, ok := parseS3ARN(arn)
	if !ok {
		if strings.ContainsAny(arn, "*?") {
			return true, nil
		}
		return false, nil
	}
	if strings.ContainsAny(bucket, "*?") {
		return true, nil
	}
	return false, bucketByName(bucket, resources, elements)
}

func parseS3ARN(arn string) (bucket string, ok bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[2] != "s3" {
		return "", false
	}
	rest := parts[5]
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return rest[:i], true
	}
	return rest, true
}

// classifyDynamoDBARN classifies a DynamoDB Resource ARN.
// table/name, table/name/index/*, and table/name/stream/* map to that table.
// Wildcards in the table name, region, account, or bare "*" → account-wide.
func classifyDynamoDBARN(arn string, resources []planResource, elements []*Element) (account bool, el *Element) {
	if arn == "" {
		return false, nil
	}
	if arn == "*" {
		return true, nil
	}
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[2] != "dynamodb" {
		if strings.ContainsAny(arn, "*?") {
			return true, nil
		}
		return false, nil
	}
	if strings.ContainsAny(parts[3], "*?") || strings.ContainsAny(parts[4], "*?") {
		return true, nil
	}
	rest := parts[5]
	if !strings.HasPrefix(rest, "table/") {
		if strings.ContainsAny(rest, "*?") {
			return true, nil
		}
		return false, nil
	}
	tableName := strings.TrimPrefix(rest, "table/")
	if i := strings.IndexByte(tableName, '/'); i >= 0 {
		tableName = tableName[:i]
	}
	if strings.ContainsAny(tableName, "*?") {
		return true, nil
	}
	return false, tableByName(tableName, resources, elements)
}

func tableByName(tableName string, resources []planResource, elements []*Element) *Element {
	if tableName == "" {
		return nil
	}
	for _, r := range resources {
		if r.typ != "aws_dynamodb_table" {
			continue
		}
		if a, ok := r.values["arn"].(string); ok && a != "" {
			if name, ok := dynamoTableNameFromARN(a); ok && name == tableName {
				return elementForAddress(r.address, elements)
			}
		}
		if n, ok := r.values["name"].(string); ok && n == tableName {
			return elementForAddress(r.address, elements)
		}
		if id, ok := r.values["id"].(string); ok && id == tableName {
			return elementForAddress(r.address, elements)
		}
	}
	return nil
}

func dynamoTableNameFromARN(arn string) (name string, ok bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[2] != "dynamodb" {
		return "", false
	}
	rest := parts[5]
	if !strings.HasPrefix(rest, "table/") {
		return "", false
	}
	tableName := strings.TrimPrefix(rest, "table/")
	if i := strings.IndexByte(tableName, '/'); i >= 0 {
		tableName = tableName[:i]
	}
	if tableName == "" || strings.ContainsAny(tableName, "*?") {
		return "", false
	}
	return tableName, true
}

// docRefsDynamoDBTable reports whether a policy document's config references the
// destination table's arn when the plan-time Resource value is unknown.
func docRefsDynamoDBTable(doc planResource, dest *Element, idx configIndex) bool {
	if dest == nil || len(dest.Evidence.Addresses) != 1 {
		return false
	}
	_, typ, name, ok := splitResourceAddress(dest.Evidence.Addresses[0])
	if !ok || typ != "aws_dynamodb_table" {
		return false
	}
	for _, ref := range idx.attrRefs(doc.address, "statement") {
		if !containsResource(ref, typ, name) {
			continue
		}
		if strings.Contains(ref, typ+"."+name+".arn") ||
			strings.HasSuffix(ref, typ+"."+name) {
			return true
		}
	}
	return false
}

func bucketByName(bucketName string, resources []planResource, elements []*Element) *Element {
	if bucketName == "" {
		return nil
	}
	for _, r := range resources {
		if r.typ != "aws_s3_bucket" {
			continue
		}
		if a, ok := r.values["arn"].(string); ok && a != "" {
			b, ok := parseS3ARN(a)
			if ok && b == bucketName {
				return elementForAddress(r.address, elements)
			}
		}
		if b, ok := r.values["bucket"].(string); ok && b != "" && b == bucketName {
			return elementForAddress(r.address, elements)
		}
		if id, ok := r.values["id"].(string); ok && id != "" && id == bucketName {
			return elementForAddress(r.address, elements)
		}
	}
	return nil
}

func elementForAddress(addr string, elements []*Element) *Element {
	for _, el := range elements {
		if len(el.Evidence.Addresses) == 1 && el.Evidence.Addresses[0] == addr {
			return el
		}
	}
	return nil
}

// classifyS3WriteActions maps IAM actions to the closed authz_actions enum.
// Matching is case-insensitive. Glob wildcards * and ? may appear anywhere
// in the action name (e.g. s3:*Object, s3:Get?bject). Returns unknown=true
// (omit authz_actions) for NotAction, Condition, or bucket-policy-sourced
// grants — the closed enum cannot be derived safely.
func classifyS3WriteActions(st iamStatement) (actions []string, unknown bool, warn string) {
	if len(st.notActions) > 0 {
		return nil, true, "authz_actions unknown: NotAction on " + st.doc
	}
	if st.condition {
		return nil, true, "authz_actions unknown: Condition on " + st.doc
	}
	if isBucketPolicyDoc(st.doc) {
		return nil, true, "authz_actions unknown: bucket-policy-sourced grant on " + st.doc
	}
	var out []string
	add := func(name string) {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	for _, a := range st.actions {
		for _, name := range matchTrackedS3Actions(a) {
			add(name)
		}
	}
	slices.Sort(out)
	return out, false, ""
}

// trackedS3WriteActions is the closed authz_actions enum (alphabetical).
var trackedS3WriteActions = []string{
	"BypassGovernanceRetention",
	"DeleteObject",
	"DeleteObjectVersion",
	"PutBucketPolicy",
	"PutBucketVersioning",
	"PutLifecycleConfiguration",
	"PutObject",
	"PutObjectLockConfiguration",
	"PutObjectRetention",
}

// iamActionAliases maps alternate IAM spellings onto tracked enum members.
var iamActionAliases = map[string]string{
	"putbucketlifecycleconfiguration": "PutLifecycleConfiguration",
}

func matchTrackedS3Actions(raw string) []string {
	pat := strings.ToLower(strings.TrimSpace(raw))
	if pat == "" {
		return nil
	}
	if pat == "*" || pat == "s3:*" {
		return slices.Clone(trackedS3WriteActions)
	}
	var out []string
	for _, name := range trackedS3WriteActions {
		cand := []string{strings.ToLower(name), "s3:" + strings.ToLower(name)}
		for _, c := range cand {
			if iamGlobMatch(pat, c) {
				out = append(out, name)
				break
			}
		}
	}
	for alias, mapped := range iamActionAliases {
		for _, c := range []string{alias, "s3:" + alias} {
			if iamGlobMatch(pat, c) && !slices.Contains(out, mapped) {
				out = append(out, mapped)
			}
		}
	}
	slices.Sort(out)
	return out
}

// iamGlobMatch matches a lowercased IAM action pattern against a candidate.
// * matches any run of characters; ? matches exactly one.
func iamGlobMatch(pattern, candidate string) bool {
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		case '.', '+', '(', ')', '|', '[', ']', '{', '}', '^', '$', '\\':
			b.WriteByte('\\')
			b.WriteByte(pattern[i])
		default:
			b.WriteByte(pattern[i])
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(candidate)
}

func isBucketPolicyDoc(addr string) bool {
	return strings.Contains(addr, "aws_s3_bucket_policy.")
}

func mergeAuthzActions(a, b []string) []string {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out
}

func elementsFromRefs(refs []string, resources []planResource, elements []*Element, typ string) ([]*Element, bool) {
	seen := map[string]*Element{}
	ambiguous := false
	for _, ref := range refs {
		mod := calledModule(ref)
		if mod == "" {
			continue
		}
		var found []planResource
		for _, r := range resources {
			if r.typ == typ && strings.HasPrefix(r.address, mod+".") {
				found = append(found, r)
			}
		}
		if len(found) > 1 {
			ambiguous = true
			continue
		}
		if len(found) == 1 {
			for _, el := range elements {
				if len(el.Evidence.Addresses) == 1 && el.Evidence.Addresses[0] == found[0].address {
					seen[el.canonicalKey()] = el
				}
			}
		}
	}
	var out []*Element
	for _, el := range seen {
		out = append(out, el)
	}
	return out, ambiguous
}

func calledModule(ref string) string {
	if !strings.HasPrefix(ref, "module.") {
		return ""
	}
	rest := strings.TrimPrefix(ref, "module.")
	i := strings.IndexAny(rest, ".[")
	if i < 0 {
		return "module." + rest
	}
	return "module." + rest[:i]
}

// peerSecurityGroups returns SGs that the DB SG admits via inline ingress,
// aws_security_group_rule (source_security_group_id), or
// aws_vpc_security_group_ingress_rule (referenced_security_group_id).
// A peer matches only in the same module as the resource holding the
// reference (DB SG for inline ingress; the rule resource otherwise) —
// same module-relative rule as resourceRefsSG.
func peerSecurityGroups(dbSG planResource, resources []planResource, idx configIndex) []planResource {
	seen := map[string]bool{}
	var out []planResource
	add := func(peer planResource) {
		if peer.address == "" || peer.address == dbSG.address || seen[peer.address] {
			return
		}
		seen[peer.address] = true
		out = append(out, peer)
	}
	matchPeer := func(holder planResource, ref string) {
		holderMod, _, _, ok := splitResourceAddress(holder.address)
		if !ok {
			return
		}
		for _, other := range resources {
			if other.typ != "aws_security_group" || other.address == dbSG.address {
				continue
			}
			otherMod, _, name, ok := splitResourceAddress(other.address)
			if !ok || otherMod != holderMod {
				continue
			}
			if !containsResource(ref, "aws_security_group", name) {
				continue
			}
			if strings.HasPrefix(ref, "module.") {
				if holderMod == "" || !strings.HasPrefix(ref, holderMod+".") {
					continue
				}
			}
			add(other)
		}
	}
	for _, ref := range idx.attrRefs(dbSG.address, "ingress") {
		matchPeer(dbSG, ref)
	}
	for _, r := range resources {
		switch r.typ {
		case "aws_security_group_rule":
			if !securityGroupRuleOnSG(r, dbSG, idx) {
				continue
			}
			typ, _ := r.values["type"].(string)
			if !strings.EqualFold(typ, "ingress") {
				continue
			}
			for _, ref := range idx.attrRefs(r.address, "source_security_group_id") {
				matchPeer(r, ref)
			}
		case "aws_vpc_security_group_ingress_rule":
			if !ruleOnSG(r, dbSG, idx) {
				continue
			}
			for _, ref := range idx.attrRefs(r.address, "referenced_security_group_id") {
				matchPeer(r, ref)
			}
		}
	}
	return out
}

func elementsUsingSG(sgAddress, kind string, elements []*Element, idx configIndex) []*Element {
	_, _, name, ok := splitResourceAddress(sgAddress)
	if !ok {
		return nil
	}
	var out []*Element
	for module, set := range idx.calls {
		mentioned := false
		for _, refs := range set.refs {
			for _, ref := range refs {
				if containsResource(ref, "aws_security_group", name) {
					mentioned = true
				}
			}
		}
		if mentioned {
			out = append(out, elementsUnder(elements, module, kind)...)
		}
	}
	return uniqueElements(out)
}

// resourceRefsSG reports whether r's attr references sg in the same module
// (same rule as ecsServicesOnTargetGroups: in-module refs are relative).
func resourceRefsSG(r, sg planResource, attr string, idx configIndex) bool {
	sgMod, _, sgName, ok := splitResourceAddress(sg.address)
	if !ok {
		return false
	}
	rMod, _, _, ok := splitResourceAddress(r.address)
	if !ok || rMod != sgMod {
		return false
	}
	for _, ref := range idx.attrRefs(r.address, attr) {
		if !containsResource(ref, "aws_security_group", sgName) {
			continue
		}
		if strings.HasPrefix(ref, "module.") {
			if sgMod == "" || !strings.HasPrefix(ref, sgMod+".") {
				continue
			}
		}
		return true
	}
	return false
}

// plainElementsUsingSG finds root/plain resources that reference sg and already
// have a DFD element of the expected kind (Lambda only when modeled).
func plainElementsUsingSG(sg planResource, resources, data []planResource, elements []*Element, idx configIndex) []*Element {
	var out []*Element
	for _, r := range resources {
		var kind string
		var attrs []string
		switch r.typ {
		case "aws_ecs_service":
			kind, attrs = "container_service", []string{"network_configuration"}
		case "aws_instance":
			kind, attrs = "virtual_machine", []string{"vpc_security_group_ids", "security_groups"}
		case "aws_autoscaling_group":
			kind, attrs = "virtual_machine", nil
		case "aws_lambda_function":
			kind, attrs = "serverless_function", []string{"vpc_config"}
		case "aws_db_instance", "aws_rds_cluster":
			kind, attrs = "relational_db", []string{"vpc_security_group_ids"}
		default:
			continue
		}
		matched := false
		if r.typ == "aws_autoscaling_group" {
			matched = asgResourceRefsPeerSG(r, sg, resources, data, idx)
		} else {
			for _, attr := range attrs {
				if resourceRefsSG(r, sg, attr, idx) {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		el := elementForAddress(r.address, elements)
		if el == nil || el.Kind != kind {
			continue
		}
		out = append(out, el)
	}
	return out
}

func dbDestinations(dbSG planResource, resources, data []planResource, elements []*Element, idx configIndex) []*Element {
	var out []*Element
	out = append(out, elementsUsingSG(dbSG.address, "relational_db", elements, idx)...)
	for _, el := range plainElementsUsingSG(dbSG, resources, data, elements, idx) {
		if el.Kind == "relational_db" {
			out = append(out, el)
		}
	}
	return uniqueElements(out)
}

// dbSources collects workload elements that reach the DB through peer SGs.
// Plain (explicit) hits are kept at any count. Module-path hits for a peer
// are kept only when that peer resolves to exactly one workload; several
// module workloads behind one peer are ambiguous (warn, drop those hits).
// A workload found by both paths is deduped.
func dbSources(dbSG planResource, peers []planResource, resources, data []planResource, elements []*Element, idx configIndex, warnings *[]string) []*Element {
	var out []*Element
	for _, peer := range peers {
		var moduleHits []*Element
		moduleHits = append(moduleHits, elementsUsingSG(peer.address, "container_service", elements, idx)...)
		moduleHits = append(moduleHits, elementsUsingSG(peer.address, "virtual_machine", elements, idx)...)
		moduleHits = append(moduleHits, elementsUsingSG(peer.address, "serverless_function", elements, idx)...)
		moduleHits = uniqueElements(moduleHits)
		switch len(moduleHits) {
		case 0:
			// none
		case 1:
			out = append(out, moduleHits[0])
		default:
			if warnings != nil {
				*warnings = append(*warnings, "ambiguous database path through "+dbSG.address)
			}
		}
		for _, el := range plainElementsUsingSG(peer, resources, data, elements, idx) {
			switch el.Kind {
			case "container_service", "virtual_machine", "serverless_function":
				out = append(out, el)
			}
		}
	}
	return uniqueElements(out)
}

// containsManagedResource is containsResource restricted to managed resources:
// a data.<typ>.<name> reference names a different object and does not count.
func containsManagedResource(ref, typ, name string) bool {
	return containsResource(ref, typ, name) && managedResourceNameFromRef(ref, typ) == name
}

// moduleInstancePrefix returns the module path of a plan address, instance keys
// included: `module.a["x"].module.b.` for `module.a["x"].module.b.aws_s3_bucket.c`,
// "" for a root-module address. Terraform references are local to one module
// instance, so two resources can only reference each other directly when their
// prefixes are equal.
func moduleInstancePrefix(addr string) string {
	n := 0
	for strings.HasPrefix(addr[n:], "module.") {
		i := n + len("module.")
		for i < len(addr) && addr[i] != '.' && addr[i] != '[' {
			i++
		}
		if i < len(addr) && addr[i] == '[' {
			end := strings.IndexByte(addr[i:], ']')
			if end < 0 {
				return addr[:n]
			}
			i += end + 1
		}
		if i >= len(addr) || addr[i] != '.' {
			return addr[:n]
		}
		n = i + 1
	}
	return addr[:n]
}

func containsResource(ref, typ, name string) bool {
	if name == "" {
		return false
	}
	needle := typ + "." + name
	rest := ref
	for {
		i := strings.Index(rest, needle)
		if i < 0 {
			return false
		}
		end := i + len(needle)
		if end == len(rest) || rest[end] == '.' || rest[end] == '[' {
			return true
		}
		rest = rest[i+1:]
	}
}

func dedupeFlows(flows []*Flow) []*Flow {
	seen := map[string]bool{}
	var out []*Flow
	for _, f := range flows {
		k := f.From + "\n" + f.To + "\n" + f.DataClass
		if c := f.Causes["transport"]; c != "" {
			k += "\n" + c
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func uniqueResources(in []planResource) []planResource {
	seen := map[string]bool{}
	var out []planResource
	for _, r := range in {
		if seen[r.address] {
			continue
		}
		seen[r.address] = true
		out = append(out, r)
	}
	return out
}

func uniqueElements(in []*Element) []*Element {
	seen := map[string]bool{}
	var out []*Element
	for _, el := range in {
		k := el.canonicalKey()
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, el)
	}
	return out
}

func overlaps(a, b []string) bool {
	for _, x := range a {
		if containsString(b, x) {
			return true
		}
	}
	return false
}

func containsString(list []string, s string) bool {
	return slices.Contains(list, s)
}

func stringAttr(v any) string {
	s, _ := v.(string)
	return s
}
