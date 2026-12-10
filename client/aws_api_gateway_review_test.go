package client

import (
	"encoding/json"
	"strings"
	"testing"
)

// planRes is one resource for reviewPlan: its plan address, planned values and
// configuration references (attribute → references).
type planRes struct {
	addr  string
	after map[string]any
	refs  map[string][]string
}

// reviewPlan builds a plan JSON from resources in the root module or in
// one level of module (module.<name>.<type>.<name>).
func reviewPlan(t *testing.T, rs []planRes) string {
	t.Helper()
	var changes []map[string]any
	root := []map[string]any{}
	calls := map[string][]map[string]any{}
	for _, r := range rs {
		mod, typ, name, ok := splitResourceAddress(r.addr)
		if !ok {
			t.Fatalf("bad address %s", r.addr)
		}
		changes = append(changes, map[string]any{
			"address": r.addr, "mode": "managed", "type": typ, "name": name,
			"change": map[string]any{"after": r.after},
		})
		exprs := map[string]any{}
		for attr, refs := range r.refs {
			exprs[attr] = map[string]any{"references": toAny(refs)}
		}
		cfg := map[string]any{
			"address": typ + "." + name, "type": typ, "name": name, "mode": "managed",
			"expressions": exprs,
		}
		if mod == "" {
			root = append(root, cfg)
			continue
		}
		call := strings.TrimPrefix(mod, "module.")
		calls[call] = append(calls[call], cfg)
	}
	moduleCalls := map[string]any{}
	for call, res := range calls {
		moduleCalls[call] = map[string]any{
			"expressions": map[string]any{},
			"module":      map[string]any{"resources": res},
		}
	}
	raw, err := json.Marshal(map[string]any{
		"resource_changes": changes,
		"configuration": map[string]any{"root_module": map[string]any{
			"resources": root, "module_calls": moduleCalls,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func parseReviewPlan(t *testing.T, plan string) DFD {
	t.Helper()
	doc, _, err := Parse([]byte(plan), []byte("schema_version: fray-config/v1\n"), "", Source{
		Repo: "example/api-gw", Commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Tool: "terraform", Fidelity: "plan",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// edgeTo returns the public-client flow into the element whose evidence
// carries addr.
func edgeTo(t *testing.T, doc DFD, addr string) *Flow {
	t.Helper()
	var id string
	for _, el := range doc.Elements {
		for _, a := range el.Evidence.Addresses {
			if a == addr {
				id = el.ID
			}
		}
	}
	if id == "" {
		t.Fatalf("no element for %s", addr)
	}
	pub := map[string]bool{}
	for _, el := range doc.Elements {
		if el.Kind == "public_client" {
			pub[el.ID] = true
		}
	}
	for i := range doc.Flows {
		if f := &doc.Flows[i]; pub[f.From] && f.To == id {
			return f
		}
	}
	return nil
}

func restAPIRes(mod string) []planRes {
	p := ""
	if mod != "" {
		p = "module." + mod + "."
	}
	return []planRes{
		{addr: p + "aws_api_gateway_rest_api.this", after: map[string]any{
			"name": "api-" + mod, "endpoint_configuration": []any{map[string]any{"types": []any{"REGIONAL"}}},
		}},
		{
			addr: p + "aws_api_gateway_stage.prod", after: map[string]any{"stage_name": "prod"},
			refs: map[string][]string{"rest_api_id": {"aws_api_gateway_rest_api.this.id", "aws_api_gateway_rest_api.this"}},
		},
	}
}

func restMethodRes(mod, name, httpMethod, auth string) planRes {
	p := ""
	if mod != "" {
		p = "module." + mod + "."
	}
	return planRes{
		addr:  p + "aws_api_gateway_method." + name,
		after: map[string]any{"http_method": httpMethod, "authorization": auth},
		refs:  map[string][]string{"rest_api_id": {"aws_api_gateway_rest_api.this.id", "aws_api_gateway_rest_api.this"}},
	}
}

// Two modules each declare aws_api_gateway_rest_api.this: methods must only
// count for the API in their own module.
func TestRestAPISameNameInTwoModules(t *testing.T) {
	var rs []planRes
	rs = append(rs, restAPIRes("public")...)
	rs = append(rs, restMethodRes("public", "get", "GET", "NONE"))
	rs = append(rs, restAPIRes("internal")...)
	rs = append(rs, restMethodRes("internal", "get", "GET", "AWS_IAM"))
	doc := parseReviewPlan(t, reviewPlan(t, rs))

	pub := edgeTo(t, doc, "module.public.aws_api_gateway_rest_api.this")
	if pub == nil || pub.AuthzScope != "public" {
		t.Fatalf("public module API: got %+v, want authz public", pub)
	}
	internal := edgeTo(t, doc, "module.internal.aws_api_gateway_rest_api.this")
	if internal == nil || internal.AuthzScope != "authenticated" {
		t.Fatalf("internal module API: got %+v, want authz authenticated", internal)
	}
}

// A stage in another module does not deploy this module's API.
func TestRestAPIStageInOtherModuleDoesNotCount(t *testing.T) {
	rs := []planRes{
		restAPIRes("a")[0], // API without a stage
		restMethodRes("a", "get", "GET", "NONE"),
	}
	rs = append(rs, restAPIRes("b")...)
	rs = append(rs, restMethodRes("b", "get", "GET", "NONE"))
	doc := parseReviewPlan(t, reviewPlan(t, rs))
	if f := edgeTo(t, doc, "module.a.aws_api_gateway_rest_api.this"); f != nil {
		t.Fatalf("stage-less API got an internet edge: %+v", f)
	}
}

func TestRestAPICORSPreflightIgnored(t *testing.T) {
	cases := []struct {
		name    string
		methods []planRes
		want    string
	}{
		{"cognito plus options", []planRes{
			restMethodRes("", "get", "GET", "COGNITO_USER_POOLS"),
			restMethodRes("", "options", "OPTIONS", "NONE"),
		}, "authenticated"},
		{"options only", []planRes{
			restMethodRes("", "options", "OPTIONS", "NONE"),
		}, ""},
		{"anonymous get still public", []planRes{
			restMethodRes("", "get", "GET", "NONE"),
			restMethodRes("", "options", "OPTIONS", "NONE"),
		}, "public"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rs := append(restAPIRes(""), tc.methods...)
			doc := parseReviewPlan(t, reviewPlan(t, rs))
			f := edgeTo(t, doc, "aws_api_gateway_rest_api.this")
			if f == nil || f.AuthzScope != tc.want {
				t.Fatalf("got %+v, want authz %q", f, tc.want)
			}
		})
	}
}

func v2Res(protocol string, routes map[string]string) []planRes {
	rs := []planRes{{addr: "aws_apigatewayv2_api.api", after: map[string]any{"name": "api", "protocol_type": protocol}}}
	i := 0
	for key, auth := range routes {
		rs = append(rs, planRes{
			addr:  "aws_apigatewayv2_route.r" + string(rune('a'+i)),
			after: map[string]any{"route_key": key, "authorization_type": auth},
			refs:  map[string][]string{"api_id": {"aws_apigatewayv2_api.api.id", "aws_apigatewayv2_api.api"}},
		})
		i++
	}
	return rs
}

func TestV2APIRouteAuth(t *testing.T) {
	cases := []struct {
		name, protocol string
		routes         map[string]string
		want           string
	}{
		{"websocket connect iam", "WEBSOCKET", map[string]string{
			"$connect": "AWS_IAM", "sendmessage": "NONE", "$default": "",
		}, "authenticated"},
		{"websocket connect none", "WEBSOCKET", map[string]string{
			"$connect": "NONE", "sendmessage": "NONE",
		}, "public"},
		{"websocket without connect", "WEBSOCKET", map[string]string{
			"sendmessage": "NONE",
		}, ""},
		{"http jwt plus options", "HTTP", map[string]string{
			"GET /items": "JWT", "OPTIONS /items": "NONE",
		}, "authenticated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := parseReviewPlan(t, reviewPlan(t, v2Res(tc.protocol, tc.routes)))
			f := edgeTo(t, doc, "aws_apigatewayv2_api.api")
			if f == nil || f.AuthzScope != tc.want {
				t.Fatalf("got %+v, want authz %q", f, tc.want)
			}
		})
	}
}

func TestIntegrationTransportAWSServices(t *testing.T) {
	cases := []struct {
		name     string
		values   map[string]any
		wantKind string
	}{
		{"rest sqs", map[string]any{"type": "AWS", "uri": "arn:aws:apigateway:us-east-1:sqs:path/123/q"}, "aws_service"},
		{"rest dynamodb", map[string]any{"type": "AWS", "uri": "arn:aws:apigateway:us-east-1:dynamodb:action/PutItem"}, "aws_service"},
		{"v2 step functions subtype", map[string]any{
			"integration_type": "AWS_PROXY", "integration_subtype": "StepFunctions-StartExecution",
		}, "aws_service"},
		{"rest lambda invoke arn", map[string]any{
			"type": "AWS_PROXY",
			"uri":  "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:1:function:f/invocations",
		}, "lambda"},
		{"v2 lambda arn", map[string]any{"integration_type": "AWS_PROXY", "integration_uri": "arn:aws:lambda:us-east-1:1:function:f"}, "lambda"},
		{"unknown uri", map[string]any{"type": "AWS_PROXY"}, "lambda"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, kind := integrationTransport(planResource{values: tc.values}); kind != tc.wantKind {
				t.Fatalf("kind = %q, want %q", kind, tc.wantKind)
			}
		})
	}
}

// An SQS integration produces no backend flow and no Lambda warning.
func TestRestSQSIntegrationNoLambdaWarning(t *testing.T) {
	rs := append(restAPIRes(""), restMethodRes("", "post", "POST", "AWS_IAM"), planRes{
		addr:  "aws_api_gateway_integration.sqs",
		after: map[string]any{"type": "AWS", "uri": "arn:aws:apigateway:us-east-1:sqs:path/123/q"},
		refs:  map[string][]string{"rest_api_id": {"aws_api_gateway_rest_api.this.id", "aws_api_gateway_rest_api.this"}},
	})
	plan := reviewPlan(t, rs)
	_, report, err := Parse([]byte(plan), []byte("schema_version: fray-config/v1\n"), "", Source{
		Repo: "example/api-gw", Commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Tool: "terraform", Fidelity: "plan",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), "unresolved Lambda integration") {
		t.Fatalf("unexpected Lambda warning: %s", raw)
	}
}

// Lambda integrations resolve only to the function in their own module.
func TestFindLambdaByRefSameModule(t *testing.T) {
	resources := []planResource{
		{address: "module.a.aws_lambda_function.handler", typ: "aws_lambda_function"},
		{address: "module.b.aws_lambda_function.handler", typ: "aws_lambda_function"},
	}
	from := planResource{address: "module.b.aws_api_gateway_integration.i"}
	fn, ok := findLambdaByRef("aws_lambda_function.handler.invoke_arn", from, resources)
	if !ok || fn.address != "module.b.aws_lambda_function.handler" {
		t.Fatalf("got %q, %v; want module.b function", fn.address, ok)
	}
	if _, ok := findLambdaByRef("data.aws_lambda_function.handler.arn", from, resources); ok {
		t.Fatal("data source ref matched a managed function")
	}
}

func TestModuleInstancePrefix(t *testing.T) {
	cases := map[string]string{
		"aws_s3_bucket.b":                                "",
		"module.a.aws_s3_bucket.b":                       "module.a.",
		`module.a["x.y"].module.c[0].aws_s3_bucket.b[1]`: `module.a["x.y"].module.c[0].`,
		"data.aws_lb_listener.l":                         "",
	}
	for in, want := range cases {
		if got := moduleInstancePrefix(in); got != want {
			t.Errorf("moduleInstancePrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestListenerRefPointsToSkipsDataSource(t *testing.T) {
	ln := planResource{address: "aws_lb_listener.https", typ: "aws_lb_listener"}
	if listenerRefPointsTo("data.aws_lb_listener.https.arn", ln, "") {
		t.Fatal("data source listener ref matched the managed listener")
	}
	if !listenerRefPointsTo("aws_lb_listener.https.arn", ln, "") {
		t.Fatal("managed listener ref did not match")
	}
}

// albWithOtherRule is a public ALB with a Cognito listener, plus one anonymous
// forward rule whose listener_arn is ruleRefs.
func albWithOtherRule(ruleRefs []string, extra ...planRes) []planRes {
	cognito := []any{map[string]any{
		"type":                 "authenticate-cognito",
		"authenticate_cognito": []any{map[string]any{"user_pool_arn": "arn:aws:cognito-idp:us-east-1:1:userpool/x"}},
	}}
	rs := []planRes{
		{
			addr: "aws_lb.app", after: map[string]any{"name": "app", "internal": false},
			refs: map[string][]string{"security_groups": {"aws_security_group.alb.id", "aws_security_group.alb"}},
		},
		{addr: "aws_security_group.alb", after: map[string]any{"ingress": []any{map[string]any{
			"from_port": float64(443), "to_port": float64(443), "protocol": "tcp", "cidr_blocks": []any{"0.0.0.0/0"},
		}}}},
		{
			addr: "aws_lb_listener.https", after: map[string]any{"port": float64(443), "protocol": "HTTPS", "default_action": cognito},
			refs: map[string][]string{"load_balancer_arn": {"aws_lb.app.arn", "aws_lb.app"}},
		},
		{addr: "aws_lb_listener_rule.other", after: map[string]any{"action": []any{map[string]any{
			"type": "forward", "target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/x/y",
		}}}, refs: map[string][]string{"listener_arn": ruleRefs}},
	}
	return append(rs, extra...)
}

func TestALBUnattributedRuleScope(t *testing.T) {
	internalListeners := []planRes{
		{addr: "aws_lb.internal", after: map[string]any{"name": "internal", "internal": true}},
		{
			addr: "aws_lb_listener.internal[0]", after: map[string]any{"port": float64(80), "protocol": "HTTP"},
			refs: map[string][]string{"load_balancer_arn": {"aws_lb.internal.arn", "aws_lb.internal"}},
		},
		{
			addr: "aws_lb_listener.internal[1]", after: map[string]any{"port": float64(81), "protocol": "HTTP"},
			refs: map[string][]string{"load_balancer_arn": {"aws_lb.internal.arn", "aws_lb.internal"}},
		},
	}
	cases := []struct {
		name string
		rs   []planRes
		want string
	}{
		// The rule names a listener pair on another LB: it cannot attach here.
		{"rule on another lb's listeners", albWithOtherRule([]string{"aws_lb_listener.internal"}, internalListeners...), "authenticated"},
		// A data source can point at this LB's listener: stay unverified.
		{"data source listener", albWithOtherRule([]string{"data.aws_lb_listener.https.arn", "data.aws_lb_listener.https"}), ""},
		// A variable or literal ARN can too.
		{"variable listener", albWithOtherRule([]string{"var.listener_arn"}), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := parseReviewPlan(t, reviewPlan(t, tc.rs))
			f := edgeTo(t, doc, "aws_lb.app")
			if f == nil || f.AuthzScope != tc.want {
				t.Fatalf("got %+v, want authz %q", f, tc.want)
			}
		})
	}
}
