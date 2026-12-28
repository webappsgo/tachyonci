package swagger

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestOpenAPIAnnotationsMatchAIAndIDEAContract(t *testing.T) {
	root := repositoryRoot(t)
	routes, err := ReadContractRoutes(filepath.Join(root, "AI.md"), filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	openAPIRoutes := OpenAPIRoutes(routes)
	expected := make(map[string]struct{}, len(openAPIRoutes))
	for _, route := range openAPIRoutes {
		expected[routeKey(route.Method, route.Path)] = struct{}{}
	}
	annotated := make(map[string]struct{}, len(Operations))
	for _, operation := range Operations {
		key := routeKey(operation.Method, operation.Path)
		annotated[key] = struct{}{}
	}
	if missing, extra := setDiff(expected, annotated); len(missing)+len(extra) > 0 {
		t.Fatalf("OpenAPI annotation drift: missing from code annotations: %v; absent from AI.md/IDEA.md: %v", missing, extra)
	}
	document, err := GenerateJSON()
	if err != nil {
		t.Fatalf("generate OpenAPI: %v", err)
	}
	var decoded struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatalf("decode generated OpenAPI: %v", err)
	}
	generated := make(map[string]struct{})
	operationIDs := make(map[string]string)
	operationIDPattern := regexp.MustCompile(`^[a-z][A-Za-z0-9]*$`)
	for path, methods := range decoded.Paths {
		for method, operation := range methods {
			generated[routeKey(method, path)] = struct{}{}
			if !operationIDPattern.MatchString(operation.OperationID) {
				t.Errorf("operationId for %s %s is not lowerCamelCase: %q", strings.ToUpper(method), path, operation.OperationID)
			}
			if prior, exists := operationIDs[operation.OperationID]; exists {
				t.Errorf("operationId %q is shared by %s and %s", operation.OperationID, prior, routeKey(method, path))
			}
			operationIDs[operation.OperationID] = routeKey(method, path)
		}
	}
	if missing, extra := setDiff(expected, generated); len(missing)+len(extra) > 0 {
		t.Fatalf("generated OpenAPI drift: missing: %v; extra: %v", missing, extra)
	}
}

func TestContractIncludesInstallationSecretRotationWebAction(t *testing.T) {
	root := repositoryRoot(t)
	routes, err := ReadContractRoutes(filepath.Join(root, "AI.md"), filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		if route.Method == "POST" && route.Path == "/server/administration/security/secrets/{name}/rotate" {
			return
		}
	}
	t.Fatal("AI.md installation-secret rotation web action was not included in the contract")
}

func TestMCPHelpOpenAPIResponseDefinesItsJSONData(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema struct {
						Properties map[string]struct {
							Properties map[string]struct{} `json:"properties"`
						} `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document, &spec); err != nil {
		t.Fatal(err)
	}
	response := spec.Paths["/api/v1/server/help/mcp"]["get"].Responses["200"].Content["application/json"].Schema
	data, ok := response.Properties["data"]
	if !ok {
		t.Fatalf("MCP help response schema has no data object: %+v", response.Properties)
	}
	for _, key := range []string{"enabled", "url", "aliases", "auth", "tools", "project"} {
		if _, ok := data.Properties[key]; !ok {
			t.Errorf("MCP help response data schema is missing %q", key)
		}
	}
}

func TestTemplateRoutesOnlyAddsExplicitMatchingAPIMirrors(t *testing.T) {
	content := "The preference route `GET /server/preferences` has API mirror `GET /api/{api_version}/server/preferences`; the trailing-slash `GET /api/{api_version}/` redirects to the API root."
	routes, err := templateRoutes(content)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].Method != "GET" || routes[0].Path != "/api/v1/server/preferences" {
		t.Fatalf("API mirror routes = %+v, want only GET /api/v1/server/preferences", routes)
	}
}

func TestContractAuthRespectsPublicAndProtectedRouteScopes(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{path: "/api/v1/server/administration/web/security", want: "BearerAuth"},
		{path: "/api/v1/server/administration/profile/security", want: "BearerAuth"},
		{path: "/api/v1/users/security", want: "BearerAuth"},
		{path: "/api/v1/server/administration/setup/security", want: "BearerAuth"},
		{path: "/api/v1/server/auth/check", want: "BearerAuth"},
		{path: "/api/v1/server/auth/logout", want: "BearerAuth"},
		{path: "/api/v1/server/auth/password/change-required", want: "BearerAuth"},
		{path: "/api/v1/server/auth/activate/{token}", want: "None"},
		{path: "/api/v1/server/auth/passkey/challenge", want: "None"},
		{path: "/api/v1/server/reports/error", want: "None"},
		{path: "/api/v1/server/security", want: "None"},
	}
	for _, tc := range cases {
		if got := contractAuth("", tc.path); got != tc.want {
			t.Errorf("contractAuth(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestGenerateJSONUsesOpenAPIV3AndAnnotatedRequestSchemas(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"name": map[string]any{"type": "string"},
		},
		"required": []string{"name"},
	}
	document, err := GenerateJSONFor([]Operation{{
		Path: "/api/v1/projects", Method: "post", Summary: "Create project",
		Tag: "Projects", Auth: "BearerAuth", RequestBody: true, RequestSchema: schema,
	}})
	if err != nil {
		t.Fatalf("generate OpenAPI: %v", err)
	}
	var decoded struct {
		OpenAPI string `json:"openapi"`
		Paths   map[string]map[string]struct {
			RequestBody struct {
				Content map[string]struct {
					Schema map[string]any `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatalf("decode generated OpenAPI: %v", err)
	}
	if decoded.OpenAPI != "3.0.3" {
		t.Fatalf("OpenAPI version = %q, want 3.0.3", decoded.OpenAPI)
	}
	body := decoded.Paths["/api/v1/projects"]["post"].RequestBody
	properties := body.Content["application/json"].Schema["properties"].(map[string]any)
	if properties["name"] == nil {
		t.Fatal("generated request schema omitted the annotated name field")
	}
}

func TestEveryRequestBodyHasCompleteMediaSpecificSchema(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatalf("generate OpenAPI: %v", err)
	}
	var decoded struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatalf("decode generated OpenAPI: %v", err)
	}

	for _, operation := range Operations {
		generated := decoded.Paths[operation.Path][operation.Method]
		if !operation.RequestBody {
			if _, exists := generated["requestBody"]; exists {
				t.Errorf("%s %s unexpectedly has a request body", strings.ToUpper(operation.Method), operation.Path)
			}
			continue
		}

		requestBody, ok := generated["requestBody"].(map[string]any)
		if !ok || requestBody["required"] != true {
			t.Errorf("%s %s has no required request body", strings.ToUpper(operation.Method), operation.Path)
			continue
		}
		content, ok := requestBody["content"].(map[string]any)
		if !ok || len(content) == 0 {
			t.Errorf("%s %s has no request media types", strings.ToUpper(operation.Method), operation.Path)
			continue
		}
		for mediaType, rawMedia := range content {
			media, ok := rawMedia.(map[string]any)
			if !ok {
				t.Errorf("%s %s media type %q has invalid content", strings.ToUpper(operation.Method), operation.Path, mediaType)
				continue
			}
			schema, ok := media["schema"].(map[string]any)
			if !ok || schema["x-schema-incomplete"] == true {
				t.Errorf("%s %s media type %q has incomplete schema: %#v", strings.ToUpper(operation.Method), operation.Path, mediaType, media["schema"])
			}
		}
	}
}

func TestGenerateJSONOmitsBodiesFromSessionActionsWithoutInput(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatalf("generate OpenAPI: %v", err)
	}
	var decoded struct {
		Paths map[string]map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatalf("decode generated OpenAPI: %v", err)
	}
	for _, route := range []struct{ path, method string }{
		{path: "/api/v1/server/auth/logout", method: "post"},
		{path: "/api/v1/server/auth/refresh", method: "post"},
		{path: "/api/v1/server/auth/saml/{provider}/slo", method: "post"},
	} {
		operation := decoded.Paths[route.path][route.method]
		if _, exists := operation["requestBody"]; exists {
			t.Errorf("%s %s unexpectedly documents a request body", strings.ToUpper(route.method), route.path)
		}
	}
}

func TestDiscoveryOperationsExposeTypedSuccessResponses(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema map[string]any `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/autodiscover", "/api/v1"} {
		response := decoded.Paths[path]["get"].Responses["200"]
		schema := response.Content["application/json"].Schema
		if schema == nil {
			t.Fatalf("GET %s has no typed application/json success response", path)
		}
		properties := schema["properties"].(map[string]any)
		if properties["ok"] == nil || properties["data"] == nil {
			t.Fatalf("GET %s response omitted the standard envelope: %#v", path, properties)
		}
		data := properties["data"].(map[string]any)["properties"].(map[string]any)
		for _, field := range []string{"name", "version", "api", "urls", "cli_versions", "cli_min_version", "agent_versions", "agent_min_version"} {
			if data[field] == nil {
				t.Errorf("GET %s discovery response omitted data.%s", path, field)
			}
		}
	}
}

func TestSecuritySettingsOperationsExposeTypedSettingsResponses(t *testing.T) {
	operations := []Operation{
		{Path: "/api/v1/server/administration/security/settings", Method: "get", ResponseSchema: securitySettingsResponseSchema()},
		{Path: "/api/v1/server/administration/security/settings", Method: "patch", ResponseSchema: securitySettingsResponseSchema()},
		{Path: "/api/v1/server/administration/security/ratelimit", Method: "get", ResponseSchema: rateLimitSettingsResponseSchema()},
		{Path: "/api/v1/server/administration/security/ratelimit", Method: "patch", ResponseSchema: rateLimitSettingsResponseSchema()},
	}
	document, err := GenerateJSONFor(operations)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema map[string]any `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	for path, methods := range map[string][]string{
		"/api/v1/server/administration/security/settings":  {"get", "patch"},
		"/api/v1/server/administration/security/ratelimit": {"get", "patch"},
	} {
		for _, method := range methods {
			schema := decoded.Paths[path][method].Responses["200"].Content["application/json"].Schema
			if schema == nil {
				t.Fatalf("%s %s has no typed JSON success response", method, path)
			}
			data := schema["properties"].(map[string]any)["data"].(map[string]any)
			settings := data["properties"].(map[string]any)["settings"].(map[string]any)
			if settings == nil {
				t.Fatalf("%s %s omitted data.settings", method, path)
			}
			properties := settings["properties"].(map[string]any)
			if strings.HasSuffix(path, "/ratelimit") {
				if properties["limit"] != nil {
					t.Fatalf("%s %s incorrectly nests the rate-limit values under settings.limit", method, path)
				}
				for _, key := range []string{"read", "write", "health", "strict", "auth_failures", "file_upload", "global_burst"} {
					if properties[key] == nil {
						t.Errorf("%s %s omitted settings.%s", method, path, key)
					}
				}
				authFailures := properties["auth_failures"].(map[string]any)["properties"].(map[string]any)
				for _, key := range []string{"requests", "window", "prefix_requests", "global_requests"} {
					if authFailures[key] == nil {
						t.Errorf("%s %s omitted settings.auth_failures.%s", method, path, key)
					}
				}
				continue
			}
			for _, key := range []string{"limit", "server", "web"} {
				if properties[key] == nil {
					t.Errorf("%s %s omitted settings.%s", method, path, key)
				}
			}
			server := properties["server"].(map[string]any)["properties"].(map[string]any)
			serverSecurity := server["security"].(map[string]any)["properties"].(map[string]any)
			for _, key := range []string{"account_lockout", "ip_block"} {
				if serverSecurity[key] == nil {
					t.Errorf("%s %s omitted settings.server.security.%s", method, path, key)
				}
			}
		}
	}
}

func TestAdminSSLRequestSchemasKeepDNSCredentialsWriteOnly(t *testing.T) {
	credentials := requestSchemaForAdminMisc(Operation{Path: "/api/v1/server/administration/ssl/dns-credentials", Method: "patch"})
	properties := credentials["properties"].(map[string]any)
	credentialProperties := properties["credentials"].(map[string]any)["additionalProperties"].(map[string]any)
	if credentialProperties["writeOnly"] != true || credentialProperties["maxLength"] != 4096 {
		t.Fatalf("DNS credential schema does not mark bounded values write-only: %#v", credentialProperties)
	}
	if _, exists := properties["current_password"]; !exists {
		t.Fatal("DNS credential schema omitted current_password")
	}
	settings := requestSchemaForAdminMisc(Operation{Path: "/api/v1/server/administration/ssl", Method: "patch"})
	settingsProperties := settings["properties"].(map[string]any)
	if _, exists := settingsProperties["dns_credentials"]; exists {
		t.Fatal("SSL settings schema exposes DNS credentials")
	}
}

func TestAdminSecuritySettingsRequestSchemaMatchesPartialUpdateContract(t *testing.T) {
	schema := requestSchemaFor(Operation{Path: "/api/v1/server/administration/security/settings", Method: "patch"})
	properties := schema["properties"].(map[string]any)
	limit := properties["limit"].(map[string]any)["properties"].(map[string]any)
	for _, key := range []string{"read", "write", "health", "strict", "auth_failures", "file_upload", "global_burst"} {
		if _, ok := limit[key]; !ok {
			t.Fatalf("security settings schema omitted the %s rate limit", key)
		}
	}
	authFailures := limit["auth_failures"].(map[string]any)["properties"].(map[string]any)
	for _, key := range []string{"requests", "window", "prefix_requests", "global_requests"} {
		if _, ok := authFailures[key]; !ok {
			t.Fatalf("security settings schema omitted auth_failures.%s", key)
		}
	}
	read := limit["read"].(map[string]any)["properties"].(map[string]any)
	if read["requests"].(map[string]any)["maximum"] != 1_000_000 || read["window"].(map[string]any)["maximum"] != 86400 {
		t.Fatal("security settings schema does not document rate limit bounds")
	}
	server := properties["server"].(map[string]any)
	serverProperties := server["properties"].(map[string]any)
	if _, exists := serverProperties["rate_limit"]; exists {
		t.Fatal("security settings schema incorrectly nests rate limits under server")
	}
	security := serverProperties["security"].(map[string]any)["properties"].(map[string]any)
	lockout := security["account_lockout"].(map[string]any)["properties"].(map[string]any)
	if _, ok := lockout["permanent_lock_window"]; !ok {
		t.Fatal("security settings schema omitted the permanent lock window")
	}
	webSchema := properties["web"].(map[string]any)
	web := webSchema["properties"].(map[string]any)
	hsts := web["hsts"].(map[string]any)["properties"].(map[string]any)
	if _, ok := hsts["include_subdomains"]; !ok {
		t.Fatal("security settings schema omitted the HSTS subdomain control")
	}
	if server["additionalProperties"] != false || webSchema["additionalProperties"] != false {
		t.Fatal("security settings schema must reject unknown nested keys")
	}
}

func TestGenerateJSONPreservesOperationRequestMediaTypes(t *testing.T) {
	document, err := GenerateJSONFor([]Operation{{
		Path: "/api/v1/users/avatar", Method: "post", Summary: "Upload avatar",
		Tag: "Users", Auth: "BearerAuth", RequestBody: true,
		RequestMediaType: "multipart/form-data",
		RequestSchema:    objectSchema(map[string]any{"file": map[string]any{"type": "string", "format": "binary"}}, "file"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Paths map[string]map[string]struct {
			RequestBody struct {
				Content map[string]struct {
					Schema map[string]any `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	content := decoded.Paths["/api/v1/users/avatar"]["post"].RequestBody.Content
	if len(content) != 1 || content["multipart/form-data"].Schema == nil {
		t.Fatalf("multipart request content = %#v", content)
	}
	properties := content["multipart/form-data"].Schema["properties"].(map[string]any)
	file := properties["file"].(map[string]any)
	if file["format"] != "binary" {
		t.Fatalf("upload file format = %#v, want binary", file)
	}
	document, err = GenerateJSONFor([]Operation{{
		Path: "/api/v1/server/reports/csp", Method: "post", Summary: "CSP report",
		Tag: "Server", Auth: "None", RequestBody: true,
		RequestMediaTypes: []string{"application/csp-report", "application/reports+json"},
		RequestSchema:     reportPayloadSchema("csp", "application/reports+json"),
		RequestSchemas:    reportPayloadSchemas("csp", "application/csp-report", "application/reports+json"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	content = decoded.Paths["/api/v1/server/reports/csp"]["post"].RequestBody.Content
	if len(content) != 2 || content["application/csp-report"].Schema == nil || content["application/reports+json"].Schema == nil {
		t.Fatalf("multiple request content types = %#v", content)
	}
}

func TestSchedulerActionsHaveNoOpenAPIRequestBody(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Paths map[string]map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"run", "enable", "disable"} {
		path := "/api/v1/server/administration/scheduler/{id}/" + action
		operation := decoded.Paths[path]["post"]
		if len(operation) == 0 {
			t.Fatalf("missing scheduler %s operation", action)
		}
		if _, exists := operation["requestBody"]; exists {
			t.Errorf("scheduler %s operation unexpectedly defines a request body", action)
		}
	}
	drain := decoded.Paths["/api/v1/server/{admin_path}/nodes/{node_id}/drain"]["post"]
	if len(drain) == 0 {
		t.Fatal("missing cluster node drain operation")
	}
	var drainSummary string
	if err := json.Unmarshal(drain["summary"], &drainSummary); err != nil {
		t.Fatalf("decode cluster node drain summary: %v", err)
	}
	if drainSummary != "Drain a cluster node" {
		t.Fatalf("unexpected cluster node drain summary: %q", drainSummary)
	}
	if _, exists := drain["requestBody"]; exists {
		t.Fatal("cluster node drain operation unexpectedly defines a request body")
	}
}

func TestNotificationTestOperationHasNoOpenAPIRequestBody(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Paths map[string]map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	operation := decoded.Paths["/api/v1/notifications/{notification_id}/test"]["post"]
	if len(operation) == 0 {
		t.Fatal("missing notification test operation")
	}
	if _, exists := operation["requestBody"]; exists {
		t.Fatal("notification test operation unexpectedly defines a request body")
	}
}

func TestAgentRequestSchemasMatchContract(t *testing.T) {
	registration := agentRegistrationRequestSchema()
	registrationProperties := registration["properties"].(map[string]any)
	for _, field := range []string{"hostname", "os", "arch", "version", "tags", "interval_seconds"} {
		if registrationProperties[field] == nil {
			t.Errorf("agent registration schema omitted %q", field)
		}
	}
	if registrationProperties["display_name"] == nil {
		t.Fatal("agent registration schema omitted optional display_name")
	}
	if _, ok := registrationProperties["token"]; ok {
		t.Fatal("agent registration schema includes a body token; the contract requires the Authorization header")
	}

	heartbeat := requestSchemaFor(Operation{Path: "/api/v1/users/agents/heartbeat", Method: "post"})
	heartbeatProperties := heartbeat["properties"].(map[string]any)
	for _, field := range []string{"uptime_seconds", "interval_seconds", "version", "update_available", "update_required"} {
		if heartbeatProperties[field] == nil {
			t.Errorf("agent heartbeat schema omitted %q", field)
		}
	}
	if required := heartbeat["required"].([]string); len(required) != 5 {
		t.Fatalf("agent heartbeat required fields = %#v", required)
	}

	report := agentReportRequestSchema()
	reportProperties := report["properties"].(map[string]any)
	samples := reportProperties["samples"].(map[string]any)
	if samples["maxItems"] != 100 {
		t.Fatalf("agent report maxItems = %#v, want 100", samples["maxItems"])
	}
	itemProperties := samples["items"].(map[string]any)["properties"].(map[string]any)
	if itemProperties["recorded_at"] == nil || itemProperties["cpu_percent"] == nil || itemProperties["custom_metrics"] == nil {
		t.Fatal("agent report schema omitted contract sample fields")
	}
}

func TestClusterJoinAndServerRoleRequestSchemasMatchContract(t *testing.T) {
	for _, path := range []string{
		"/api/v1/server/administration/nodes/join",
		"/api/v1/server/{primary_admin_path}/nodes/join",
	} {
		schema := requestSchemaFor(Operation{Path: path, Method: "post"})
		properties := schema["properties"].(map[string]any)
		for _, field := range []string{"token", "version", "hostname"} {
			if properties[field] == nil {
				t.Errorf("cluster join schema %q omitted %q", path, field)
			}
		}
		if required := schema["required"].([]string); len(required) != 2 || required[0] != "version" || required[1] != "hostname" {
			t.Errorf("cluster join required fields = %#v", required)
		}
	}

	create := requestSchemaFor(Operation{Path: "/api/v1/server/administration/roles", Method: "post"})
	if required := create["required"].([]string); len(required) != 2 {
		t.Fatalf("role create required fields = %#v", required)
	}
	permissions := create["properties"].(map[string]any)["permissions"].(map[string]any)["items"].(map[string]any)
	if got := permissions["enum"].([]string); len(got) != 4 {
		t.Fatalf("role permission catalogue = %#v", got)
	}
	update := requestSchemaFor(Operation{Path: "/api/v1/server/administration/roles/{id}", Method: "patch"})
	if _, hasRequired := update["required"]; hasRequired {
		t.Fatalf("role update fields must be optional: %#v", update["required"])
	}
	delete := requestSchemaFor(Operation{Path: "/api/v1/server/administration/roles/{id}", Method: "delete"})
	replacementID := delete["properties"].(map[string]any)["replacement_role_id"].(map[string]any)
	if replacementID["type"] != "integer" {
		t.Fatalf("role replacement ID schema = %#v, want an integer", replacementID)
	}
	invite := requestSchemaFor(Operation{Path: "/api/v1/server/administration/users/invites", Method: "post"})
	inviteRole := invite["properties"].(map[string]any)["role"].(map[string]any)
	if inviteRole["type"] != "string" || inviteRole["enum"] != nil {
		t.Fatalf("user invite role schema = %#v, want a catalogue-backed string", inviteRole)
	}
}

func TestAdminActionRequestSchemasMatchContract(t *testing.T) {
	for _, action := range []string{"disable", "enable"} {
		schema := requestSchemaFor(Operation{Path: "/api/v1/server/administration/admins/{username}/" + action, Method: "post"})
		properties := schema["properties"].(map[string]any)
		reason := properties["reason"].(map[string]any)
		if reason["minLength"] != 10 || reason["maxLength"] != 500 {
			t.Errorf("admin %s reason limits = %#v", action, reason)
		}
		required := schema["required"].([]string)
		if len(required) != 1 || required[0] != "reason" {
			t.Errorf("admin %s required fields = %#v", action, required)
		}
	}

	invite := requestSchemaFor(Operation{Path: "/api/v1/server/administration/admins/invite", Method: "post"})
	if required, ok := invite["required"]; ok && len(required.([]string)) != 0 {
		t.Fatalf("admin invite fields must remain optional, required = %#v", required)
	}
}

func TestAdminProfileRequestSchemasMatchHandlers(t *testing.T) {
	profile := requestSchemaFor(Operation{Path: "/api/v1/server/administration/{admin_username}/profile", Method: "patch"})
	profileProperties := profile["properties"].(map[string]any)
	if profileProperties["email"].(map[string]any)["format"] != "email" {
		t.Fatal("administrator profile schema must validate email format")
	}
	if profileProperties["current_password"].(map[string]any)["writeOnly"] != true {
		t.Fatal("administrator profile schema must mark current_password write-only")
	}

	password := requestSchemaFor(Operation{Path: "/api/v1/server/administration/{admin_username}/profile/password", Method: "post"})
	passwordProperties := password["properties"].(map[string]any)
	for _, field := range []string{"current_password", "new_password"} {
		if passwordProperties[field].(map[string]any)["writeOnly"] != true {
			t.Errorf("administrator password schema must mark %s write-only", field)
		}
	}

	acknowledgment := requestSchemaFor(Operation{Path: "/api/v1/server/administration/{admin_username}/profile/security/recovery-keys/ack", Method: "post"})
	acknowledgmentProperties := acknowledgment["properties"].(map[string]any)
	if acknowledgmentProperties["acknowledgement_id"].(map[string]any)["writeOnly"] != true || acknowledgmentProperties["acknowledged"].(map[string]any)["type"] != "boolean" {
		t.Fatal("administrator recovery acknowledgment schema does not match the one-time-ID contract")
	}

	recoveryKeys := requestSchemaFor(Operation{Path: "/api/v1/server/administration/{admin_username}/profile/security/totp/recovery-keys", Method: "post"})
	branches, ok := recoveryKeys["oneOf"].([]map[string]any)
	if !ok || len(branches) != 3 {
		t.Fatalf("administrator recovery-key schema must cover password, TOTP and passkey authentication: %#v", recoveryKeys)
	}
	for index, required := range [][]string{{"current_password"}, {"current_password", "totp_code"}, {"current_password", "challenge_id", "credential"}} {
		got := branches[index]["required"].([]string)
		if len(got) != len(required) {
			t.Errorf("recovery-key schema branch %d required fields = %#v, want %#v", index, got, required)
		}
		for fieldIndex, field := range required {
			if got[fieldIndex] != field {
				t.Errorf("recovery-key schema branch %d required fields = %#v, want %#v", index, got, required)
				break
			}
		}
	}

	passkeyRegister := requestSchemaFor(Operation{Path: "/api/v1/server/administration/{admin_username}/profile/security/passkey/register", Method: "post"})
	passkeyProperties := passkeyRegister["properties"].(map[string]any)
	if got := passkeyProperties["name"].(map[string]any)["maxLength"]; got != 64 {
		t.Fatalf("administrator passkey name maxLength = %#v, want 64", got)
	}
	if passkeyProperties["credential"].(map[string]any)["additionalProperties"] != true {
		t.Fatal("administrator passkey registration schema must accept the WebAuthn credential object")
	}
	if required := passkeyRegister["required"].([]string); len(required) != 3 {
		t.Fatalf("administrator passkey registration required fields = %#v", required)
	}
}

func TestClusterNodeSettingsSchemaMatchesHandler(t *testing.T) {
	schema := requestSchemaFor(Operation{Path: "/api/v1/server/administration/nodes/settings", Method: "patch"})
	if schema == nil || schema["x-schema-incomplete"] == true {
		t.Fatalf("cluster node settings schema is incomplete: %#v", schema)
	}
	properties := schema["properties"].(map[string]any)
	for _, field := range []string{"id", "display_name", "public_url"} {
		if properties[field] == nil {
			t.Errorf("cluster node settings schema omitted %q", field)
		}
	}
	if got := properties["display_name"].(map[string]any)["maxLength"]; got != 80 {
		t.Errorf("display_name maxLength = %#v, want 80", got)
	}
}

func TestClusterNodeResponseSchemasMatchAPIContract(t *testing.T) {
	list := nodeListResponseSchema()
	listData := list["properties"].(map[string]any)["data"].(map[string]any)
	nodeItem := listData["properties"].(map[string]any)["nodes"].(map[string]any)["items"].(map[string]any)
	for _, field := range []string{"id", "display_name", "public_url", "hostname", "version", "commit_hash", "status", "last_heartbeat", "joined_at", "uptime_seconds"} {
		if nodeItem["properties"].(map[string]any)[field] == nil {
			t.Errorf("node list schema omitted %q", field)
		}
	}
	if got := nodeItem["properties"].(map[string]any)["last_heartbeat"].(map[string]any)["nullable"]; got != true {
		t.Errorf("node list last_heartbeat nullable = %#v, want true", got)
	}
	if _, exists := nodeItem["properties"].(map[string]any)["ip_address"]; exists {
		t.Fatal("node list schema exposes a private IP")
	}

	detail := nodeDetailResponseSchema()
	detailData := detail["properties"].(map[string]any)["data"].(map[string]any)
	properties := detailData["properties"].(map[string]any)
	for _, section := range []string{"system", "database", "tor"} {
		if properties[section] == nil {
			t.Errorf("node detail schema omitted %q", section)
		}
	}
	databaseProperties := properties["database"].(map[string]any)["properties"].(map[string]any)
	if got := databaseProperties["status"].(map[string]any)["enum"].([]string); len(got) != 3 {
		t.Errorf("database status enum = %#v", got)
	}
	if got := properties["tor"].(map[string]any)["properties"].(map[string]any)["onion_address"].(map[string]any)["nullable"]; got != true {
		t.Errorf("Tor onion_address nullable = %#v, want true", got)
	}
}

func TestAdminEmailSchemasMatchContract(t *testing.T) {
	schema := requestSchemaFor(Operation{Path: "/api/v1/server/administration/email", Method: "patch"})
	properties := schema["properties"].(map[string]any)
	smtp := properties["smtp"].(map[string]any)["properties"].(map[string]any)
	from := properties["from"].(map[string]any)["properties"].(map[string]any)
	if smtp["host"] == nil || smtp["port"] == nil || smtp["username"] == nil || smtp["tls"] == nil || smtp["password"] == nil {
		t.Fatal("SMTP schema omitted a writable setting")
	}
	password := smtp["password"].(map[string]any)
	if password["writeOnly"] != true || password["nullable"] != true {
		t.Fatalf("SMTP password schema = %#v", password)
	}
	if from["name"] == nil || from["email"] == nil {
		t.Fatal("email sender schema omitted a field")
	}
	if _, ok := properties["available"]; ok {
		t.Fatal("read-only availability leaked into the PATCH schema")
	}

	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Paths map[string]map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	reset := decoded.Paths["/api/v1/server/administration/email/templates/{name}/reset"]["post"]
	if _, exists := reset["requestBody"]; exists {
		t.Fatal("email template reset unexpectedly defines a request body")
	}
}

func TestAdminPageSchemasAreComplete(t *testing.T) {
	for _, route := range []struct {
		method string
		path   string
	}{
		{"patch", "/api/v1/server/administration/announcements"},
		{"patch", "/api/v1/server/administration/footer"},
		{"patch", "/api/v1/server/administration/privacy"},
		{"patch", "/api/v1/server/administration/pages/about"},
		{"patch", "/api/v1/server/administration/pages/contact"},
		{"post", "/api/v1/server/administration/pages/{page}/preview"},
		{"patch", "/api/v1/server/administration/web/robots"},
	} {
		schema := requestSchemaFor(Operation{Path: route.path, Method: route.method})
		if schema == nil {
			t.Errorf("%s %s has no request schema", route.method, route.path)
			continue
		}
		if schema["type"] != "object" || schema["x-schema-incomplete"] == true {
			t.Errorf("%s %s has incomplete request schema: %#v", route.method, route.path, schema)
		}
	}
}

func TestMetricsAndTorImportRequestSchemasMatchHandlers(t *testing.T) {
	metrics := requestSchemaFor(Operation{Path: "/api/v1/server/administration/metrics", Method: "patch"})
	if metrics == nil || metrics["x-schema-incomplete"] == true {
		t.Fatalf("metrics settings schema is incomplete: %#v", metrics)
	}
	metricsProperties := metrics["properties"].(map[string]any)
	for _, field := range []string{"enabled", "root", "include_system", "include_runtime", "auth"} {
		if _, ok := metricsProperties[field]; !ok {
			t.Errorf("metrics settings schema is missing %q", field)
		}
	}
	auth := metricsProperties["auth"].(map[string]any)["properties"].(map[string]any)
	tokens := auth["tokens"].(map[string]any)["properties"].(map[string]any)
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		field, ok := tokens[service].(map[string]any)
		if !ok || field["writeOnly"] != true {
			t.Errorf("metrics token %q schema must be write-only: %#v", service, tokens[service])
		}
	}
	var torImport *Operation
	for index := range Operations {
		if Operations[index].Path == "/api/v1/server/administration/network/tor/import" && Operations[index].Method == "post" {
			torImport = &Operations[index]
			break
		}
	}
	if torImport == nil || len(torImport.RequestSchemas) != 1 || torImport.RequestMediaTypes[0] != "multipart/form-data" {
		t.Fatalf("Tor import multipart contract = %#v", torImport)
	}
	properties := torImport.RequestSchemas["multipart/form-data"]["properties"].(map[string]any)
	for _, field := range []string{"confirm", "hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname", "archive"} {
		if _, ok := properties[field]; !ok {
			t.Errorf("Tor import schema is missing %q", field)
		}
	}
}

func TestAdminActionSchemasMatchContracts(t *testing.T) {
	disableTOTP := requestSchemaFor(Operation{Path: "/api/v1/users/security/2fa/disable", Method: "post"})
	disableFactors, ok := disableTOTP["oneOf"].([]map[string]any)
	if !ok || len(disableFactors) != 2 {
		t.Fatalf("TOTP disable schema must require one of two second factors: %#v", disableTOTP)
	}
	for _, factor := range disableFactors {
		properties := factor["properties"].(map[string]any)
		if properties["current_password"] == nil {
			t.Fatalf("TOTP disable factor omitted current_password: %#v", factor)
		}
	}
	if disableFactors[0]["properties"].(map[string]any)["totp_code"] == nil || disableFactors[1]["properties"].(map[string]any)["recovery_key"] == nil {
		t.Fatalf("TOTP disable schema must expose TOTP and recovery-key alternatives: %#v", disableFactors)
	}
	adminDisableTOTP := requestSchemaFor(Operation{Path: "/api/v1/server/administration/{admin_username}/profile/security/totp/disable", Method: "post"})
	adminDisableFactors, ok := adminDisableTOTP["oneOf"].([]map[string]any)
	if !ok || len(adminDisableFactors) != 2 || adminDisableFactors[0]["properties"].(map[string]any)["current_password"] == nil || adminDisableFactors[1]["properties"].(map[string]any)["current_password"] == nil {
		t.Fatalf("admin TOTP disable schema must require current_password and one second factor: %#v", adminDisableTOTP)
	}
	role := requestSchemaFor(Operation{Path: "/api/v1/server/administration/moderation/users/{id}/role", Method: "put"})
	if role["properties"].(map[string]any)["role"] == nil {
		t.Fatal("moderation role schema omitted the role field")
	}
	reset := requestSchemaFor(Operation{Path: "/api/v1/server/administration/moderation/users/{id}/password-reset", Method: "post"})
	if reset["properties"].(map[string]any)["reason"] == nil || reset["required"].([]string)[0] != "reason" {
		t.Fatalf("moderation password reset schema omitted the required reason: %#v", reset)
	}
	mfaReset := requestSchemaFor(Operation{Path: "/api/v1/server/administration/moderation/users/{id}/2fa/disable", Method: "post"})
	mfaProperties := mfaReset["properties"].(map[string]any)
	if mfaProperties["confirm"] == nil || mfaProperties["username"] == nil || mfaProperties["reason"] == nil {
		t.Fatalf("moderation MFA reset schema omitted a confirmation field: %#v", mfaReset)
	}
	if required := mfaReset["required"].([]string); len(required) != 3 {
		t.Fatalf("moderation MFA reset required fields = %#v, want confirm, username and reason", required)
	}
	invite := requestSchemaFor(Operation{Path: "/api/v1/server/administration/users/invites", Method: "post"})
	if invite["properties"].(map[string]any)["username"] == nil {
		t.Fatal("user invite schema omitted username")
	}
	if required, ok := invite["required"]; !ok || len(required.([]string)) != 1 || required.([]string)[0] != "username" {
		t.Fatalf("user invite required fields = %#v", invite["required"])
	}
	preferences := requestSchemaFor(Operation{Path: "/api/v1/server/administration/{admin_username}/preferences", Method: "patch"})
	if preferences["properties"].(map[string]any)["theme"] == nil {
		t.Fatal("admin preferences schema omitted theme")
	}
	setup := requestSchemaFor(Operation{Path: "/api/v1/server/administration/{admin_username}/profile/security/totp/setup", Method: "post"})
	if setup["properties"].(map[string]any)["password"].(map[string]any)["writeOnly"] != true {
		t.Fatal("TOTP setup schema must mark the password write-only")
	}
	notifications := requestSchemaFor(Operation{Path: "/api/v1/server/administration/notifications", Method: "patch"})
	if notifications["properties"].(map[string]any)["backup_success"] == nil {
		t.Fatal("server notification schema omitted backup_success")
	}
	blocklistSource := requestSchemaFor(Operation{Path: "/api/v1/server/administration/network/blocklists/sources/{id}", Method: "patch"})
	if blocklistSource == nil || blocklistSource["x-schema-incomplete"] == true {
		t.Fatalf("blocklist source update has incomplete request schema: %#v", blocklistSource)
	}
	if blocklistSource["properties"].(map[string]any)["url"] == nil {
		t.Fatal("blocklist source update schema omitted the URL field")
	}
}

func TestUserRecoveryRegenerationSchemaMatchesFactorContract(t *testing.T) {
	schema := requestSchemaFor(Operation{Path: "/api/v1/users/security/recovery/regenerate", Method: "post"})
	branches, ok := schema["oneOf"].([]map[string]any)
	if !ok || len(branches) != 3 {
		t.Fatalf("user recovery regeneration schema must expose password-only, TOTP, and passkey branches: %#v", schema)
	}
	wantRequired := [][]string{
		{"current_password"},
		{"current_password", "totp_code"},
		{"current_password", "challenge_id", "credential"},
	}
	for index, branch := range branches {
		properties, ok := branch["properties"].(map[string]any)
		if !ok {
			t.Fatalf("recovery regeneration branch %d properties = %#v", index, branch["properties"])
		}
		required, ok := branch["required"].([]string)
		if !ok || len(required) != len(wantRequired[index]) {
			t.Fatalf("recovery regeneration branch %d required = %#v", index, branch["required"])
		}
		for fieldIndex, field := range wantRequired[index] {
			if required[fieldIndex] != field || properties[field] == nil {
				t.Errorf("recovery regeneration branch %d missing required field %q: %#v", index, field, branch)
			}
		}
	}
	if properties := branches[0]["properties"].(map[string]any); properties["current_password"].(map[string]any)["writeOnly"] != true {
		t.Fatal("recovery regeneration current_password must be write-only")
	}
	passkeyProperties := branches[2]["properties"].(map[string]any)
	if passkeyProperties["credential"].(map[string]any)["additionalProperties"] != true {
		t.Fatalf("passkey credential schema must preserve the WebAuthn assertion object: %#v", passkeyProperties["credential"])
	}
}

func TestBlockedIPCreateSchemaMatchesOptionalReasonContract(t *testing.T) {
	schema := requestSchemaFor(Operation{Path: "/api/v1/server/administration/security/blocked-ips", Method: "post"})
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("blocked IP create schema properties = %#v", schema["properties"])
	}
	required, ok := schema["required"].([]string)
	if !ok || len(required) != 1 || required[0] != "ip" {
		t.Fatalf("blocked IP create required fields = %#v, want only ip", schema["required"])
	}
	reason, ok := properties["reason"].(map[string]any)
	if !ok || reason["maxLength"] != 500 {
		t.Fatalf("blocked IP reason schema = %#v, want optional string with maxLength 500", properties["reason"])
	}
	duration, ok := properties["duration"].(map[string]any)
	if !ok || duration["pattern"] != "^[1-9][0-9]*[mhd]$" || duration["description"] == nil {
		t.Fatalf("blocked IP duration schema = %#v, want bounded m/h/d duration contract", properties["duration"])
	}
}

func TestAgentUpdateSchemasMatchRequestContract(t *testing.T) {
	for _, route := range []struct {
		path   string
		method string
	}{
		{path: "/api/v1/server/administration/agents/{name}", method: "patch"},
		{path: "/api/v1/users/agents/{name}", method: "patch"},
	} {
		schema := requestSchemaFor(Operation{Path: route.path, Method: route.method})
		if schema == nil || schema["x-schema-incomplete"] == true {
			t.Fatalf("%s %s has incomplete schema: %#v", route.method, route.path, schema)
		}
		properties := schema["properties"].(map[string]any)
		for _, field := range []string{"name", "tags"} {
			if properties[field] == nil {
				t.Errorf("%s %s schema omitted %q", route.method, route.path, field)
			}
		}
		if properties["labels"] != nil {
			t.Errorf("%s %s schema includes the undocumented labels field", route.method, route.path)
		}
	}
}

func TestLifecycleSchemasMatchContracts(t *testing.T) {
	restore := requestSchemaFor(Operation{Path: "/api/v1/server/administration/backup/restore", Method: "post"})
	restoreProperties := restore["properties"].(map[string]any)
	if restoreProperties["confirm"].(map[string]any)["enum"].([]string)[0] != "RESTORE" {
		t.Fatal("backup restore schema omitted typed RESTORE confirmation")
	}
	if restoreProperties["password"].(map[string]any)["writeOnly"] != true || restoreProperties["scheduled_backup_password"].(map[string]any)["writeOnly"] != true {
		t.Fatal("backup restore schema must mark passwords write-only")
	}
	if restoreProperties["acknowledge_version"] == nil {
		t.Fatal("backup restore schema omitted version-warning acknowledgment")
	}
	update := requestSchemaFor(Operation{Path: "/api/v1/server/administration/updates", Method: "patch"})
	if update["properties"].(map[string]any)["update"] == nil {
		t.Fatal("update settings schema omitted nested update object")
	}
	backupSettings := requestSchemaFor(Operation{Path: "/api/v1/server/administration/backup/settings", Method: "patch"})
	if backupSettings["properties"].(map[string]any)["backup"] == nil || backupSettings["properties"].(map[string]any)["import"] == nil {
		t.Fatal("backup settings schema omitted nested backup/import objects")
	}
}

func TestRemainingServerRequestBodiesHaveFieldSchemas(t *testing.T) {
	routes := []Operation{
		{Path: "/api/v1/server/administration/nodes/leave", Method: "post"},
		{Path: "/api/v1/server/{admin_path}/nodes/leave", Method: "post"},
		{Path: "/api/v1/server/administration/security/auth", Method: "patch"},
		{Path: "/api/v1/server/administration/security/ratelimit", Method: "patch"},
		{Path: "/api/v1/server/administration/settings", Method: "patch"},
		{Path: "/api/v1/webhooks/{provider}", Method: "post"},
	}
	for _, route := range routes {
		schema := requestSchemaFor(route)
		if schema == nil || schema["x-schema-incomplete"] == true {
			t.Errorf("%s %s has incomplete request schema: %#v", route.Method, route.Path, schema)
		}
	}

	leave := requestSchemaFor(routes[0])["properties"].(map[string]any)["confirm"].(map[string]any)
	if leave["enum"].([]string)[0] != "LEAVE" {
		t.Fatal("node leave schema omitted the typed LEAVE confirmation")
	}
	for index, fields := range map[int][]string{
		2: {"session", "mfa", "password", "auth"},
		3: {"read", "write", "health", "strict", "auth_failures", "file_upload", "global_burst", "auth"},
		4: {"port", "mode", "fqdn", "address", "daemonize", "pidfile", "admin_path", "rate_limit", "web", "account_lockout", "ip_block"},
	} {
		properties := requestSchemaFor(routes[index])["properties"].(map[string]any)
		for _, field := range fields {
			if properties[field] == nil {
				t.Errorf("%s %s schema omitted %q", routes[index].Method, routes[index].Path, field)
			}
		}
	}
	webhook := requestSchemaFor(routes[5])
	if len(webhook["anyOf"].([]map[string]any)) != 6 {
		t.Fatalf("provider webhook schema variants = %#v", webhook["anyOf"])
	}
}

func TestProviderWebhookOpenAPIDocumentsDeliveryContract(t *testing.T) {
	var operation *Operation
	for index := range Operations {
		if Operations[index].Method == "post" && Operations[index].Path == "/api/v1/webhooks/{provider}" {
			operation = &Operations[index]
			break
		}
	}
	if operation == nil {
		t.Fatal("provider webhook operation is missing")
	}
	wantHeaders := map[string]bool{
		"X-GitHub-Delivery": false, "X-Gitlab-Event-UUID": false,
		"X-Gitea-Delivery": false, "X-Forgejo-Delivery": false,
		"X-Request-UUID": false, "X-Request-Id": false,
	}
	for _, parameter := range operation.QueryParameters {
		name, _ := parameter["name"].(string)
		if _, found := wantHeaders[name]; found {
			description, _ := parameter["description"].(string)
			wantHeaders[name] = parameter["in"] == "header" && parameter["required"] == false && strings.Contains(description, "raw-body SHA-256")
		}
	}
	for name, documented := range wantHeaders {
		if !documented {
			t.Errorf("provider delivery header %s is missing or incorrectly marked", name)
		}
	}
	responses := operationResponses(*operation)
	for _, status := range []string{"200", "202", "400", "401", "404", "413", "415", "429", "503"} {
		if _, ok := responses[status]; !ok {
			t.Errorf("provider webhook OpenAPI responses omit %s", status)
		}
	}
	if description := responses["400"].(map[string]any)["description"].(string); strings.Contains(description, "missing provider delivery id") {
		t.Fatalf("provider webhook 400 still rejects a missing delivery id: %q", description)
	}
	unauthorized := responses["401"].(map[string]any)
	if _, hasContent := unauthorized["content"]; hasContent {
		t.Fatal("provider webhook 401 must document its empty body")
	}
	serviceUnavailable := responses["503"].(map[string]any)
	if _, ok := serviceUnavailable["headers"].(map[string]any)["Retry-After"]; !ok {
		t.Fatal("provider webhook 503 must document Retry-After")
	}
}

func TestUserPrivacyRequestSchemaMatchesCurrentContract(t *testing.T) {
	schema := requestSchemaFor(Operation{Path: "/api/v1/users/settings/privacy", Method: "patch"})
	properties, ok := schema["properties"].(map[string]any)
	if !ok || len(properties) != 2 {
		t.Fatalf("privacy settings schema properties = %#v", schema["properties"])
	}
	if properties["visibility"] == nil || properties["org_visibility"] == nil {
		t.Fatalf("privacy settings schema omitted contract fields: %#v", properties)
	}
	if properties["show_email"] != nil {
		t.Fatalf("privacy settings schema contains non-contract field show_email: %#v", properties)
	}
}

func TestUserProfileRequestSchemaMatchesAccountSettingsContract(t *testing.T) {
	profile := requestSchemaFor(Operation{Path: "/api/v1/users", Method: "patch"})
	settings := requestSchemaFor(Operation{Path: "/api/v1/users/settings", Method: "patch"})
	if !reflect.DeepEqual(profile, settings) {
		t.Fatalf("profile schema differs from account settings schema: profile=%#v settings=%#v", profile, settings)
	}
	properties, ok := profile["properties"].(map[string]any)
	if !ok || len(properties) != 5 {
		t.Fatalf("profile schema properties = %#v, want exactly five contract fields", profile["properties"])
	}
	for _, field := range []string{"display_name", "bio", "location", "website", "timezone"} {
		if properties[field] == nil {
			t.Errorf("profile schema omitted contract field %q", field)
		}
	}
	if properties["email"] != nil {
		t.Fatal("profile schema must not advertise email updates")
	}
}

func TestReportRequestSchemasMatchPerTypeAllowLists(t *testing.T) {
	var cspOperation Operation
	var legacy map[string]any
	var errorSchema map[string]any
	for _, operation := range annotatedOperations {
		if operation.Path == "/api/v1/server/reports/csp" && operation.Method == "post" {
			cspOperation = operation
			legacy = operation.RequestSchemas["application/csp-report"]
		}
		if operation.Path == "/api/v1/server/reports/error" && operation.Method == "post" {
			errorSchema = operation.RequestSchema
		}
	}
	csp := cspOperation.RequestSchema
	items := csp["items"].(map[string]any)
	body := items["properties"].(map[string]any)["body"].(map[string]any)
	bodyProperties := body["properties"].(map[string]any)
	if bodyProperties["documentURL"] == nil || bodyProperties["reason"] != nil {
		t.Fatalf("CSP report body schema does not match its allow-list: %#v", bodyProperties)
	}
	if legacy["properties"].(map[string]any)["csp-report"] == nil {
		t.Fatalf("legacy CSP report schema omitted csp-report envelope: %#v", legacy)
	}
	errorProperties := errorSchema["properties"].(map[string]any)
	if len(errorProperties) != 5 || errorProperties["message"] == nil || errorProperties["stack"] == nil || errorProperties["reason"] != nil {
		t.Fatalf("browser error report schema does not match its allow-list: %#v", errorProperties)
	}
}

func TestAdminEmailTestResponseStatusesMatchContract(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Paths map[string]map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	var operation struct {
		Responses map[string]json.RawMessage `json:"responses"`
	}
	encodedOperation, err := json.Marshal(decoded.Paths["/api/v1/server/administration/email/test"]["post"])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encodedOperation, &operation); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"202", "400", "401", "403", "422", "500", "502"} {
		if _, ok := operation.Responses[status]; !ok {
			t.Errorf("email test OpenAPI response omitted %s", status)
		}
	}
	for _, status := range []string{"200", "404"} {
		if _, ok := operation.Responses[status]; ok {
			t.Errorf("email test OpenAPI response unexpectedly contains %s", status)
		}
	}
}

func TestAdminUserCreateResponseStatusesMatchContract(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Paths map[string]map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	var operation struct {
		Responses map[string]json.RawMessage `json:"responses"`
	}
	encodedOperation, err := json.Marshal(decoded.Paths["/api/v1/server/administration/users"]["post"])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encodedOperation, &operation); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"201", "400", "401", "403", "409", "503"} {
		if _, ok := operation.Responses[status]; !ok {
			t.Errorf("admin user create OpenAPI response omitted %s", status)
		}
	}
	if _, ok := operation.Responses["200"]; ok {
		t.Error("admin user create OpenAPI response unexpectedly contains 200")
	}
}

func TestModerationUserDeleteResponseStatusesMatchContract(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Paths map[string]map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	var operation struct {
		Responses map[string]json.RawMessage `json:"responses"`
	}
	encodedOperation, err := json.Marshal(decoded.Paths["/api/v1/server/administration/moderation/users/{id}"]["delete"])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encodedOperation, &operation); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"202", "400", "401", "404", "422", "500"} {
		if _, ok := operation.Responses[status]; !ok {
			t.Errorf("moderation user delete OpenAPI response omitted %s", status)
		}
	}
	if _, ok := operation.Responses["200"]; ok {
		t.Error("moderation user delete OpenAPI response unexpectedly contains 200")
	}
}

func TestIdentityProviderOperationBodiesMatchActions(t *testing.T) {
	for _, expected := range []struct {
		path   string
		method string
	}{
		{path: "/api/v1/server/administration/security/auth/saml/providers", method: "post"},
		{path: "/api/v1/server/administration/security/auth/saml/providers/{provider}", method: "patch"},
	} {
		found := false
		for _, operation := range Operations {
			if operation.Path != expected.path || operation.Method != expected.method {
				continue
			}
			found = true
			if operation.RequestSchema == nil {
				t.Fatalf("SAML provider %s request schema is missing", expected.method)
			}
			properties := operation.RequestSchema["properties"].(map[string]any)
			samlSchema := properties["saml"].(map[string]any)
			saml := samlSchema["properties"].(map[string]any)
			for _, field := range []string{"auto_generate_cert", "sp_cert_path", "sp_key_path"} {
				if _, ok := saml[field]; !ok {
					t.Errorf("SAML provider %s schema is missing %q", expected.method, field)
				}
			}
			anyOf, ok := samlSchema["anyOf"].([]map[string]any)
			if !ok || len(anyOf) != 2 {
				t.Errorf("SAML provider %s schema does not require IdP metadata URL or XML: %#v", expected.method, samlSchema["anyOf"])
			}
			if saml["sp_private_key_pem"].(map[string]any)["writeOnly"] != true {
				t.Errorf("SAML provider %s schema must mark the SP private key write-only", expected.method)
			}
		}
		if !found {
			t.Errorf("SAML provider %s operation is missing", expected.method)
		}
	}
	for _, kind := range []string{"oidc", "ldap", "saml"} {
		path := "/api/v1/server/administration/security/auth/" + kind + "/providers/{provider}/test"
		for _, operation := range Operations {
			if operation.Path == path && operation.Method == "post" && operation.RequestBody {
				t.Errorf("%s provider test unexpectedly accepts a request body", kind)
			}
		}
	}
	for _, operation := range Operations {
		if operation.Path == "/api/v1/server/administration/security/auth/saml/providers/{provider}/certificate" {
			if !operation.RequestBody || operation.RequestSchema != nil || len(operation.RequestMediaTypes) != 2 || len(operation.RequestSchemas) != 2 {
				t.Fatalf("SAML certificate upload contract = %+v", operation)
			}
			mediaTypes := make(map[string]bool)
			for _, mediaType := range operation.RequestMediaTypes {
				mediaTypes[mediaType] = true
			}
			if !mediaTypes["application/json"] || !mediaTypes["multipart/form-data"] {
				t.Fatalf("SAML certificate media types = %v", operation.RequestMediaTypes)
			}
			jsonMode := operation.RequestSchemas["application/json"]["properties"].(map[string]any)["mode"].(map[string]any)["enum"].([]string)
			multipartProperties := operation.RequestSchemas["multipart/form-data"]["properties"].(map[string]any)
			if len(jsonMode) != 1 || jsonMode[0] != "generate" {
				t.Fatalf("SAML JSON action modes = %v", jsonMode)
			}
			for _, field := range []string{"certificate", "private_key"} {
				property, ok := multipartProperties[field].(map[string]any)
				if !ok || property["format"] != "binary" {
					t.Errorf("SAML multipart field %q schema = %#v", field, multipartProperties[field])
				}
			}
			document, err := GenerateJSONFor([]Operation{operation})
			if err != nil {
				t.Fatalf("generate SAML OpenAPI: %v", err)
			}
			var generated map[string]any
			if err := json.Unmarshal(document, &generated); err != nil {
				t.Fatal(err)
			}
			paths := generated["paths"].(map[string]any)
			post := paths[operation.Path].(map[string]any)["post"].(map[string]any)
			content := post["requestBody"].(map[string]any)["content"].(map[string]any)
			for mediaType, field := range map[string]string{"application/json": "mode", "multipart/form-data": "certificate"} {
				media := content[mediaType].(map[string]any)
				schema := media["schema"].(map[string]any)
				properties := schema["properties"].(map[string]any)
				if properties[field] == nil {
					t.Errorf("generated %s schema omitted %q", mediaType, field)
				}
			}
			return
		}
	}
	t.Fatal("SAML certificate upload operation is missing")
}

func TestIDEARouteInventoryIsRequired(t *testing.T) {
	root := repositoryRoot(t)
	aiFile, err := os.CreateTemp(t.TempDir(), "AI-*.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aiFile.WriteString("# Template\n"); err != nil {
		t.Fatal(err)
	}
	if err := aiFile.Close(); err != nil {
		t.Fatal(err)
	}
	ideaFile, err := os.CreateTemp(t.TempDir(), "IDEA-*.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ideaFile.WriteString("# Product\nNo routes listed.\n"); err != nil {
		t.Fatal(err)
	}
	if err := ideaFile.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadContractRoutes(aiFile.Name(), ideaFile.Name()); err == nil || !strings.Contains(err.Error(), "IDEA.md has no ### API routes subsection") {
		t.Fatalf("expected missing IDEA API inventory error, got %v (root %s)", err, root)
	}
}

func TestIDEAPageRouteInventoryIsRequiredAndParsed(t *testing.T) {
	root := repositoryRoot(t)
	ideaFile, err := os.CreateTemp(t.TempDir(), "IDEA-pages-*.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ideaFile.WriteString("# Product\n### API routes\n| Method | Path | Purpose |\n|---|---|---|\n| GET | `/api/v1/items` | List items. |\n"); err != nil {
		t.Fatal(err)
	}
	if err := ideaFile.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPageContractRoutes(ideaFile.Name()); err == nil || !strings.Contains(err.Error(), "IDEA.md has no ### Page routes subsection") {
		t.Fatalf("expected missing IDEA page inventory error, got %v (root %s)", err, root)
	}
	pageContents := "# Product\n### API routes\n| Method | Path | Purpose |\n|---|---|---|\n| GET | `/api/v1/items` | List items. |\n\n### Page routes\n| Path | Method | Description | Paired API route |\n|---|---|---|---|\n| `/items` | GET | List items. | N/A |\n| `/items` | POST | Create an item. | `POST /api/v1/items` |\n"
	if err := os.WriteFile(ideaFile.Name(), []byte(pageContents), 0o600); err != nil {
		t.Fatal(err)
	}
	routes, err := ReadPageContractRoutes(ideaFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 || routes[0].Method != "GET" || routes[1].Method != "POST" || routes[0].Path != "/items" || routes[1].Path != "/items" || routes[1].PairedAPI != "POST /api/v1/items" {
		t.Fatalf("page routes = %#v, want explicit GET and POST rows", routes)
	}
}

func TestTemplateAdminPageRegistryIsRequiredAndParsed(t *testing.T) {
	aiFile, err := os.CreateTemp(t.TempDir(), "AI-pages-*.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aiFile.WriteString("# Template\n### Required Admin Pages\n| Route | Method | Page |\n|---|---|---|\n| `/server/{admin_path}` | GET | Dashboard |\n"); err != nil {
		t.Fatal(err)
	}
	if err := aiFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(aiFile.Name(), []byte("# Template\nNo route registry.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTemplatePageRoutes(aiFile.Name()); err == nil || !strings.Contains(err.Error(), "AI.md has no ### Required Admin Pages registry") {
		t.Fatalf("expected missing template page registry error, got %v", err)
	}
	if err := os.WriteFile(aiFile.Name(), []byte("# Template\n### Required Admin Pages\n| Route | Method | Page |\n|---|---|---|\n| `/server/{admin_path}` | GET | Dashboard |\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	routes, err := ReadTemplatePageRoutes(aiFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].Method != "GET" || routes[0].Path != "/server/administration" {
		t.Fatalf("template page routes = %#v, want one expanded GET admin page", routes)
	}
	if _, err := ReadTemplatePageRoutes(filepath.Join(t.TempDir(), "missing.md")); err == nil {
		t.Fatal("missing template route inventory was accepted")
	}
}

func TestWebActionPairedAPIRouteMustExistInContract(t *testing.T) {
	root := t.TempDir()
	aiPath := filepath.Join(root, "AI.md")
	ideaPath := filepath.Join(root, "IDEA.md")
	ai := "# Template\n### API routes\n| Endpoint | Method | Description |\n|---|---|---|\n| `/api/v1/items` | POST | Create an item. |\n\n### Web actions\n| Web action | Form fields | Paired API route |\n|---|---|---|\n| `POST /items` | none | `POST /api/v1/missing` |\n"
	idea := "# Product\n### API routes\n| Method | Path | Purpose |\n|---|---|---|\n\n### Page routes\n| Path | Method | Description | Paired API route |\n|---|---|---|---|\n| `/items` | GET | List items. | N/A |\n"
	if err := os.WriteFile(aiPath, []byte(ai), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ideaPath, []byte(idea), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadContractRoutes(aiPath, ideaPath); err == nil || !strings.Contains(err.Error(), "pairs with missing API route") {
		t.Fatalf("expected missing paired API route error, got %v", err)
	}
}

func TestPairedAPIRouteParserSupportsMultipleMethodsForOnePath(t *testing.T) {
	got, err := parsePairedAPIRoutes("`POST` (upload) or `PATCH` (type) `/api/{api_version}/orgs/{slug}/avatar`")
	if err != nil {
		t.Fatalf("parsePairedAPIRoutes() error = %v", err)
	}
	want := []string{
		"POST /api/v1/orgs/{slug}/avatar",
		"PATCH /api/v1/orgs/{slug}/avatar",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePairedAPIRoutes() = %v, want %v", got, want)
	}
}

func TestPairedAPIRouteParserUsesLeadingRouteInExplanation(t *testing.T) {
	got, err := parsePairedAPIRoutes("DELETE /api/{api_version}/server/users/{id} with an ownership conflict resolved by `POST /api/{api_version}/orgs/{slug}/transfer`")
	if err != nil {
		t.Fatalf("parsePairedAPIRoutes() error = %v", err)
	}
	want := []string{"DELETE /api/v1/server/users/{id}"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePairedAPIRoutes() = %v, want %v", got, want)
	}
}

func TestWebActionFormFieldsDoNotCreateAdditionalPageRoutes(t *testing.T) {
	content := "# Template\n### Web actions\n" +
		"| Web action | Form fields | Paired API route |\n|---|---|---|\n" +
		"| `POST /orgs/{slug}/tokens` | same fields as `POST /users/tokens` | `POST /api/{api_version}/orgs/{slug}/tokens` |\n"
	routes, err := templateRoutes(content)
	if err != nil {
		t.Fatalf("templateRoutes() error = %v", err)
	}
	if len(routes) != 1 || routes[0].Path != "/orgs/{slug}/tokens" || routes[0].PairedAPI != "POST /api/v1/orgs/{slug}/tokens" {
		t.Fatalf("templateRoutes() = %#v, want only the organization token action", routes)
	}
}

func TestWebActionAllowsExplicitNoPairedAPIRoute(t *testing.T) {
	root := t.TempDir()
	aiPath := filepath.Join(root, "AI.md")
	ideaPath := filepath.Join(root, "IDEA.md")
	ai := "# Template\n### API routes\n| Endpoint | Method | Description |\n|---|---|---|\n\n### Web actions\n| Web action | Form fields | Paired API route |\n|---|---|---|\n| `POST /items/verify/{token}` | none | none: emailed link only |\n"
	idea := "# Product\n### API routes\n| Method | Path | Purpose |\n|---|---|---|\n\n### Page routes\n| Path | Method | Description | Paired API route |\n|---|---|---|---|\n| `/items/verify/{token}` | GET | Confirm an emailed link. | N/A |\n"
	if err := os.WriteFile(aiPath, []byte(ai), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ideaPath, []byte(idea), 0o600); err != nil {
		t.Fatal(err)
	}
	routes, err := ReadContractRoutes(aiPath, ideaPath)
	if err != nil {
		t.Fatalf("read contract routes: %v", err)
	}
	if len(routes) != 1 || routes[0].Method != "POST" || routes[0].Path != "/items/verify/{token}" {
		t.Fatalf("routes = %#v, want the web action without a paired API route", routes)
	}
}

func TestWebActionRequiresExplicitMethodAndPath(t *testing.T) {
	root := t.TempDir()
	aiPath := filepath.Join(root, "AI.md")
	ideaPath := filepath.Join(root, "IDEA.md")
	ai := "# Template\n### API routes\n| Endpoint | Method | Description |\n|---|---|---|\n\n### Web actions\n| Web action | Form fields | Paired API route |\n|---|---|---|\n| `/items` | none | N/A |\n"
	idea := "# Product\n### API routes\n| Method | Path | Purpose |\n|---|---|---|\n\n### Page routes\n| Path | Method | Description | Paired API route |\n|---|---|---|---|\n| `/items` | GET | List items. | N/A |\n"
	if err := os.WriteFile(aiPath, []byte(ai), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ideaPath, []byte(idea), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadContractRoutes(aiPath, ideaPath); err == nil || !strings.Contains(err.Error(), "explicit method and path") {
		t.Fatalf("expected malformed web action error, got %v", err)
	}
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	for directory, err := os.Getwd(); err == nil; directory, err = filepath.Abs(filepath.Join(directory, "..")) {
		if _, err := os.Stat(filepath.Join(directory, "AI.md")); err == nil {
			return directory
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			break
		}
	}
	t.Fatal("project root containing AI.md not found")
	return ""
}

func setDiff(expected, actual map[string]struct{}) ([]string, []string) {
	var missing, extra []string
	for value := range expected {
		if _, ok := actual[value]; !ok {
			missing = append(missing, value)
		}
	}
	for value := range actual {
		if _, ok := expected[value]; !ok {
			extra = append(extra, value)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}

func TestRouteDiffDistinguishesMissingAndExtra(t *testing.T) {
	expected := map[string]struct{}{"GET /wanted": {}}
	actual := map[string]struct{}{"POST /extra": {}}
	missing, extra := setDiff(expected, actual)
	if len(missing) != 1 || missing[0] != "GET /wanted" {
		t.Fatalf("missing routes = %v, want [GET /wanted]", missing)
	}
	if len(extra) != 1 || extra[0] != "POST /extra" {
		t.Fatalf("extra routes = %v, want [POST /extra]", extra)
	}
}

func TestOpenAPIRoutesExcludeBrowserPagesAndWellKnownFiles(t *testing.T) {
	routes := []ContractRoute{
		{Method: "GET", Path: "/api/v1/projects"},
		{Method: "GET", Path: "/api/v1/server/metrics"},
		{Method: "GET", Path: "/api/v1/server/metrics/{service}"},
		{Method: "GET", Path: "/api/metrics"},
		{Method: "GET", Path: "/api/metrics/{service}"},
		{Method: "POST", Path: "/mcp"},
		{Method: "GET", Path: "/api/json"},
		{Method: "GET", Path: "/server/preferences"},
		{Method: "GET", Path: "/.well-known/security.txt"},
	}
	got := OpenAPIRoutes(routes)
	if len(got) != 2 || got[0] != routes[0] || got[1] != routes[5] {
		t.Fatalf("OpenAPIRoutes() = %#v, want public API routes and MCP without internal metrics", got)
	}
}

func TestTemplateRouteParserHandlesHeadersAliasesAndOptionalSegments(t *testing.T) {
	content := "# API routes\n" +
		"| Purpose | Methods | Path |\n" +
		"|---|---|---|\n" +
		"| Example | GET/POST | `/api/{api_version}/items[/{item_id}]` |\n" +
		"| Alias | GET | `/api/healthz` or `/api/v1/healthz` |\n"
	got, err := templateRoutes(content)
	if err != nil {
		t.Fatal(err)
	}
	actual := make(map[string]struct{}, len(got))
	for _, route := range got {
		actual[routeKey(route.Method, route.Path)] = struct{}{}
	}
	want := map[string]struct{}{
		"GET /api/v1/items": {}, "POST /api/v1/items": {},
		"GET /api/v1/items/{item_id}": {}, "POST /api/v1/items/{item_id}": {},
		"GET /api/healthz": {}, "GET /api/v1/healthz": {},
	}
	if missing, extra := setDiff(want, actual); len(missing)+len(extra) > 0 {
		t.Fatalf("parsed route mismatch: missing %v; extra %v", missing, extra)
	}
}

func TestTemplateRouteParserExpandsProviderKindWebActions(t *testing.T) {
	content := "# Admin web actions\n" +
		"| Web action | Fields | Paired API route |\n" +
		"|---|---|---|\n" +
		"| `POST /server/administration/security/auth/{kind}/{provider}/enabled` | enabled | `PATCH /api/v1/server/administration/security/auth/{kind}/providers/{provider}` |\n"
	routes, err := templateRoutes(content)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]struct{}, len(routes))
	wantPairs := map[string]string{
		"POST /server/administration/security/auth/oidc/{provider}/enabled": "PATCH /api/v1/server/administration/security/auth/oidc/providers/{provider}",
		"POST /server/administration/security/auth/ldap/{provider}/enabled": "PATCH /api/v1/server/administration/security/auth/ldap/providers/{provider}",
		"POST /server/administration/security/auth/saml/{provider}/enabled": "PATCH /api/v1/server/administration/security/auth/saml/providers/{provider}",
	}
	for _, route := range routes {
		key := routeKey(route.Method, route.Path)
		got[key] = struct{}{}
		if route.PairedAPI != wantPairs[key] {
			t.Errorf("route %q paired API = %q, want %q", key, route.PairedAPI, wantPairs[key])
		}
	}
	want := map[string]struct{}{
		"POST /server/administration/security/auth/oidc/{provider}/enabled": {},
		"POST /server/administration/security/auth/ldap/{provider}/enabled": {},
		"POST /server/administration/security/auth/saml/{provider}/enabled": {},
	}
	if missing, extra := setDiff(want, got); len(missing)+len(extra) > 0 {
		t.Fatalf("provider kind routes mismatch: missing %v; extra %v", missing, extra)
	}
}

func TestRouteKeyNormalizesRemoteAdminPathPlaceholder(t *testing.T) {
	got := routeKey("POST", "/api/v1/server/{primary_admin_path}/nodes/join")
	want := "POST /api/v1/server/administration/nodes/join"
	if got != want {
		t.Fatalf("routeKey() = %q, want %q", got, want)
	}
}

func TestTemplateRouteParserRecognizesRouteColumn(t *testing.T) {
	routes, err := templateRoutes("# API routes\n" +
		"| Route | Method | Description |\n" +
		"|---|---|---|\n" +
		"| `/api/{api_version}/server/security` | GET | Security overview |\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []ContractRoute{{Method: "GET", Path: "/api/v1/server/security", Summary: "Security overview", Tag: "Server", Auth: "None"}}
	if len(routes) != len(want) || routes[0] != want[0] {
		t.Fatalf("templateRoutes() = %#v, want %#v", routes, want)
	}
}

func TestTemplateRouteParserExpandsScopedAgentBases(t *testing.T) {
	content := "### Scoped Agents API\n" +
		"| Scope | Base Route | Account Token | Agent Token |\n" +
		"|---|---|---|---|\n" +
		"| Admin | `/api/{api_version}/server/{admin_path}/agents/` | `adm_` | `adm_` |\n" +
		"| User | `/api/{api_version}/users/agents/` | `usr_` | `usr_` |\n" +
		"| Endpoint | Method | Token | Description |\n" +
		"|---|---|---|---|\n" +
		"| `{base}/register` | POST | Agent | Register agent |\n" +
		"| `{base}/heartbeat` | POST | Agent | Send heartbeat |\n"
	routes, err := templateRoutes(content)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		got[routeKey(route.Method, route.Path)] = struct{}{}
	}
	want := map[string]struct{}{
		"POST /api/v1/server/administration/agents/register":  {},
		"POST /api/v1/server/administration/agents/heartbeat": {},
		"POST /api/v1/users/agents/register":                  {},
		"POST /api/v1/users/agents/heartbeat":                 {},
	}
	if missing, extra := setDiff(want, got); len(missing)+len(extra) > 0 {
		t.Fatalf("scoped routes mismatch: missing %v; extra %v", missing, extra)
	}
}

func TestTemplateRouteParserReadsInlineMethodRouteTables(t *testing.T) {
	content := "### User Routes - No ID Required\n" +
		"| Route | Description |\n" +
		"|---|---|\n" +
		"| `GET /api/{api_version}/users` | Current user's profile |\n" +
		"| `PATCH /api/{api_version}/users` | Update current user's profile |\n" +
		"| `GET /api/{api_version}/server/{admin_path}/users` | List all users (admin) |\n"
	routes, err := templateRoutes(content)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		got[routeKey(route.Method, route.Path)] = struct{}{}
	}
	want := map[string]struct{}{
		"GET /api/v1/users": {}, "PATCH /api/v1/users": {},
		"GET /api/v1/server/administration/users": {},
	}
	if missing, extra := setDiff(want, got); len(missing)+len(extra) > 0 {
		t.Fatalf("inline-method routes mismatch: missing %v; extra %v", missing, extra)
	}
}

func TestDisabledOptionalProjectRoutesAreExcluded(t *testing.T) {
	template := []ContractRoute{
		{Method: "GET", Path: "/api/v1/orgs"},
		{Method: "GET", Path: "/api/v1/users/domains"},
		{Method: "GET", Path: "/api/v1/server/administration/domains"},
		{Method: "DELETE", Path: "/api/v1/server/administration/domains/{domain}"},
		{Method: "GET", Path: "/api/v1/users"},
	}
	got := filterDisabledProjectRoutes(template, []ContractRoute{{Method: "GET", Path: "/api/v1/projects"}}, "A CI/CD platform.")
	if len(got) != 1 || got[0].Path != "/api/v1/users" {
		t.Fatalf("disabled optional routes = %#v", got)
	}
	got = filterDisabledProjectRoutes(template, []ContractRoute{
		{Method: "GET", Path: "/api/v1/orgs"},
		{Method: "GET", Path: "/api/v1/users/domains"},
	}, "Custom domain mapping is a product feature.")
	if len(got) != len(template) {
		t.Fatalf("enabled optional routes = %#v", got)
	}
}

func TestServerBillingTemplateRouteRequiresProjectBillingContract(t *testing.T) {
	template := []ContractRoute{{Method: "GET", Path: "/server/administration/billing"}}
	if got := filterDisabledProjectRoutes(template, nil, "The product has no billing feature."); len(got) != 0 {
		t.Fatalf("billing route without project billing contract = %#v", got)
	}
	project := []ContractRoute{{Method: "GET", Path: "/api/v1/server/administration/billing"}}
	if got := filterDisabledProjectRoutes(template, project, "The product defines billing."); len(got) != 1 {
		t.Fatalf("billing route with project billing contract = %#v", got)
	}
}

func TestAgentContractRoutesFollowProjectDirection(t *testing.T) {
	template := []ContractRoute{
		{Method: "POST", Path: "/api/v1/users/agents/register"},
		{Method: "POST", Path: "/api/v1/users/agents/heartbeat"},
		{Method: "GET", Path: "/api/v1/users/agents/policy"},
		{Method: "POST", Path: "/api/v1/server/administration/agents/signing-key/rotate"},
		{Method: "POST", Path: "/api/v1/server/administration/agents/signing-key/revoke"},
	}
	for _, tc := range []struct {
		name      string
		idea      string
		wantPaths []string
	}{
		{name: "disabled", idea: "### Product scope & non-goals\nNo agent component.", wantPaths: nil},
		{name: "send", idea: "### Product scope & non-goals\nComponent: agent\n\n### Agent\n- Direction: send (agent to server)", wantPaths: []string{"/api/v1/users/agents/register", "/api/v1/users/agents/heartbeat", "/api/v1/users/agents/policy"}},
		{name: "receive", idea: "### Product scope & non-goals\nComponent: agent\n\n### Agent\n- Direction: receive (server to agent)", wantPaths: []string{"/api/v1/users/agents/register", "/api/v1/users/agents/heartbeat", "/api/v1/users/agents/policy", "/api/v1/server/administration/agents/signing-key/rotate", "/api/v1/server/administration/agents/signing-key/revoke"}},
		{name: "both", idea: "### Product scope & non-goals\nComponent: agent\n\n### Agent\n- Direction: both", wantPaths: []string{"/api/v1/users/agents/register", "/api/v1/users/agents/heartbeat", "/api/v1/users/agents/policy", "/api/v1/server/administration/agents/signing-key/rotate", "/api/v1/server/administration/agents/signing-key/revoke"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filterDisabledProjectRoutes(template, nil, tc.idea)
			if len(got) != len(tc.wantPaths) {
				t.Fatalf("agent routes = %#v, want paths %v", got, tc.wantPaths)
			}
			for index, path := range tc.wantPaths {
				if got[index].Path != path {
					t.Fatalf("agent route[%d] = %q, want %q", index, got[index].Path, path)
				}
			}
		})
	}
}

func TestAgentOptionalCapabilityRoutesFollowProjectCapabilities(t *testing.T) {
	template := []ContractRoute{
		{Method: "GET", Path: "/api/v1/users/agents/{name}/tasks"},
		{Method: "POST", Path: "/api/v1/users/agents/tasks/claim"},
		{Method: "GET", Path: "/api/v1/users/agents/channel"},
		{Method: "GET", Path: "/api/v1/users/agents/heartbeat"},
	}
	idea := "### Product scope & non-goals\nComponent: agent\n\n### Agent\n- Direction: send (agent to server)"
	got := filterDisabledProjectRoutes(template, nil, idea)
	if len(got) != 1 || got[0].Path != "/api/v1/users/agents/heartbeat" {
		t.Fatalf("agent routes without optional capabilities = %#v", got)
	}

	idea += "\n- Capabilities: report, tasks, stream"
	got = filterDisabledProjectRoutes(template, nil, idea)
	if len(got) != len(template) {
		t.Fatalf("agent routes with optional capabilities = %#v", got)
	}
}

func TestBackchannelLogoutOpenAPIIsConditionalAndFormEncoded(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(document, &generated); err != nil {
		t.Fatal(err)
	}
	operation := generated.Paths["/server/auth/oidc/{provider}/backchannel-logout"]["post"]
	if operation == nil {
		t.Fatal("back-channel logout operation is absent")
	}
	if operation["x-mounted-when"] != "the provider has backchannel_logout: true" {
		t.Fatalf("x-mounted-when = %#v", operation["x-mounted-when"])
	}
	if _, secured := operation["security"]; secured {
		t.Fatal("back-channel logout operation must be unauthenticated")
	}
	body, ok := operation["requestBody"].(map[string]any)
	if !ok {
		t.Fatalf("requestBody = %#v", operation["requestBody"])
	}
	content, ok := body["content"].(map[string]any)
	if !ok || content["application/x-www-form-urlencoded"] == nil {
		t.Fatalf("request content = %#v", body["content"])
	}
}

func TestContactAPIOpenAPIIsConditional(t *testing.T) {
	document, err := GenerateJSON()
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(document, &generated); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"get", "post"} {
		operation := generated.Paths["/api/v1/server/contact"][method]
		if operation == nil || operation["x-mounted-when"] != "page.contact.enabled" {
			t.Errorf("%s contact operation = %#v", method, operation)
		}
	}
}

func TestSessionRefreshOpenAPIUsesAdministratorOrUserCookie(t *testing.T) {
	document, err := GenerateJSONFor([]Operation{{
		Path: "/api/v1/server/auth/refresh", Method: "post", Summary: "Refresh a web session",
		Tag: "Server", Auth: "Session", ResponseSchema: sessionRefreshResponseSchema(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		Components struct {
			SecuritySchemes map[string]map[string]string `json:"securitySchemes"`
		} `json:"components"`
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(document, &generated); err != nil {
		t.Fatal(err)
	}
	for name, cookie := range map[string]string{"AdminSessionCookie": "admin_session", "UserSessionCookie": "user_session"} {
		scheme := generated.Components.SecuritySchemes[name]
		if scheme["type"] != "apiKey" || scheme["in"] != "cookie" || scheme["name"] != cookie {
			t.Errorf("%s scheme = %v, want cookie %q", name, scheme, cookie)
		}
	}
	security, ok := generated.Paths["/api/v1/server/auth/refresh"]["post"]["security"].([]any)
	if !ok || len(security) != 2 {
		t.Fatalf("session refresh security = %#v, want two cookie alternatives", generated.Paths["/api/v1/server/auth/refresh"]["post"]["security"])
	}
	for _, alternative := range security {
		securityMap, ok := alternative.(map[string]any)
		if !ok || len(securityMap) != 1 {
			t.Fatalf("session refresh security alternative = %#v, want one cookie scheme", alternative)
		}
		if _, ok := securityMap["BearerAuth"]; ok {
			t.Fatal("session refresh OpenAPI operation includes bearer authentication")
		}
	}
	responses, ok := generated.Paths["/api/v1/server/auth/refresh"]["post"]["responses"].(map[string]any)
	if !ok {
		t.Fatalf("session refresh responses = %#v", generated.Paths["/api/v1/server/auth/refresh"]["post"]["responses"])
	}
	success, ok := responses["200"].(map[string]any)
	if !ok {
		t.Fatalf("session refresh 200 response = %#v", responses["200"])
	}
	content, ok := success["content"].(map[string]any)
	if !ok {
		t.Fatalf("session refresh response content = %#v", success["content"])
	}
	jsonContent, ok := content["application/json"].(map[string]any)
	if !ok {
		t.Fatalf("session refresh JSON response = %#v", content["application/json"])
	}
	schema, ok := jsonContent["schema"].(map[string]any)
	if !ok || schema["type"] != "object" {
		t.Fatalf("session refresh response schema = %#v", jsonContent["schema"])
	}
	properties, ok := schema["properties"].(map[string]any)
	if !ok || properties["ok"] == nil || properties["data"] == nil {
		t.Fatalf("session refresh response omits canonical envelope: %#v", schema["properties"])
	}
}
