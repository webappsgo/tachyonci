package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/swagger"
	users "github.com/webappsgo/tachyonci/src/user"
)

func newMCPTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	userService := users.NewService(db)
	user, err := userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "mcp-admin", Email: "mcp@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	authManager, err := users.NewAuthManager(strings.Repeat("m", users.MinJWTSecretLength))
	if err != nil {
		t.Fatal(err)
	}
	token, err := authManager.GenerateToken(user)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.APIVersion = "v1"
	cfg.Server.Domain = "reference.example.test"
	cfg.Server.URLDomains = []string{"example.test"}
	return &Server{config: cfg, authManager: authManager, userMiddleware: users.NewMiddleware(authManager, userService)}, token
}

func TestMCPOriginAndBearerValidationPrecedeProtocol(t *testing.T) {
	server, token := newMCPTestServer(t)
	configuredOrigin := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	configuredOrigin.Header.Set("Origin", "https://example.test")
	if !server.mcpOriginAllowed(configuredOrigin) {
		t.Fatal("configured DOMAIN origin was rejected")
	}
	configuredOrigin.Host = "attacker.test"
	configuredOrigin.Header.Set("Origin", "https://attacker.test")
	server.config.Server.CORS = "*"
	if server.mcpOriginAllowed(configuredOrigin) {
		t.Fatal("DNS-rebinding Host and Origin were trusted through the CORS wildcard")
	}

	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	request.Header.Set("Origin", "https://attacker.test")
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	server.handleMCP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("untrusted origin status = %d, want 403", recorder.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	request.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
	recorder = httptest.NewRecorder()
	server.handleMCP(recorder, request)
	if recorder.Code != http.StatusUnauthorized || recorder.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("cookie-authenticated MCP status = %d challenge %q", recorder.Code, recorder.Header().Get("WWW-Authenticate"))
	}

	request = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	recorder = httptest.NewRecorder()
	server.handleMCP(recorder, request)
	var response struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusBadRequest || response.Error.Code != -32021 || !strings.Contains(response.Error.Message, mcpProtocolVersion) {
		t.Fatalf("legacy initialize response = %d %+v", recorder.Code, response)
	}
}

func TestMCPNotificationsFollowProtocolBeforeRequestValidation(t *testing.T) {
	server, token := newMCPTestServer(t)
	for _, test := range []struct {
		name            string
		protocolVersion string
		wantErrorCode   int
	}{
		{name: "missing protocol version", wantErrorCode: -32021},
		{name: "stale protocol version", protocolVersion: "2025-03-26", wantErrorCode: -32021},
		{name: "current protocol version", protocolVersion: mcpProtocolVersion, wantErrorCode: -32600},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/cancelled"}`))
			request.Header.Set("Authorization", "Bearer "+token)
			if test.protocolVersion != "" {
				request.Header.Set("MCP-Protocol-Version", test.protocolVersion)
			}
			recorder := httptest.NewRecorder()
			server.handleMCP(recorder, request)

			var response struct {
				ID    json.RawMessage `json:"id"`
				Error struct {
					Code int `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatalf("decode notification response: %v", err)
			}
			if recorder.Code != http.StatusBadRequest || response.Error.Code != test.wantErrorCode {
				t.Fatalf("notification response = %d %+v, want error %d", recorder.Code, response, test.wantErrorCode)
			}
			if string(response.ID) != "null" {
				t.Fatalf("notification response ID = %s, want null", response.ID)
			}
		})
	}
}

func TestMCPHeaderValidationAndToolsList(t *testing.T) {
	server, token := newMCPTestServer(t)
	body := `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/call")
	recorder := httptest.NewRecorder()
	server.handleMCP(recorder, request)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), `"code":-32020`) {
		t.Fatalf("mismatched method header response = %d %s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/list")
	recorder = httptest.NewRecorder()
	server.handleMCP(recorder, request)
	var response struct {
		Result struct {
			Tools []mcpTool `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK || len(response.Result.Tools) == 0 {
		t.Fatalf("tools/list response = %d tools %d body %s", recorder.Code, len(response.Result.Tools), recorder.Body.String())
	}
	for _, tool := range response.Result.Tools {
		if tool.Name == "nodes_list" {
			t.Fatal("regular-user MCP token exposed an administrator-only operation")
		}
	}
}

func TestMCPToolsAreGeneratedFromOpenAPIAndRespectScopes(t *testing.T) {
	server, _ := newMCPTestServer(t)
	var document struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
			Summary     string `json:"summary"`
			Description string `json:"description"`
			Parameters  []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
			} `json:"parameters"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(swagger.SwaggerJSON, &document); err != nil {
		t.Fatal(err)
	}
	all := server.mcpToolsFor(true, "global")
	byName := make(map[string]mcpTool, len(all))
	for _, tool := range all {
		byName[tool.Name] = tool
	}
	if len(byName) == 0 {
		t.Fatal("OpenAPI produced no MCP tools")
	}
	for path, operations := range document.Paths {
		if !strings.HasPrefix(path, "/api/v1/") {
			continue
		}
		for _, operation := range operations {
			if operation.OperationID == "" || operation.Summary == "" || mcpOperationForbidden(path, operation.OperationID+" "+operation.Summary) {
				continue
			}
			tool, ok := byName[operation.OperationID]
			if !ok {
				t.Errorf("OpenAPI operation %q has no MCP tool", operation.OperationID)
				continue
			}
			wantDescription := operation.Description
			if wantDescription == "" {
				wantDescription = operation.Summary
			}
			if tool.Description != wantDescription {
				t.Errorf("tool %q description = %q, want OpenAPI description %q", tool.Name, tool.Description, wantDescription)
			}
			properties, ok := tool.InputSchema["properties"].(map[string]any)
			if !ok {
				t.Errorf("tool %q has no input properties object", tool.Name)
				continue
			}
			for _, parameter := range operation.Parameters {
				name := parameter.Name
				if parameter.In == "body" {
					name = "body"
				}
				if _, exists := properties[name]; !exists {
					t.Errorf("tool %q input schema omitted OpenAPI parameter %q", tool.Name, name)
				}
			}
		}
	}
	for _, tool := range all {
		if mcpOperationForbidden(tool.path, tool.Name) {
			t.Errorf("sensitive operation %q was exposed as a tool", tool.Name)
		}
	}
	readOnly := server.mcpToolsFor(false, "read")
	if len(readOnly) == 0 {
		t.Fatal("read scope has no tools")
	}
	for _, tool := range readOnly {
		if tool.method != http.MethodGet {
			t.Errorf("read scope exposed %s operation %q", tool.method, tool.Name)
		}
	}
	readWrite := server.mcpToolsFor(false, "read-write")
	for _, tool := range readWrite {
		if tool.method == http.MethodDelete || tool.adminOnly {
			t.Errorf("read-write scope exposed restricted operation %q", tool.Name)
		}
	}
	if _, ok := server.mcpToolByNameForScope("missing", false, "read"); ok {
		t.Fatal("unknown tool was found")
	}
}

func TestMCPOnlyAcceptsPOST(t *testing.T) {
	server, _ := newMCPTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	recorder := httptest.NewRecorder()
	server.handleMCP(recorder, request)
	if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET response = %d Allow %q", recorder.Code, recorder.Header().Get("Allow"))
	}
}

func TestMCPDispatchUsesConfiguredRuntimeHandler(t *testing.T) {
	server := &Server{}
	var dispatched bool
	server.runtimeHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatched = true
		if r.Header.Get("Authorization") != "Bearer scoped-token" {
			t.Errorf("dispatched authorization = %q", r.Header.Get("Authorization"))
		}
		if r.RemoteAddr != "192.0.2.10" || r.Host != "tachyonci.example.test" {
			t.Errorf("dispatched client identity = %q %q", r.RemoteAddr, r.Host)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	parent := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	parent.RemoteAddr = "192.0.2.10"
	parent.Host = "tachyonci.example.test"
	body, status, err := server.callMCPTool(parent, "scoped-token", mcpTool{
		method: http.MethodPost,
		path:   "/api/v1/projects",
	}, nil)
	if err != nil || !dispatched || status != http.StatusCreated || string(body) != `{"ok":true}` {
		t.Fatalf("MCP runtime dispatch = body %q status %d err %v dispatched %t", body, status, err, dispatched)
	}
}

func TestMCPToolSchemaIncludesOpenAPIRequestBody(t *testing.T) {
	operation := map[string]any{
		"operationId": "createProject",
		"summary":     "Create a project",
		"requestBody": map[string]any{
			"required": true,
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": map[string]any{
						"type":       "object",
						"properties": map[string]any{"name": map[string]any{"type": "string"}},
					},
				},
			},
		},
	}
	tool, ok := mcpToolFromOpenAPI("/api/v1/projects", http.MethodPost, operation, false, "administration")
	if !ok {
		t.Fatal("OpenAPI operation did not produce an MCP tool")
	}
	properties := tool.InputSchema["properties"].(map[string]any)
	body := properties["body"].(map[string]any)
	bodyProperties := body["properties"].(map[string]any)
	if bodyProperties["name"] == nil {
		t.Fatal("MCP body schema omitted OpenAPI request fields")
	}
	required := tool.InputSchema["required"].([]string)
	if len(required) != 1 || required[0] != "body" {
		t.Fatalf("required tool inputs = %v, want [body]", required)
	}
}

func TestMCPUsesGeneratedProjectRequestSchema(t *testing.T) {
	documentBytes, err := swagger.GenerateJSON()
	if err != nil {
		t.Fatalf("generate OpenAPI: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(documentBytes, &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	paths := document["paths"].(map[string]any)
	projectPath := paths["/api/v1/projects"].(map[string]any)
	operation := projectPath[strings.ToLower(http.MethodPost)].(map[string]any)
	tool, ok := mcpToolFromOpenAPI("/api/v1/projects", http.MethodPost, operation, false, "administration")
	if !ok {
		t.Fatal("generated project operation did not produce an MCP tool")
	}
	properties := tool.InputSchema["properties"].(map[string]any)
	body := properties["body"].(map[string]any)
	bodyProperties := body["properties"].(map[string]any)
	for _, name := range []string{"name", "repository_url", "branch", "auto_detect", "storage_connection_id"} {
		if bodyProperties[name] == nil {
			t.Errorf("generated MCP project schema omitted field %q", name)
		}
	}
}

func TestMCPPingUnknownMethodAndToolDispatch(t *testing.T) {
	server, token := newMCPTestServer(t)
	server.router = http.NewServeMux()
	dispatched := false
	healthTool, found := findMCPTool(server.mcpTools(false), "/api/v1/server/healthz", http.MethodGet)
	if !found {
		t.Fatal("health operation is missing from OpenAPI-derived MCP tools")
	}
	server.router.HandleFunc(healthTool.path, func(w http.ResponseWriter, r *http.Request) {
		dispatched = true
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Accept") != "application/json" {
			t.Errorf("dispatched request = %s, headers=%v", r.Method, r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	post := func(method, name string) *httptest.ResponseRecorder {
		params := `{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + mcpProtocolVersion + `"}}`
		if name != "" {
			params = `{"name":"` + name + `","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"` + mcpProtocolVersion + `"}}`
		}
		body := `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":` + params + `}`
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
		request.Header.Set("Mcp-Method", method)
		if name != "" {
			request.Header.Set("Mcp-Name", name)
		}
		recorder := httptest.NewRecorder()
		server.handleMCP(recorder, request)
		return recorder
	}
	if ping := post("ping", ""); ping.Code != http.StatusOK || !strings.Contains(ping.Body.String(), `"result":{}`) {
		t.Fatalf("ping response = %d %s", ping.Code, ping.Body.String())
	}
	unknown := post("sampling/create", "")
	if unknown.Code != http.StatusNotFound || !strings.Contains(unknown.Body.String(), `"code":-32601`) {
		t.Fatalf("unknown method response = %d %s", unknown.Code, unknown.Body.String())
	}
	called := post("tools/call", healthTool.Name)
	var toolResponse struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(called.Body.Bytes(), &toolResponse); err != nil {
		t.Fatal(err)
	}
	if called.Code != http.StatusOK || !dispatched || len(toolResponse.Result.Content) != 1 || toolResponse.Result.Content[0].Text != `{"ok":true}` {
		t.Fatalf("tool call = %d dispatched=%t body=%s", called.Code, dispatched, called.Body.String())
	}
}

func findMCPTool(tools []mcpTool, path, method string) (mcpTool, bool) {
	for _, tool := range tools {
		if tool.path == path && tool.method == method {
			return tool, true
		}
	}
	return mcpTool{}, false
}

func TestMCPNameDecodingAndRequestMetadataValidation(t *testing.T) {
	encoded := "=?base64?" + "Y2Fmw6k=" + "?="
	if got, ok := decodeMCPName(encoded); !ok || got != "café" {
		t.Fatalf("decodeMCPName() = %q, %t", got, ok)
	}
	for _, invalid := range []string{"", "=?base64?%%%?=", "bad\nname"} {
		if _, ok := decodeMCPName(invalid); ok {
			t.Errorf("decodeMCPName(%q) accepted invalid metadata", invalid)
		}
	}
	if mcpBodyVersionMatches(nil) || mcpBodyVersionMatches(map[string]json.RawMessage{"io.modelcontextprotocol/protocolVersion": json.RawMessage(`"wrong"`)}) {
		t.Fatal("mcpBodyVersionMatches() accepted missing or unsupported version")
	}
}
