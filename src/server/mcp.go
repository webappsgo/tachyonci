package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/swagger"
)

const mcpProtocolVersion = "2026-07-28"

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  struct {
		Name      string                     `json:"name"`
		URI       string                     `json:"uri"`
		Arguments map[string]json.RawMessage `json:"arguments"`
		Meta      map[string]json.RawMessage `json:"_meta"`
	} `json:"params"`
}

type mcpTool struct {
	Name            string         `json:"name"`
	Description     string         `json:"description"`
	InputSchema     map[string]any `json:"inputSchema"`
	Annotations     map[string]any `json:"annotations"`
	method          string
	path            string
	adminOnly       bool
	pathParameters  []string
	queryParameters []string
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeMCPEnvelopeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only POST is supported")
		return
	}
	if !s.mcpOriginAllowed(r) {
		writeMCPError(w, http.StatusForbidden, nil, -32000, "Origin is not allowed")
		return
	}
	token := bearerToken(r.Header.Get("Authorization"))
	if token == "" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeMCPError(w, http.StatusUnauthorized, nil, -32001, "A valid bearer token is required")
		return
	}
	var userIsAdmin bool
	var scope string
	authenticated := false
	if s.userMiddleware != nil {
		if user, _, err := s.userMiddleware.ResolveBearer(r.Context(), token); err == nil {
			userIsAdmin = user.IsAdmin
			scope = "global"
			authenticated = true
		}
	}
	if !authenticated && s.userService != nil {
		if user, tokenScope, err := s.userService.ResolveAPIToken(r.Context(), token); err == nil {
			userIsAdmin = user.IsAdmin
			scope = tokenScope
			authenticated = true
		}
	}
	if !authenticated && s.adminMiddleware != nil {
		if account, tokenScope, err := s.adminMiddleware.AccountAndScopeFromRequest(r); err == nil && account != nil && account.Role == "admin" {
			userIsAdmin = true
			scope = tokenScope
			if scope == "full" {
				scope = "global"
			}
			authenticated = true
		}
	}
	if !authenticated || scope == "agent" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeMCPError(w, http.StatusUnauthorized, nil, -32001, "A valid bearer token is required")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeMCPEnvelopeError(w, http.StatusBadRequest, "INVALID_BODY", "request body is too large or unreadable")
		return
	}
	var request mcpRequest
	if err := json.Unmarshal(body, &request); err != nil || request.JSONRPC != "2.0" || request.Method == "" {
		writeMCPEnvelopeError(w, http.StatusBadRequest, "INVALID_JSON_RPC", "request must be a JSON-RPC 2.0 object")
		return
	}
	if request.Method == "initialize" || r.Header.Get("MCP-Protocol-Version") != mcpProtocolVersion {
		writeMCPError(w, http.StatusBadRequest, request.ID, -32021, "Unsupported protocol version; supported versions: "+mcpProtocolVersion)
		return
	}
	if len(request.ID) == 0 {
		writeMCPError(w, http.StatusBadRequest, nil, -32600, "Invalid Request")
		return
	}
	if r.Header.Get("MCP-Protocol-Version") == "" || r.Header.Get("Mcp-Method") != request.Method || !mcpBodyVersionMatches(request.Params.Meta) {
		writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "Header mismatch")
		return
	}
	if request.Method == "tools/call" || request.Method == "resources/read" || request.Method == "prompts/get" {
		name := request.Params.Name
		if name == "" {
			name = request.Params.URI
		}
		headerName, ok := decodeMCPName(r.Header.Get("Mcp-Name"))
		if !ok || name == "" || headerName != name {
			writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "Header mismatch")
			return
		}
	}
	if request.Method == "ping" {
		writeMCPResult(w, request.ID, map[string]any{})
		return
	}
	if request.Method == "tools/list" {
		tools := s.mcpToolsFor(userIsAdmin, scope)
		publicTools := make([]mcpTool, 0, len(tools))
		for _, tool := range tools {
			tool.method, tool.path, tool.adminOnly = "", "", false
			publicTools = append(publicTools, tool)
		}
		writeMCPResult(w, request.ID, map[string]any{"tools": publicTools})
		return
	}
	if request.Method != "tools/call" {
		writeMCPError(w, http.StatusNotFound, request.ID, -32601, "Method not found")
		return
	}
	tool, ok := s.mcpToolByNameForScope(request.Params.Name, userIsAdmin, scope)
	if !ok {
		writeMCPError(w, http.StatusBadRequest, request.ID, -32602, "Unknown tool")
		return
	}
	response, status, err := s.callMCPTool(r, token, tool, request.Params.Arguments)
	if err != nil {
		writeMCPError(w, http.StatusInternalServerError, request.ID, -32603, "Tool execution failed")
		return
	}
	result := map[string]any{"content": []map[string]string{{"type": "text", "text": string(response)}}}
	if status < 200 || status >= 300 {
		result["isError"] = true
	}
	writeMCPResult(w, request.ID, result)
}

func (s *Server) mcpOriginAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if s.ownOriginAllowed(r, origin) {
		return true
	}
	for _, allowed := range strings.Split(s.config.Server.CORS, ",") {
		allowed = strings.TrimSpace(allowed)
		if allowed != "" && allowed != "*" && sameOrigin(origin, allowed) {
			return true
		}
	}
	return false
}

func sameOrigin(left, right string) bool {
	a, errA := url.Parse(left)
	b, errB := url.Parse(right)
	return errA == nil && errB == nil && a.Scheme != "" && a.Host != "" && a.Path == "" && a.RawQuery == "" && a.Fragment == "" && strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func bearerToken(value string) string {
	const prefix = "Bearer "
	if !strings.HasPrefix(value, prefix) {
		return ""
	}
	token := strings.TrimSpace(strings.TrimPrefix(value, prefix))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return ""
	}
	return token
}

func mcpBodyVersionMatches(meta map[string]json.RawMessage) bool {
	var version string
	return json.Unmarshal(meta["io.modelcontextprotocol/protocolVersion"], &version) == nil && version == mcpProtocolVersion
}

func decodeMCPName(value string) (string, bool) {
	const prefix, suffix = "=?base64?", "?="
	if strings.HasPrefix(value, prefix) && strings.HasSuffix(value, suffix) {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(value, prefix), suffix))
		return string(decoded), err == nil && utf8.Valid(decoded)
	}
	for _, r := range value {
		if r < 0x20 || r > 0x7e {
			return "", false
		}
	}
	return value, value != ""
}

func (s *Server) mcpTools(admin bool) []mcpTool {
	return s.mcpToolsFor(admin, "global")
}

func (s *Server) mcpToolsFor(admin bool, scope string) []mcpTool {
	var document struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(swagger.SwaggerJSON, &document) != nil {
		return nil
	}
	paths := make([]string, 0, len(document.Paths))
	for path := range document.Paths {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var tools []mcpTool
	for _, path := range paths {
		if !strings.HasPrefix(path, "/api/v1") || (path != "/api/v1" && !strings.HasPrefix(path, "/api/v1/")) {
			continue
		}
		methods := make([]string, 0, len(document.Paths[path]))
		for method := range document.Paths[path] {
			methods = append(methods, method)
		}
		sort.Strings(methods)
		for _, method := range methods {
			raw := document.Paths[path][method]
			var operation map[string]any
			if json.Unmarshal(raw, &operation) != nil {
				continue
			}
			tool, ok := mcpToolFromOpenAPI(path, method, operation, admin, s.config.Server.AdminPath)
			if !ok || !mcpScopeAllows(tool, scope, admin) {
				continue
			}
			tool.path = strings.Replace(tool.path, "/api/v1", "/api/"+s.config.Server.APIVersion, 1)
			tools = append(tools, tool)
		}
	}
	return tools
}

func mcpToolFromOpenAPI(path, method string, operation map[string]any, admin bool, adminPath string) (mcpTool, bool) {
	method = strings.ToUpper(method)
	if method != http.MethodGet && method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch && method != http.MethodDelete {
		return mcpTool{}, false
	}
	operationID, _ := operation["operationId"].(string)
	summary, _ := operation["summary"].(string)
	description, _ := operation["description"].(string)
	if description == "" {
		description = summary
	}
	if operationID == "" || description == "" || mcpOperationForbidden(path, operationID+" "+summary+" "+description) {
		return mcpTool{}, false
	}
	adminOnly := mcpOperationAdminOnly(path, adminPath)
	if adminOnly && !admin {
		return mcpTool{}, false
	}
	properties := make(map[string]any)
	var required []string
	var pathParameters, queryParameters []string
	parameters, _ := operation["parameters"].([]any)
	for _, item := range parameters {
		parameter, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := parameter["name"].(string)
		location, _ := parameter["in"].(string)
		if name == "" {
			continue
		}
		schema := mcpOpenAPISchema(parameter)
		if location == "body" {
			if schema == nil {
				schema = map[string]any{"type": "object"}
			}
			properties["body"] = schema
			if parameter["required"] == true {
				required = append(required, "body")
			}
			continue
		}
		if location != "path" && location != "query" {
			continue
		}
		if schema == nil {
			schema = map[string]any{"type": "string"}
		}
		properties[name] = schema
		if parameter["required"] == true {
			required = append(required, name)
		}
		if location == "path" {
			pathParameters = append(pathParameters, name)
		} else {
			queryParameters = append(queryParameters, name)
		}
	}
	if requestBody, ok := operation["requestBody"].(map[string]any); ok {
		if schema := mcpRequestBodySchema(requestBody); schema != nil {
			properties["body"] = schema
			if requestBody["required"] == true {
				required = append(required, "body")
			}
		}
	}
	annotations := map[string]any{
		"readOnlyHint": method == http.MethodGet,
	}
	if method == http.MethodPut || method == http.MethodDelete {
		annotations["idempotentHint"] = true
	}
	if method == http.MethodDelete {
		annotations["destructiveHint"] = true
	}
	return mcpTool{
		Name: operationID, Description: description,
		InputSchema: map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false},
		Annotations: annotations, method: method, path: path, adminOnly: adminOnly,
		pathParameters: pathParameters, queryParameters: queryParameters,
	}, true
}

func mcpRequestBodySchema(requestBody map[string]any) map[string]any {
	content, ok := requestBody["content"].(map[string]any)
	if !ok {
		return nil
	}
	media, ok := content["application/json"].(map[string]any)
	if !ok {
		return nil
	}
	schema, _ := media["schema"].(map[string]any)
	return schema
}

func mcpOpenAPISchema(parameter map[string]any) map[string]any {
	if schema, ok := parameter["schema"].(map[string]any); ok {
		return schema
	}
	schema := make(map[string]any)
	for _, key := range []string{"type", "format", "description", "enum", "items", "default", "minimum", "maximum", "minLength", "maxLength", "pattern"} {
		if value, ok := parameter[key]; ok {
			schema[key] = value
		}
	}
	if len(schema) == 0 {
		schema["type"] = "string"
	}
	return schema
}

func mcpOperationAdminOnly(path, adminPath string) bool {
	if strings.Contains(path, "/server/administration/") || (adminPath != "" && strings.Contains(path, "/server/"+adminPath+"/")) {
		return true
	}
	for _, route := range []string{
		"/nodes", "/security/config", "/security/statistics", "/audit/status", "/audit/config", "/audit/cleanup",
		"/compliance/config", "/compliance/mode", "/compliance/preset", "/compliance/check",
	} {
		if path == "/api/v1"+route || strings.HasPrefix(path, "/api/v1"+route+"/") {
			return true
		}
	}
	return false
}

func mcpOperationForbidden(path, operationID string) bool {
	lower := strings.ToLower(path + " " + operationID)
	for _, forbidden := range []string{
		"/server/mcp", "/auth/", "/oauth", "/password", "/register", "/logout",
		"/token", " token", "oauth", "/passkey", "/totp", "/2fa", "/activation", "/activate",
	} {
		if strings.Contains(lower, forbidden) {
			return true
		}
	}
	if strings.Contains(lower, "/webhooks/") {
		return true
	}
	if strings.Contains(lower, "/nodes/register") || strings.Contains(lower, "/heartbeat") {
		return true
	}
	return false
}

func mcpScopeAllows(tool mcpTool, scope string, admin bool) bool {
	if tool.adminOnly && !admin {
		return false
	}
	switch scope {
	case "read":
		return tool.method == http.MethodGet
	case "read-write":
		return !tool.adminOnly && tool.method != http.MethodDelete
	case "global", "":
		return true
	default:
		return false
	}
}

func (s *Server) mcpToolByNameForScope(name string, admin bool, scope string) (mcpTool, bool) {
	for _, tool := range s.mcpToolsFor(admin, scope) {
		if tool.Name == name {
			return tool, true
		}
	}
	return mcpTool{}, false
}

func (s *Server) callMCPTool(parent *http.Request, token string, tool mcpTool, args map[string]json.RawMessage) ([]byte, int, error) {
	path := tool.path
	for _, key := range tool.pathParameters {
		raw := args[key]
		if len(raw) == 0 {
			return []byte(`{"error":"missing path parameter"}`), http.StatusBadRequest, nil
		}
		value, ok := mcpArgumentString(raw)
		if !ok || value == "" {
			return []byte(`{"error":"invalid path parameter"}`), http.StatusBadRequest, nil
		}
		path = strings.Replace(path, "{"+key+"}", url.PathEscape(value), 1)
	}
	query := url.Values{}
	for _, key := range tool.queryParameters {
		if raw := args[key]; len(raw) > 0 {
			values, ok := mcpArgumentValues(raw)
			if !ok {
				return []byte(`{"error":"invalid query parameter"}`), http.StatusBadRequest, nil
			}
			for _, value := range values {
				query.Add(key, value)
			}
		}
	}
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var body io.Reader
	if raw := args["body"]; len(raw) > 0 {
		var normalized bytes.Buffer
		if err := json.Compact(&normalized, raw); err != nil {
			return []byte(`{"error":"invalid body"}`), http.StatusBadRequest, nil
		}
		body = &normalized
	}
	request, err := http.NewRequestWithContext(parent.Context(), tool.method, path, body)
	if err != nil {
		return nil, 0, err
	}
	request.RemoteAddr = parent.RemoteAddr
	request.Host = parent.Host
	request.TLS = parent.TLS
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	dispatcher := s.runtimeHandler
	if dispatcher == nil {
		dispatcher = s.router
	}
	dispatcher.ServeHTTP(response, request)
	return bytes.TrimSpace(response.Body.Bytes()), response.Code, nil
}

func mcpArgumentString(raw json.RawMessage) (string, bool) {
	values, ok := mcpArgumentValues(raw)
	if !ok || len(values) != 1 {
		return "", false
	}
	return values[0], true
}

func mcpArgumentValues(raw json.RawMessage) ([]string, bool) {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	if list, ok := value.([]any); ok {
		values := make([]string, 0, len(list))
		for _, item := range list {
			value, ok := mcpScalarString(item)
			if !ok {
				return nil, false
			}
			values = append(values, value)
		}
		return values, true
	}
	valueString, ok := mcpScalarString(value)
	if !ok {
		return nil, false
	}
	return []string{valueString}, true
}

func mcpScalarString(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case json.Number:
		return typed.String(), true
	case bool:
		return strconv.FormatBool(typed), true
	default:
		return "", false
	}
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeMCPJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeMCPError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	writeMCPJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
}

func writeMCPEnvelopeError(w http.ResponseWriter, status int, code, message string) {
	writeMCPJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
}

func writeMCPJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
