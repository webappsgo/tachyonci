package swagger

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode"
)

// GenerateJSON creates the embedded OpenAPI document from the annotations.
func GenerateJSON() ([]byte, error) {
	return GenerateJSONFor(Operations)
}

func GenerateJSONFor(operations []Operation) ([]byte, error) {
	paths := make(map[string]map[string]any)
	operationIDs := make(map[string]struct{}, len(operations))
	for _, operation := range operations {
		operationID := operation.OperationID
		if operationID == "" {
			operationID = defaultOperationID(operation.Method, operation.Path)
		}
		if !validOperationID(operationID) {
			return nil, fmt.Errorf("invalid OpenAPI operationId %q for %s %s", operationID, strings.ToUpper(operation.Method), operation.Path)
		}
		if _, exists := operationIDs[operationID]; exists {
			return nil, fmt.Errorf("duplicate OpenAPI operationId %q", operationID)
		}
		operationIDs[operationID] = struct{}{}
		methods := paths[operation.Path]
		if methods == nil {
			methods = make(map[string]any)
			paths[operation.Path] = methods
		}
		entry := map[string]any{
			"operationId": operationID,
			"summary":     operation.Summary,
			"tags":        []string{operation.Tag},
			"responses":   operationResponses(operation),
		}
		if operation.Auth == "Session" {
			entry["security"] = []map[string][]string{{"AdminSessionCookie": {}}, {"UserSessionCookie": {}}}
		} else if operation.Auth != "" && operation.Auth != "None" {
			entry["security"] = []map[string][]string{{operation.Auth: {}}}
		}
		for name, value := range operation.Extensions {
			entry[name] = value
		}
		if len(operation.QueryParameters) > 0 {
			parameters := append([]map[string]any(nil), operation.QueryParameters...)
			entry["parameters"] = parameters
		}
		if operation.RequestBody {
			mediaTypes := operation.RequestMediaTypes
			if len(mediaTypes) == 0 && operation.RequestMediaType != "" {
				mediaTypes = []string{operation.RequestMediaType}
			}
			if len(mediaTypes) == 0 {
				mediaTypes = []string{"application/json"}
			}
			schema := operation.RequestSchema
			if schema == nil {
				schema = map[string]any{
					"type":                 "object",
					"additionalProperties": true,
					"x-schema-incomplete":  true,
				}
			}
			content := make(map[string]any, len(mediaTypes))
			for _, mediaType := range mediaTypes {
				mediaSchema := operation.RequestSchemas[mediaType]
				if mediaSchema == nil {
					mediaSchema = schema
				}
				content[mediaType] = map[string]any{"schema": mediaSchema}
			}
			entry["requestBody"] = map[string]any{
				"required": true,
				"content":  content,
			}
		}
		methods[operation.Method] = entry
	}
	for path, methods := range paths {
		for _, parameter := range pathParameters(path) {
			for _, raw := range methods {
				operation := raw.(map[string]any)
				parameters, _ := operation["parameters"].([]map[string]any)
				parameters = append(parameters, map[string]any{
					"name": parameter, "in": "path", "required": true,
					"schema": map[string]string{"type": "string"},
				})
				operation["parameters"] = parameters
			}
		}
	}
	document := map[string]any{
		"openapi": "3.0.3",
		"info": map[string]string{
			"title": "TachyonCI API", "version": "1.0.0",
			"description": "CI/CD Application Server API",
		},
		"components": map[string]any{"securitySchemes": map[string]any{
			"BearerAuth":         map[string]string{"type": "apiKey", "name": "Authorization", "in": "header", "description": "Bearer token"},
			"AdminSessionCookie": map[string]string{"type": "apiKey", "name": "admin_session", "in": "cookie", "description": "Server administrator web session cookie"},
			"UserSessionCookie":  map[string]string{"type": "apiKey", "name": "user_session", "in": "cookie", "description": "Regular user web session cookie"},
			"ProviderSignature":  map[string]string{"type": "apiKey", "name": "X-Hub-Signature-256", "in": "header", "description": "Provider webhook signature"},
		}},
		"paths": paths,
	}
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal OpenAPI document: %w", err)
	}
	return append(data, '\n'), nil
}

func defaultOperationID(method, path string) string {
	var builder strings.Builder
	builder.WriteString(strings.ToLower(method))
	for _, segment := range strings.Split(path, "/") {
		segment = strings.Trim(segment, "{}")
		var word strings.Builder
		appendWord := func() {
			if word.Len() == 0 {
				return
			}
			value := []rune(strings.ToLower(word.String()))
			value[0] = unicode.ToUpper(value[0])
			builder.WriteString(string(value))
			word.Reset()
		}
		for _, r := range segment {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				word.WriteRune(r)
			} else {
				appendWord()
			}
		}
		appendWord()
	}
	return builder.String()
}

func validOperationID(value string) bool {
	if value == "" {
		return false
	}
	for index, r := range value {
		if index == 0 && !unicode.IsLower(r) {
			return false
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func operationResponses(operation Operation) map[string]any {
	if operation.Path == "/api/v1/webhooks/{provider}" && operation.Method == "post" {
		return map[string]any{
			"200": map[string]any{"description": "Duplicate delivery acknowledged without processing"},
			"202": responseWithMediaTypes("Delivery accepted and build queued", operation),
			"400": errorJSONResponse("Invalid request or provider delivery id exceeds 255 characters"),
			"401": map[string]any{"description": "Invalid provider signature; response body is empty"},
			"404": errorJSONResponse("Provider not found or repository not registered"),
			"413": errorJSONResponse("Request body exceeds 1 MiB"),
			"415": errorJSONResponse("Content-Type must be application/json"),
			"429": errorJSONResponse("Failed authentication rate limit exceeded"),
			"503": map[string]any{
				"description": "Delivery record or build queue unavailable; the provider may retry",
				"headers": map[string]any{
					"Retry-After": map[string]any{"description": "Minimum seconds before retrying", "schema": map[string]string{"type": "string"}},
				},
				"content": map[string]any{"application/json": map[string]any{"schema": canonicalErrorResponseSchema()}},
			},
		}
	}
	if strings.HasPrefix(operation.Path, "/api/v1/server/reports/") {
		return map[string]any{
			"204": map[string]any{"description": "Report accepted; no response body"},
			"404": map[string]any{"description": "Unknown report type; no response body"},
			"405": map[string]any{"description": "Method not supported; no response body"},
			"415": map[string]any{"description": "Unsupported media type; no response body"},
			"429": map[string]any{"description": "Rate limit exceeded; no response body"},
		}
	}
	if operation.Path == "/api/v1/server/graphql" || operation.Path == "/api/graphql" {
		return map[string]any{
			"200": jsonResponse("GraphQL response", graphQLResponseSchema()),
			"400": errorJSONResponse("Request failed before GraphQL execution"),
			"401": errorJSONResponse("Authentication required"),
			"404": errorJSONResponse("Resource not found"),
			"429": errorJSONResponse("Rate limit exceeded"),
		}
	}
	if operation.Path == "/api/v1/server/mcp" || operation.Path == "/api/mcp" || operation.Path == "/mcp" {
		return map[string]any{
			"200": jsonResponse("JSON-RPC response", jsonRPCResponseSchema()),
			"400": errorJSONResponseWithSchema("Invalid request", mcpErrorResponseSchema()),
			"401": errorJSONResponseWithSchema("Authentication required", mcpErrorResponseSchema()),
			"403": errorJSONResponseWithSchema("Request origin is forbidden", mcpErrorResponseSchema()),
			"404": errorJSONResponseWithSchema("Method not found", mcpErrorResponseSchema()),
			"405": errorJSONResponseWithSchema("Method not supported", mcpErrorResponseSchema()),
			"429": errorJSONResponseWithSchema("Rate limit exceeded", mcpErrorResponseSchema()),
		}
	}
	if len(operation.Responses) == 0 {
		responses := map[string]any{
			"200": responseWithMediaTypes("Successful response", operation),
			"400": errorJSONResponse("Invalid request"),
			"401": errorJSONResponse("Authentication required"),
			"404": errorJSONResponse("Resource not found"),
		}
		return responses
	}
	responses := make(map[string]any, len(operation.Responses))
	for status, description := range operation.Responses {
		var response map[string]any
		if strings.HasPrefix(status, "2") {
			response = responseWithMediaTypes(description, operation)
		} else if strings.HasPrefix(status, "4") || strings.HasPrefix(status, "5") {
			response = errorJSONResponse(description)
		} else {
			response = map[string]any{"description": description}
		}
		responses[status] = response
	}
	return responses
}

func jsonResponse(description string, schema map[string]any) map[string]any {
	response := map[string]any{"description": description}
	if schema != nil {
		response["content"] = map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	return response
}

func responseWithMediaTypes(description string, operation Operation) map[string]any {
	response := map[string]any{"description": description}
	if operation.ResponseSchema != nil && len(operation.ResponseMediaTypes) == 0 {
		return jsonResponse(description, operation.ResponseSchema)
	}
	if len(operation.ResponseMediaTypes) == 0 {
		return response
	}
	content := make(map[string]any, len(operation.ResponseMediaTypes))
	for _, mediaType := range operation.ResponseMediaTypes {
		schema := operation.ResponseSchemas[mediaType]
		if schema == nil && mediaType == "application/json" && operation.ResponseSchema != nil {
			schema = operation.ResponseSchema
		}
		if schema == nil {
			schema = map[string]any{"type": "string"}
			if mediaType == "application/octet-stream" || mediaType == "text/csv" || mediaType == "text/plain" || mediaType == "text/markdown" || mediaType == "application/x-ndjson" {
				schema["format"] = "binary"
			}
		}
		content[mediaType] = map[string]any{"schema": schema}
	}
	response["content"] = content
	return response
}

func errorJSONResponse(description string) map[string]any {
	return errorJSONResponseWithSchema(description, canonicalErrorResponseSchema())
}

func errorJSONResponseWithSchema(description string, schema map[string]any) map[string]any {
	return map[string]any{
		"description": description,
		"content":     map[string]any{"application/json": map[string]any{"schema": schema}},
	}
}

func pathParameters(path string) []string {
	var parameters []string
	for i := 0; i < len(path); i++ {
		if path[i] != '{' {
			continue
		}
		end := i + 1
		for end < len(path) && path[end] != '}' {
			end++
		}
		if end < len(path) && end > i+1 {
			parameters = append(parameters, path[i+1:end])
			i = end
		}
	}
	return parameters
}

// WriteGeneratedSpec writes the source-controlled embedded spec artifact.
func WriteGeneratedSpec(path string) error {
	data, err := GenerateJSON()
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write generated OpenAPI document: %w", err)
	}
	return nil
}
