package swagger

import (
	"sort"
	"strings"
)

// Operation is the code-owned OpenAPI annotation for a public product API.
// Paths use the default API version and admin path so generated clients can call
// this server without resolving template placeholders.
type Operation struct {
	OperationID        string
	Path               string
	Method             string
	Summary            string
	Tag                string
	Auth               string
	RequestBody        bool
	RequestSchema      map[string]any
	RequestSchemas     map[string]map[string]any
	RequestMediaType   string
	RequestMediaTypes  []string
	ResponseMediaTypes []string
	ResponseSchemas    map[string]map[string]any
	QueryParameters    []map[string]any
	Responses          map[string]string
	ResponseSchema     map[string]any
	Extensions         map[string]any
}

// Operations is the code-owned OpenAPI catalog. Keep each method as an
// independent annotation so route drift can be reported precisely.
var curatedOperations = []Operation{
	{Path: "/api/v1", Method: "get", Summary: "Read the API root discovery envelope", Tag: "Discovery", Auth: "None", ResponseSchema: autodiscoverResponseSchema()},
	{Path: "/api/v1/projects", Method: "get", Summary: "List the caller's projects", Tag: "Projects", Auth: "BearerAuth", ResponseSchema: projectListResponseSchema()},
	{Path: "/api/v1/projects", Method: "post", Summary: "Create a project", Tag: "Projects", Auth: "BearerAuth", RequestBody: true, RequestSchema: projectCreateSchema(), ResponseSchema: projectResponseSchema()},
	{Path: "/api/v1/projects/{project_id}", Method: "get", Summary: "Read an owned project", Tag: "Projects", Auth: "BearerAuth", ResponseSchema: projectResponseSchema()},
	{Path: "/api/v1/projects/{project_id}", Method: "patch", Summary: "Update an owned project", Tag: "Projects", Auth: "BearerAuth", RequestBody: true, RequestSchema: projectUpdateSchema(), ResponseSchema: projectResponseSchema()},
	{Path: "/api/v1/projects/{project_id}", Method: "delete", Summary: "Delete an owned project", Tag: "Projects", Auth: "BearerAuth"},
	{Path: "/api/v1/projects/{project_id}/pipelines", Method: "get", Summary: "List detected or configured pipelines", Tag: "Pipelines", Auth: "BearerAuth"},
	{Path: "/api/v1/projects/{project_id}/pipelines/{pipeline_id}", Method: "get", Summary: "Read a pipeline definition", Tag: "Pipelines", Auth: "BearerAuth"},
	{Path: "/api/v1/projects/{project_id}/builds", Method: "get", Summary: "List project builds", Tag: "Builds", Auth: "BearerAuth", ResponseSchema: buildListResponseSchema()},
	{Path: "/api/v1/projects/{project_id}/builds", Method: "post", Summary: "Trigger a project build", Tag: "Builds", Auth: "BearerAuth", RequestBody: true, RequestSchema: buildTriggerSchema(), ResponseSchema: buildResponseSchema()},
	{Path: "/api/v1/builds/{build_id}", Method: "get", Summary: "Read build state", Tag: "Builds", Auth: "BearerAuth", ResponseSchema: buildResponseSchema()},
	{Path: "/api/v1/builds/{build_id}/cancel", Method: "post", Summary: "Cancel an active build", Tag: "Builds", Auth: "BearerAuth", ResponseSchema: buildResponseSchema()},
	{Path: "/api/v1/builds/{build_id}/logs", Method: "get", Summary: "Read or stream build logs", Tag: "Builds", Auth: "BearerAuth"},
	{Path: "/api/v1/builds/{build_id}/artifacts", Method: "get", Summary: "List signed build artifacts", Tag: "Artifacts", Auth: "BearerAuth"},
	{Path: "/api/v1/builds/{build_id}/artifacts/{artifact_id}", Method: "get", Summary: "Download an owned build artifact", Tag: "Artifacts", Auth: "BearerAuth"},
	{Path: "/api/v1/infrastructure/connections", Method: "get", Summary: "List infrastructure connections", Tag: "Infrastructure", Auth: "BearerAuth", ResponseSchema: connectionListResponseSchema()},
	{Path: "/api/v1/infrastructure/connections", Method: "post", Summary: "Add an infrastructure connection", Tag: "Infrastructure", Auth: "BearerAuth", RequestBody: true, RequestSchema: connectionCreateSchema(), ResponseSchema: connectionResponseSchema()},
	{Path: "/api/v1/infrastructure/connections/{connection_id}", Method: "get", Summary: "Read safe connection metadata", Tag: "Infrastructure", Auth: "BearerAuth", ResponseSchema: connectionResponseSchema()},
	{Path: "/api/v1/infrastructure/connections/{connection_id}", Method: "patch", Summary: "Update an owned connection", Tag: "Infrastructure", Auth: "BearerAuth", RequestBody: true, RequestSchema: connectionUpdateSchema(), ResponseSchema: connectionResponseSchema()},
	{Path: "/api/v1/infrastructure/connections/{connection_id}", Method: "delete", Summary: "Revoke an owned connection", Tag: "Infrastructure", Auth: "BearerAuth"},
	{Path: "/api/v1/budgets", Method: "get", Summary: "Read spending limits", Tag: "Budgets", Auth: "BearerAuth", ResponseSchema: budgetsResponseSchema()},
	{Path: "/api/v1/budgets", Method: "put", Summary: "Set spending limits", Tag: "Budgets", Auth: "BearerAuth", RequestBody: true, RequestSchema: budgetsUpdateSchema(), ResponseSchema: budgetsResponseSchema()},
	{Path: "/api/v1/infrastructure/hourly-instances/destroy-all", Method: "post", Summary: "Destroy the caller's hourly instances", Tag: "Infrastructure", Auth: "BearerAuth"},
	{Path: "/api/v1/security/reports", Method: "get", Summary: "List security scan reports", Tag: "Security", Auth: "BearerAuth"},
	{Path: "/api/v1/security/reports/{report_id}", Method: "get", Summary: "Read a security scan report", Tag: "Security", Auth: "BearerAuth"},
	{Path: "/api/v1/webhooks/{provider}", Method: "post", Summary: "Accept a provider-signed, idempotent event", Tag: "Webhooks", Auth: "ProviderSignature", RequestBody: true, QueryParameters: []map[string]any{
		{"name": "X-GitHub-Delivery", "in": "header", "required": false, "description": "GitHub delivery identifier; absent or empty values use the raw-body SHA-256", "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}},
		{"name": "X-Gitlab-Event-UUID", "in": "header", "required": false, "description": "GitLab delivery identifier; absent or empty values use the raw-body SHA-256", "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}},
		{"name": "X-Gitea-Delivery", "in": "header", "required": false, "description": "Gitea delivery identifier; absent or empty values use the raw-body SHA-256", "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}},
		{"name": "X-Forgejo-Delivery", "in": "header", "required": false, "description": "Forgejo delivery identifier; absent or empty values use the raw-body SHA-256", "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}},
		{"name": "X-Request-UUID", "in": "header", "required": false, "description": "Bitbucket Cloud delivery identifier; absent or empty values use the raw-body SHA-256", "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}},
		{"name": "X-Request-Id", "in": "header", "required": false, "description": "Bitbucket Data Center delivery identifier; absent or empty values use the raw-body SHA-256", "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}},
	}},
	{Path: "/api/v1/server/administration/security/tokens", Method: "get", Summary: "List server administrator API tokens", Tag: "Server security", Auth: "BearerAuth"},
	{Path: "/api/v1/server/administration/security/tokens/{token_id}", Method: "delete", Summary: "Revoke a server administrator API token", Tag: "Server security", Auth: "BearerAuth"},
	{Path: "/api/v1/server/administration/security/tokens/{token_id}/rotate", Method: "post", Summary: "Force server administrator API token rotation", Tag: "Server security", Auth: "BearerAuth"},
	{Path: "/api/v1/server/administration/nodes/tokens", Method: "post", Summary: "Generate a hostname-bound cluster join token", Tag: "Server", Auth: "BearerAuth", RequestBody: true},
	{Path: "/api/v1/server/administration/{admin_username}/profile", Method: "get", Summary: "Read the authenticated administrator profile", Tag: "Server security", Auth: "BearerAuth"},
	{Path: "/api/v1/server/administration/{admin_username}/profile", Method: "patch", Summary: "Update the authenticated administrator email", Tag: "Server security", Auth: "BearerAuth", RequestBody: true},
	{Path: "/api/v1/server/administration/{admin_username}/profile/password", Method: "post", Summary: "Change the authenticated administrator password", Tag: "Server security", Auth: "BearerAuth", RequestBody: true},
	{Path: "/api/v1/server/administration/{admin_username}/profile/token", Method: "get", Summary: "Read masked administrator API token metadata", Tag: "Server security", Auth: "BearerAuth"},
	{Path: "/api/v1/server/administration/{admin_username}/profile/token", Method: "post", Summary: "Create or regenerate the profile token after password and required second-factor verification", Tag: "Server security", Auth: "BearerAuth", RequestBody: true},
	{Path: "/api/v1/server/administration/{admin_username}/profile/security/passkey/setup", Method: "post", Summary: "Start administrator passkey registration", Tag: "Server security", Auth: "BearerAuth", RequestBody: true},
	{Path: "/api/v1/server/administration/{admin_username}/profile/security/passkey/register", Method: "post", Summary: "Complete administrator passkey registration", Tag: "Server security", Auth: "BearerAuth", RequestBody: true},
	{Path: "/api/v1/server/administration/{admin_username}/profile/security", Method: "get", Summary: "Read administrator multi-factor authentication status", Tag: "Server security", Auth: "BearerAuth"},
	{Path: "/api/v1/server/administration/{admin_username}/profile/security/sessions", Method: "get", Summary: "List the signed-in administrator's own sessions", Tag: "Server security", Auth: "BearerAuth"},
	{Path: "/api/v1/server/administration/{admin_username}/profile/security/sessions/{id}", Method: "delete", Summary: "End one of the administrator's own sessions other than the current session", Tag: "Server security", Auth: "BearerAuth"},
	{Path: "/api/v1/server/administration/{admin_username}/profile/security/totp/setup", Method: "post", Summary: "Start administrator TOTP enrollment", Tag: "Server security", Auth: "BearerAuth", RequestBody: true},
	{Path: "/api/v1/server/administration/{admin_username}/profile/security/totp/verify", Method: "post", Summary: "Verify administrator TOTP enrollment", Tag: "Server security", Auth: "BearerAuth", RequestBody: true},
	{Path: "/api/v1/server/auth/passkey/challenge", Method: "post", Summary: "Start administrator passkey authentication", Tag: "Authentication", Auth: "None", RequestBody: true},
	{Path: "/api/v1/server/auth/passkey/verify", Method: "post", Summary: "Verify administrator passkey authentication", Tag: "Authentication", Auth: "None", RequestBody: true},
	{Path: "/api/v1/server/auth/activate/{token}", Method: "get", Summary: "Validate the direct activation token without consuming it; return generic validity or 404 INVALID_ACTIVATION", Tag: "Server", Auth: "None"},
	{Path: "/api/v1/server/auth/activate/{token}", Method: "post", Summary: "JSON { \"password\": \"…\" }; atomically set the password and consume the token; invalid, expired, or consumed tokens return the same generic 404 INVALID_ACTIVATION", Tag: "Server", Auth: "None", RequestBody: true, RequestSchema: activationSchema()},
	{OperationID: "getSecurity", Path: "/api/v1/server/security", Method: "get", Summary: "Read public security contact channels", Tag: "Server security", Auth: "None"},
	{OperationID: "getSecurityPolicy", Path: "/api/v1/server/security/policy", Method: "get", Summary: "Read the coordinated disclosure policy", Tag: "Server security", Auth: "None"},
	{OperationID: "getAdminSecurityPolicy", Path: "/api/v1/server/administration/security/policy", Method: "get", Summary: "Read the operator disclosure policy", Tag: "Server security", Auth: "BearerAuth"},
	{OperationID: "joinCluster", Path: "/api/v1/server/{primary_admin_path}/nodes/join", Method: "post", Summary: "Join a cluster with a one-time enrollment token", Tag: "Cluster", Auth: "None", RequestBody: true},
	{OperationID: "putAdminSecurityPolicy", Path: "/api/v1/server/administration/security/policy", Method: "put", Summary: "Replace the operator disclosure policy", Tag: "Server security", Auth: "BearerAuth", RequestBody: true, RequestSchema: objectSchema(map[string]any{"policy": stringSchema()})},
	{OperationID: "deleteAdminSecurityPolicy", Path: "/api/v1/server/administration/security/policy", Method: "delete", Summary: "Reset the operator disclosure policy", Tag: "Server security", Auth: "BearerAuth"},
	{OperationID: "getSecurityThanks", Path: "/api/v1/server/security/thanks", Method: "get", Summary: "List credited security researchers", Tag: "Server security", Auth: "None"},
}

var Operations = append([]Operation(nil), curatedOperations...)

func projectCreateSchema() map[string]any {
	return objectSchema(map[string]any{
		"name":                  stringSchema(),
		"repository_url":        stringSchema(),
		"branch":                stringSchema(),
		"pipeline_config":       map[string]any{"type": "object", "additionalProperties": true},
		"auto_detect":           map[string]any{"type": "boolean"},
		"storage_connection_id": stringSchema(),
	}, "name", "repository_url")
}

func projectUpdateSchema() map[string]any {
	return objectSchema(map[string]any{
		"name":                  stringSchema(),
		"repository_url":        stringSchema(),
		"branch":                stringSchema(),
		"pipeline_config":       map[string]any{"type": "object", "additionalProperties": true},
		"auto_detect":           map[string]any{"type": "boolean"},
		"storage_connection_id": stringSchema(),
	})
}

func buildTriggerSchema() map[string]any {
	return objectSchema(map[string]any{
		"branch":     stringSchema(),
		"commit_sha": stringSchema(),
		"trigger":    map[string]any{"type": "string", "enum": []string{"push", "pr", "manual", "schedule", "api"}},
	})
}

func connectionCreateSchema() map[string]any {
	return objectSchema(map[string]any{
		"kind":        map[string]any{"type": "string", "enum": []string{"cloud", "private_server", "storage"}},
		"provider":    stringSchema(),
		"name":        stringSchema(),
		"details":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		"credentials": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string", "writeOnly": true}},
	}, "kind", "provider", "name")
}

func connectionUpdateSchema() map[string]any {
	return objectSchema(map[string]any{
		"name":        stringSchema(),
		"details":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		"credentials": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string", "writeOnly": true}},
	})
}

func budgetsUpdateSchema() map[string]any {
	return objectSchema(map[string]any{
		"monthly_budget":   map[string]any{"type": "number", "minimum": 0},
		"provider_budgets": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "number", "minimum": 0}},
	})
}

func userCredentialCreateSchema() map[string]any {
	return objectSchema(map[string]any{
		"type":        map[string]any{"type": "string", "enum": []string{"gpg", "ssh", "signing_cert"}},
		"name":        stringSchema(),
		"public_key":  stringSchema(),
		"private_key": writeOnlyStringSchema(),
		"passphrase":  writeOnlyStringSchema(),
		"generate":    map[string]any{"type": "boolean"},
		"key_size":    map[string]any{"type": "integer", "minimum": 1},
		"metadata":    stringMapSchema(),
		"is_default":  map[string]any{"type": "boolean"},
	}, "type", "name")
}

func userCredentialUpdateSchema() map[string]any {
	return objectSchema(map[string]any{
		"name":        stringSchema(),
		"public_key":  stringSchema(),
		"private_key": writeOnlyStringSchema(),
		"passphrase":  writeOnlyStringSchema(),
		"metadata":    stringMapSchema(),
		"is_default":  map[string]any{"type": "boolean"},
	})
}

func projectCredentialUpdateSchema() map[string]any {
	return objectSchema(map[string]any{
		"name":        stringSchema(),
		"description": stringSchema(),
		"value":       writeOnlyStringSchema(),
		"username":    stringSchema(),
		"password":    writeOnlyStringSchema(),
		"metadata":    stringMapSchema(),
		"expires_at":  map[string]any{"type": "string", "format": "date-time", "nullable": true},
	})
}

func writeOnlyStringSchema() map[string]any {
	return map[string]any{"type": "string", "writeOnly": true}
}

func stringMapSchema() map[string]any {
	return map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}}
}

func objectSchema(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func stringSchema() map[string]any { return map[string]any{"type": "string"} }

func queryParameter(name, kind string, required bool) map[string]any {
	schema := map[string]any{"type": kind}
	if name == "since" || name == "until" {
		schema["format"] = "date-time"
	}
	if name == "limit" {
		schema["default"] = 100
		schema["minimum"] = 1
		schema["maximum"] = 500
	}
	return map[string]any{"name": name, "in": "query", "required": required, "schema": schema}
}

func boundedQueryParameter(name string, minimum, maximum int) map[string]any {
	return map[string]any{"name": name, "in": "query", "required": false, "schema": map[string]any{
		"type": "integer", "minimum": minimum, "maximum": maximum,
	}}
}

func enumQueryParameter(name string, values ...string) map[string]any {
	return map[string]any{"name": name, "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": values}}
}

func enumQueryParameterDefault(name, defaultValue string, values ...string) map[string]any {
	parameter := enumQueryParameter(name, values...)
	parameter["schema"].(map[string]any)["default"] = defaultValue
	return parameter
}

func describedEnumQueryParameter(name, description string, values ...string) map[string]any {
	parameter := enumQueryParameter(name, values...)
	parameter["description"] = description
	return parameter
}

func autodiscoverResponseSchema() map[string]any {
	versionSchema := objectSchema(map[string]any{
		"version": stringSchema(),
		"sha256":  stringSchema(),
	}, "version", "sha256")
	data := objectSchema(map[string]any{
		"name":              stringSchema(),
		"version":           stringSchema(),
		"api":               objectSchema(map[string]any{"current_version": stringSchema()}, "current_version"),
		"urls":              map[string]any{"type": "array", "items": stringSchema()},
		"onion":             stringSchema(),
		"i2p":               stringSchema(),
		"cli_versions":      map[string]any{"type": "object", "additionalProperties": versionSchema},
		"cli_min_version":   stringSchema(),
		"agent_versions":    map[string]any{"type": "object", "additionalProperties": versionSchema},
		"agent_min_version": stringSchema(),
	}, "name", "version", "api", "urls", "cli_versions", "cli_min_version", "agent_versions", "agent_min_version")
	return objectSchema(map[string]any{
		"ok":   map[string]any{"type": "boolean", "enum": []bool{true}},
		"data": data,
	}, "ok", "data")
}

func rateLimitSettingsResponseSchema() map[string]any {
	return settingsEnvelopeResponseSchema(rateLimitSettingsProperties())
}

func rateLimitSettingsProperties() map[string]any {
	count := map[string]any{"type": "integer", "minimum": 1, "maximum": 1_000_000}
	window := map[string]any{"type": "integer", "minimum": 1, "maximum": 86400}
	classSchema := func(extra map[string]any) map[string]any {
		properties := map[string]any{"requests": count, "window": window}
		for key, schema := range extra {
			properties[key] = schema
		}
		return objectSchema(properties, sortedPropertyNames(properties)...)
	}
	limit := objectSchema(map[string]any{
		"read":          classSchema(nil),
		"write":         classSchema(nil),
		"health":        classSchema(nil),
		"strict":        classSchema(nil),
		"auth_failures": classSchema(map[string]any{"prefix_requests": count, "global_requests": count}),
		"file_upload":   classSchema(nil),
		"global_burst":  count,
	}, "read", "write", "health", "strict", "auth_failures", "file_upload", "global_burst")
	return limit["properties"].(map[string]any)
}

func securitySettingsResponseSchema() map[string]any {
	limit := objectSchema(rateLimitSettingsProperties(), "read", "write", "health", "strict", "auth_failures", "file_upload", "global_burst")
	accountLockout := objectSchema(map[string]any{
		"soft_lock_attempts":      map[string]any{"type": "integer"},
		"soft_lock_duration":      map[string]any{"type": "integer"},
		"hard_lock_attempts":      map[string]any{"type": "integer"},
		"hard_lock_duration":      map[string]any{"type": "integer"},
		"permanent_lock_attempts": map[string]any{"type": "integer"},
		"soft_lock_window":        map[string]any{"type": "integer"},
		"hard_lock_window":        map[string]any{"type": "integer"},
		"permanent_lock_window":   map[string]any{"type": "integer"},
	}, "soft_lock_attempts", "soft_lock_duration", "hard_lock_attempts", "hard_lock_duration", "permanent_lock_attempts", "soft_lock_window", "hard_lock_window", "permanent_lock_window")
	ipBlock := objectSchema(map[string]any{
		"enabled":        map[string]any{"type": "boolean"},
		"escalation":     map[string]any{"type": "boolean"},
		"first_duration": map[string]any{"type": "integer"},
		"max_duration":   map[string]any{"type": "integer"},
	}, "enabled", "escalation", "first_duration", "max_duration")
	server := objectSchema(map[string]any{
		"admin_path": stringSchema(),
		"security": objectSchema(map[string]any{
			"account_lockout": accountLockout,
			"ip_block":        ipBlock,
		}, "account_lockout", "ip_block"),
	}, "admin_path", "security")
	web := objectSchema(map[string]any{
		"cors": stringSchema(),
		"csp":  objectSchema(map[string]any{"enabled": map[string]any{"type": "boolean"}}, "enabled"),
		"hsts": objectSchema(map[string]any{
			"enabled":            map[string]any{"type": "boolean"},
			"max_age_seconds":    map[string]any{"type": "integer", "minimum": 0},
			"include_subdomains": map[string]any{"type": "boolean"},
			"preload":            map[string]any{"type": "boolean"},
		}, "enabled", "max_age_seconds", "include_subdomains", "preload"),
	}, "cors", "csp", "hsts")
	return settingsEnvelopeResponseSchema(map[string]any{"limit": limit, "server": server, "web": web})
}

func settingsEnvelopeResponseSchema(settings map[string]any) map[string]any {
	return objectSchema(map[string]any{
		"ok":   map[string]any{"type": "boolean", "enum": []bool{true}},
		"data": objectSchema(map[string]any{"settings": objectSchema(settings, sortedPropertyNames(settings)...)}, "settings"),
	}, "ok", "data")
}

func sortedPropertyNames(properties map[string]any) []string {
	keys := make([]string, 0, len(properties))
	for key := range properties {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func activationSchema() map[string]any {
	return objectSchema(map[string]any{"password": writeOnlyStringSchema()}, "password")
}

func init() {
	Operations = append(Operations, annotatedOperations...)
	applyDocumentedOperationSecurity(Operations)
	applyDocumentedOperationSchemas(Operations)
	applyDocumentedResponseStatuses(Operations)
}

func applyDocumentedResponseStatuses(operations []Operation) {
	for index := range operations {
		operation := &operations[index]
		key := operation.Method + " " + operation.Path
		switch key {
		case "post /api/v1/server/auth/register", "post /api/v1/server/auth/invite/user/{token}", "post /api/v1/server/auth/invite/server/{token}", "post /api/v1/server/administration/admins/invite":
			operation.Responses = map[string]string{"201": "Resource created", "400": "Invalid request", "401": "Authentication required", "404": "Resource not found", "409": "Conflicting resource", "422": "Validation failed", "503": "Service unavailable"}
		case "post /api/v1/server/auth/password/forgot", "post /api/v1/server/auth/username/forgot":
			operation.Responses = map[string]string{"202": "Request accepted", "400": "Invalid request", "429": "Rate limit exceeded"}
		case "post /api/v1/server/auth/ldap/{provider}":
			operation.Responses = map[string]string{"200": "Authentication completed", "202": "Browser username confirmation required", "401": "Invalid credentials", "429": "Rate limit exceeded"}
		case "post /api/v1/server/auth/ldap/{provider}/exchange", "post /api/v1/server/auth/oidc/{provider}/callback", "post /api/v1/server/auth/saml/{provider}/exchange":
			operation.Responses = map[string]string{"200": "Authentication completed", "202": "Authentication is pending", "400": "Invalid request", "401": "Authentication required"}
		}
	}
}

func applyDocumentedOperationSecurity(operations []Operation) {
	for index := range operations {
		operation := &operations[index]
		if !strings.HasPrefix(operation.Path, "/api/v1/server/auth/") {
			continue
		}
		operation.Auth = "None"
		switch operation.Path {
		case "/api/v1/server/auth/check", "/api/v1/server/auth/logout":
			operation.Auth = "BearerAuth"
		case "/api/v1/server/auth/refresh":
			operation.Auth = "Session"
		}
		condition := ""
		switch {
		case operation.Path == "/api/v1/server/auth/ldap":
			condition = "at least one LDAP provider enabled"
		case operation.Path == "/api/v1/server/auth/saml":
			condition = "at least one SAML provider enabled"
		case strings.HasPrefix(operation.Path, "/api/v1/server/auth/oidc/"):
			condition = "OIDC provider {provider} enabled"
		case strings.HasPrefix(operation.Path, "/api/v1/server/auth/ldap/"):
			condition = "LDAP provider {provider} enabled"
		case strings.HasPrefix(operation.Path, "/api/v1/server/auth/saml/"):
			condition = "SAML provider {provider} enabled"
		}
		if condition != "" {
			operation.Extensions = mergeOperationExtensions(operation.Extensions, map[string]any{"x-mounted-when": condition})
		}
	}
}

func mergeOperationExtensions(current, additional map[string]any) map[string]any {
	merged := make(map[string]any, len(current)+len(additional))
	for key, value := range current {
		merged[key] = value
	}
	for key, value := range additional {
		merged[key] = value
	}
	return merged
}
