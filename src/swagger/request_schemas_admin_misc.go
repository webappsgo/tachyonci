package swagger

import "strings"

func requestSchemaForAdminMisc(operation Operation) map[string]any {
	path := strings.Replace(operation.Path, "/api/v1/server/administration", "/api/v1/server/{admin_path}", 1)
	key := strings.ToLower(operation.Method) + " " + path
	stringField := stringSchema()
	anyObject := map[string]any{"type": "object", "additionalProperties": true}
	switch key {
	case "post /api/v1/server/{admin_path}/logs/test-format":
		return requestSchemaObject(map[string]any{
			"kind":   requestSchemaStringEnum("access", "server", "error", "audit", "security", "debug"),
			"type":   requestSchemaStringEnum("fail2ban", "syslog", "cef", "json", "text", "apache", "nginx", "custom"),
			"custom": map[string]any{"type": "string", "maxLength": 4096},
		}, "kind", "type")
	case "patch /api/v1/server/{admin_path}/logs/settings":
		return requestSchemaObject(map[string]any{"log": map[string]any{"type": "object", "additionalProperties": true}}, "log")
	case "put /api/v1/server/{admin_path}/settings/database", "post /api/v1/server/{admin_path}/settings/database/test":
		return requestSchemaObject(map[string]any{
			"driver": requestSchemaStringEnum("sqlite", "libsql", "postgres", "mysql", "mariadb", "mssql"),
			"url":    stringField, "token": map[string]any{"type": "string", "writeOnly": true, "nullable": true}, "host": stringField,
			"port": map[string]any{"oneOf": []map[string]any{{"type": "integer", "minimum": 1, "maximum": 65535}, {"type": "string", "maxLength": 0}}}, "name": stringField, "username": stringField,
			"password": map[string]any{"type": "string", "writeOnly": true, "nullable": true}, "sslmode": requestSchemaStringEnum("", "disable", "prefer", "require", "verify-ca", "verify-full"),
		}, "driver")
	case "patch /api/v1/server/{admin_path}/nodes/settings":
		return requestSchemaObject(map[string]any{
			"id":           map[string]any{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"},
			"display_name": map[string]any{"type": "string", "minLength": 1, "maxLength": 80},
			"public_url":   map[string]any{"type": "string", "format": "uri", "pattern": "^https://"},
		})
	case "put /api/v1/server/{admin_path}/nodes/api-key":
		return requestSchemaObject(map[string]any{
			"key": map[string]any{"type": "string", "minLength": 64, "maxLength": 512},
		}, "key")
	case "patch /api/v1/server/{admin_path}/branding":
		return requestSchemaObject(map[string]any{
			"branding": requestSchemaObject(map[string]any{
				"title": stringField, "tagline": stringField, "description": stringField,
				"favicon": stringField, "logo": stringField,
			}),
			"seo": requestSchemaMap(anyObject),
			"web": requestSchemaObject(map[string]any{
				"ui": requestSchemaObject(map[string]any{"theme": requestSchemaStringEnum("dark", "light", "auto"), "accent": stringField}),
			}),
		})
	case "delete /api/v1/server/{admin_path}/moderation/users/{id}":
		return requestSchemaObject(map[string]any{
			"confirm":  requestSchemaBool(),
			"username": map[string]any{"type": "string", "minLength": 1},
			"reason":   map[string]any{"type": "string", "minLength": 10, "maxLength": 500},
		}, "confirm", "username", "reason")
	case "post /api/v1/server/{admin_path}/moderation/users/{id}/password-reset":
		return requestSchemaObject(map[string]any{
			"reason": map[string]any{"type": "string", "minLength": 10, "maxLength": 500},
		}, "reason")
	case "post /api/v1/server/{admin_path}/moderation/users/{id}/2fa/disable":
		return requestSchemaObject(map[string]any{
			"confirm":  requestSchemaBool(),
			"username": map[string]any{"type": "string", "minLength": 1},
			"reason":   map[string]any{"type": "string", "minLength": 10, "maxLength": 500},
		}, "confirm", "username", "reason")
	case "put /api/v1/server/{admin_path}/moderation/users/{id}/role":
		return requestSchemaObject(map[string]any{"role": stringField}, "role")
	case "post /api/v1/server/{admin_path}/users":
		return requestSchemaObject(map[string]any{
			"username": stringField,
			"email":    map[string]any{"type": "string", "format": "email"},
			"role":     requestSchemaStringEnum("admin", "moderator", "user"),
		}, "username", "email")
	case "post /api/v1/server/{admin_path}/users/invites":
		return requestSchemaObject(map[string]any{
			"username":   stringField,
			"expires_at": map[string]any{"type": "string", "format": "date-time", "nullable": true},
			"role":       stringField,
		}, "username")
	case "patch /api/v1/server/{admin_path}/{admin_username}/notifications/preferences":
		return requestSchemaObject(map[string]any{
			"webui": requestSchemaMap(requestSchemaBool()),
			"email": requestSchemaMap(requestSchemaBool()),
		}, "webui", "email")
	case "patch /api/v1/server/{admin_path}/{admin_username}/preferences":
		return requestSchemaObject(map[string]any{
			"theme":    stringField,
			"language": stringField,
			"timezone": stringField,
		}, "theme", "language", "timezone")
	case "post /api/v1/server/{admin_path}/{admin_username}/profile/security/passkey/{id}":
		return requestSchemaObject(map[string]any{
			"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
		}, "name")
	case "post /api/v1/server/{admin_path}/{admin_username}/profile/security/recovery-keys/ack":
		return requestSchemaObject(map[string]any{
			"acknowledgement_id": writeOnlyStringSchema(),
			"acknowledged":       requestSchemaBool(),
		}, "acknowledgement_id", "acknowledged")
	case "patch /api/v1/server/{admin_path}/{admin_username}/profile":
		return requestSchemaObject(map[string]any{
			"email":            map[string]any{"type": "string", "format": "email"},
			"current_password": writeOnlyStringSchema(),
		}, "email", "current_password")
	case "post /api/v1/server/{admin_path}/{admin_username}/profile/token":
		return map[string]any{"oneOf": []map[string]any{
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema()}, "current_password"),
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "totp_code": map[string]any{"type": "string", "pattern": "^[0-9]{6}$"}}, "current_password", "totp_code"),
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "challenge_id": stringSchema(), "credential": map[string]any{"type": "object", "additionalProperties": true}}, "current_password", "challenge_id", "credential"),
		}}
	case "post /api/v1/server/{admin_path}/{admin_username}/profile/password":
		return requestSchemaObject(map[string]any{
			"current_password": writeOnlyStringSchema(),
			"new_password":     writeOnlyStringSchema(),
		}, "current_password", "new_password")
	case "patch /api/v1/server/{admin_path}/ssl":
		return requestSchemaObject(map[string]any{
			"enabled": requestSchemaBool(),
			"domains": requestSchemaArray(stringField),
			"letsencrypt": requestSchemaObject(map[string]any{
				"enabled": requestSchemaBool(), "email": stringField,
				"challenge":    requestSchemaStringEnum("http-01", "tls-alpn-01", "dns-01"),
				"dns_provider": stringField,
			}),
		})
	case "patch /api/v1/server/{admin_path}/ssl/dns-credentials":
		return requestSchemaObject(map[string]any{
			"credentials": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string", "maxLength": 4096, "writeOnly": true, "nullable": true}},
			"clear":       requestSchemaBool(), "current_password": writeOnlyStringSchema(),
		}, "current_password")
	case "patch /api/v1/server/{admin_path}/metrics":
		return requestSchemaObject(map[string]any{
			"enabled":         requestSchemaBool(),
			"root":            requestSchemaObject(map[string]any{"enabled": requestSchemaBool()}),
			"include_system":  requestSchemaBool(),
			"include_runtime": requestSchemaBool(),
			"auth": requestSchemaObject(map[string]any{
				"allow_unauthenticated": requestSchemaBool(),
				"tokens": requestSchemaObject(map[string]any{
					"prometheus": writeOnlyStringSchema(),
					"grafana":    writeOnlyStringSchema(),
					"loki":       writeOnlyStringSchema(),
				}),
			}),
		})
	}
	return nil
}
