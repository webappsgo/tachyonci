package swagger

func canonicalErrorResponseSchema() map[string]any {
	return objectSchema(map[string]any{
		"ok":      map[string]any{"type": "boolean", "enum": []bool{false}},
		"error":   stringSchema(),
		"message": stringSchema(),
		"details": map[string]any{"type": "object", "additionalProperties": true},
	}, "ok", "error", "message")
}

func jsonRPCErrorResponseSchema() map[string]any {
	return objectSchema(map[string]any{
		"jsonrpc": map[string]any{"type": "string", "enum": []string{"2.0"}},
		"id":      map[string]any{"oneOf": []map[string]any{{"type": "string"}, {"type": "integer"}, {"type": "null"}}},
		"error":   objectSchema(map[string]any{"code": map[string]any{"type": "integer"}, "message": stringSchema()}, "code", "message"),
	}, "jsonrpc", "id", "error")
}

func mcpErrorResponseSchema() map[string]any {
	return map[string]any{"oneOf": []map[string]any{jsonRPCErrorResponseSchema(), canonicalErrorResponseSchema()}}
}

func graphQLResponseSchema() map[string]any {
	return objectSchema(map[string]any{
		"data": map[string]any{"type": "object", "additionalProperties": true, "nullable": true},
		"errors": map[string]any{"type": "array", "items": objectSchema(map[string]any{
			"message":    stringSchema(),
			"extensions": objectSchema(map[string]any{"code": stringSchema(), "status": map[string]any{"type": "integer"}}, "code", "status"),
		}, "message", "extensions")},
	})
}

func jsonRPCResponseSchema() map[string]any {
	return objectSchema(map[string]any{
		"jsonrpc": map[string]any{"type": "string", "enum": []string{"2.0"}},
		"id":      map[string]any{"oneOf": []map[string]any{{"type": "string"}, {"type": "integer"}}},
		"result":  map[string]any{"type": "object", "additionalProperties": true},
	}, "jsonrpc", "id", "result")
}

func settingsResponseSchema(properties map[string]any) map[string]any {
	return successEnvelope(objectSchema(properties))
}

func accountSettingsResponseSchema() map[string]any {
	return settingsResponseSchema(map[string]any{
		"display_name": stringSchema(), "bio": map[string]any{"type": "string", "maxLength": 500}, "location": stringSchema(),
		"website": stringSchema(), "timezone": map[string]any{"type": "string", "nullable": true},
	})
}

func privacySettingsResponseSchema() map[string]any {
	return settingsResponseSchema(map[string]any{
		"visibility": map[string]any{"type": "string", "enum": []string{"public", "private"}},
		"show_email": map[string]any{"type": "boolean"},
	})
}

func appearanceSettingsResponseSchema() map[string]any {
	return settingsResponseSchema(map[string]any{
		"theme":         map[string]any{"type": "string", "enum": []string{"dark", "light", "auto"}},
		"font_size":     map[string]any{"type": "string", "enum": []string{"small", "medium", "large"}},
		"date_format":   map[string]any{"type": "string", "enum": []string{"auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY"}},
		"time_format":   map[string]any{"type": "string", "enum": []string{"auto", "12h", "24h"}},
		"reduce_motion": map[string]any{"type": "boolean"},
	})
}

func applyDocumentedOperationSchemas(operations []Operation) {
	for index := range operations {
		operation := &operations[index]
		key := operation.Method + " " + operation.Path
		switch key {
		case "get /api/v1/users":
			operation.ResponseSchema = currentUserProfileSchema()
		case "get /api/v1/users/{username}":
			operation.ResponseSchema = publicUserProfileSchema()
		case "get /api/v1/users/tokens":
			operation.ResponseSchema = successEnvelope(map[string]any{"type": "array", "items": userTokenMetadataSchema()})
		case "get /api/v1/users/tokens/{token_id}":
			operation.ResponseSchema = successEnvelope(userTokenMetadataSchema())
		case "get /api/v1/server/graphql", "get /api/graphql", "post /api/v1/server/graphql", "post /api/graphql":
			operation.ResponseSchema = graphQLResponseSchema()
		case "post /api/v1/server/mcp", "post /api/mcp", "post /mcp":
			operation.ResponseSchema = jsonRPCResponseSchema()
		case "get /api/v1/users/settings", "patch /api/v1/users/settings", "patch /api/v1/users":
			operation.ResponseSchema = accountSettingsResponseSchema()
		case "get /api/v1/users/settings/privacy", "patch /api/v1/users/settings/privacy":
			operation.ResponseSchema = privacySettingsResponseSchema()
		case "get /api/v1/users/settings/appearance", "patch /api/v1/users/settings/appearance":
			operation.ResponseSchema = appearanceSettingsResponseSchema()
		case "get /api/v1/server/auth/check":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"kind":  map[string]any{"type": "string", "enum": []string{"operator", "owner", "user"}},
				"scope": map[string]any{"type": "string"},
			}, "kind"))
		case "get /api/v1/server/auth/invite/user/{token}":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"valid": map[string]any{"type": "boolean", "enum": []bool{true}}, "username": stringSchema(),
				"expires_at": map[string]any{"type": "string", "format": "date-time"},
			}, "valid", "username", "expires_at"))
		case "post /api/v1/server/auth/invite/user/{token}":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"id": stringSchema(), "username": stringSchema(), "email": stringSchema(),
				"status": map[string]any{"type": "string", "enum": []string{"active", "pending_verification"}},
			}, "id", "username", "email", "status"))
		case "get /api/v1/server/auth/invite/server/{token}":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"valid":      map[string]any{"type": "boolean", "enum": []bool{true}},
				"expires_at": map[string]any{"type": "string", "format": "date-time"},
			}, "valid", "expires_at"))
		case "post /api/v1/server/auth/invite/server/{token}":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"admin":  objectSchema(map[string]any{"username": stringSchema(), "email": stringSchema()}, "username", "email"),
				"status": map[string]any{"type": "string", "enum": []string{"active"}},
			}, "admin", "status"))
		case "get /api/v1/server/auth/oidc/{provider}", "get /api/v1/server/auth/saml/{provider}":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"redirect_url": stringSchema(), "request_id": stringSchema(),
			}, "redirect_url", "request_id"))
		case "post /api/v1/server/auth/saml/{provider}/slo":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"redirect_url": stringSchema()}, "redirect_url"))
		case "get /api/v1/server/auth/ldap", "get /api/v1/server/auth/saml":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"providers": map[string]any{"type": "array", "items": objectSchema(map[string]any{"id": stringSchema(), "display_name": stringSchema()}, "id", "display_name")},
			}, "providers"))
		case "post /api/v1/server/auth/verify":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"verified": map[string]any{"type": "boolean", "enum": []bool{true}}}, "verified"))
		case "post /api/v1/server/auth/register":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"status": map[string]any{"type": "string", "enum": []string{"active", "pending_verification"}}}, "status"))
		case "post /api/v1/server/auth/login", "post /api/v1/server/auth/2fa", "post /api/v1/server/auth/ldap/{provider}/exchange", "post /api/v1/server/auth/oidc/{provider}/callback", "post /api/v1/server/auth/saml/{provider}/exchange":
			operation.ResponseSchema = authSessionResponseSchema()
		case "post /api/v1/server/auth/recovery/use":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"token": stringSchema(), "remaining_keys": map[string]any{"type": "integer", "minimum": 0}}, "token", "remaining_keys"))
		case "post /api/v1/server/auth/ldap/{provider}":
			operation.ResponseSchema = map[string]any{"oneOf": []map[string]any{
				authSessionResponseSchema(), successEnvelope(objectSchema(map[string]any{
					"status":     map[string]any{"type": "string", "enum": []string{"username_required"}},
					"request_id": stringSchema(), "redirect_url": stringSchema(),
				}, "status", "request_id", "redirect_url")),
			}}
		case "post /api/v1/server/auth/password/forgot", "post /api/v1/server/auth/username/forgot":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"message": stringSchema()}, "message"))
		case "post /api/v1/users/tokens/{token_id}/rotate":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"id": stringSchema(), "token": stringSchema()}, "id", "token"))
		case "post /api/v1/users/security/2fa/start":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"secret": stringSchema(), "qr_code": stringSchema(), "status": map[string]any{"type": "string", "enum": []string{"pending_setup"}}}, "secret", "qr_code", "status"))
		case "post /api/v1/users/security/2fa/verify", "post /api/v1/users/security/passkeys/registration/complete":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"recovery_keys": map[string]any{"type": "array", "items": stringSchema()}, "acknowledgement_id": stringSchema(), "status": map[string]any{"type": "string", "enum": []string{"pending_ack"}}}, "recovery_keys", "acknowledgement_id", "status"))
		case "post /api/v1/users/security/recovery-keys/ack":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"status": map[string]any{"type": "string", "enum": []string{"active"}}}, "status"))
		case "post /api/v1/server/auth/refresh":
			operation.ResponseSchema = sessionRefreshResponseSchema()
		case "post /api/v1/server/administration/admins/invite":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"id": stringSchema(), "url": stringSchema(), "expires_at": map[string]any{"type": "string", "format": "date-time", "nullable": true},
				"max_uses": map[string]any{"type": "integer", "minimum": 0, "maximum": 100},
			}, "id", "url", "expires_at", "max_uses"))
		case "delete /api/v1/server/administration/admins/invites/{id}":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"status": map[string]any{"type": "string", "enum": []string{"revoked"}},
			}, "status"))
		case "delete /api/v1/server/administration/moderation/users/{id}":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"purge_after": map[string]any{"type": "string", "format": "date-time"},
			}, "purge_after"))
		case "post /api/v1/server/administration/compliance/breaches":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"id": stringSchema(), "status": map[string]any{"type": "string", "enum": []string{"detected"}},
			}, "id", "status"))
		case "patch /api/v1/server/administration/compliance/breaches/{breach_id}":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"id": stringSchema(), "status": map[string]any{"type": "string", "enum": []string{"detected", "investigating", "contained", "notifying", "remediated", "resolved"}},
			}, "id", "status"))
		case "get /api/v1/server/administration/compliance/breaches":
			operation.ResponseSchema = successEnvelope(map[string]any{"type": "array", "items": breachResourceSchema()})
		case "get /api/v1/server/administration/compliance/breaches/{breach_id}":
			operation.ResponseSchema = successEnvelope(breachResourceSchema())
		case "get /api/v1/server/administration/compliance/breaches/{breach_id}/affected":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"affected_count": map[string]any{"type": "integer", "minimum": 0},
				"affected_data":  map[string]any{"type": "array", "items": stringSchema()},
				"notifications": objectSchema(map[string]any{
					"queued": map[string]any{"type": "integer", "minimum": 0}, "sent": map[string]any{"type": "integer", "minimum": 0}, "failed": map[string]any{"type": "integer", "minimum": 0},
				}, "queued", "sent", "failed"),
			}, "affected_count", "affected_data", "notifications"))
		case "get /api/v1/server/administration/compliance/breaches/{breach_id}/timeline":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"timeline": map[string]any{"type": "array", "items": breachTimelineSchema()}}, "timeline"))
		case "post /api/v1/server/administration/compliance/report":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"report_id": stringSchema()}, "report_id"))
		case "get /api/v1/server/administration/compliance/breaches/{breach_id}/report":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"breach_id": stringSchema(), "standard": stringSchema(), "generated_at": dateTimeSchema(),
				"severity": stringSchema(), "type": stringSchema(), "summary": stringSchema(), "description": stringSchema(),
				"occurred_at": dateTimeSchema(), "discovered_at": dateTimeSchema(), "notify_deadline": dateTimeSchema(),
				"affected_count": map[string]any{"type": "integer", "minimum": 0},
				"affected_data":  map[string]any{"type": "array", "items": stringSchema()},
				"containment":    stringSchema(), "root_cause": stringSchema(), "remediation": stringSchema(),
				"notifications": objectSchema(map[string]any{
					"queued": map[string]any{"type": "integer", "minimum": 0}, "sent": map[string]any{"type": "integer", "minimum": 0}, "failed": map[string]any{"type": "integer", "minimum": 0},
				}, "queued", "sent", "failed"),
				"timeline": map[string]any{"type": "array", "items": breachTimelineSchema()},
			}, "breach_id", "standard", "generated_at", "severity", "type", "summary", "description", "occurred_at", "discovered_at", "notify_deadline", "affected_count", "affected_data", "containment", "root_cause", "remediation", "notifications", "timeline"))
			operation.ResponseMediaTypes = []string{"application/json", "text/markdown"}
			operation.ResponseSchemas = map[string]map[string]any{"text/markdown": map[string]any{"type": "string", "format": "binary"}}
		case "get /api/v1/server/administration/security/blocked-ips/export":
			operation.ResponseSchemas = map[string]map[string]any{"application/json": blockedIPExportSchema()}
		case "post /api/v1/server/administration/moderation/users/{id}/password-reset":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"sent": map[string]any{"type": "boolean", "enum": []bool{true}}}, "sent"))
		case "post /api/v1/server/administration/moderation/users/{id}/sessions/revoke":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{"revoked": map[string]any{"type": "integer", "minimum": 0}}, "revoked"))
		case "post /api/v1/server/administration/moderation/users/{id}/2fa/disable":
			operation.ResponseSchema = successEnvelope(objectSchema(map[string]any{
				"totp_enabled": map[string]any{"type": "boolean", "enum": []bool{false}}, "passkey_count": map[string]any{"type": "integer", "minimum": 0}, "mfa_enabled": map[string]any{"type": "boolean"},
			}, "totp_enabled", "passkey_count", "mfa_enabled"))
		}
	}
}

func authSessionResponseSchema() map[string]any {
	return map[string]any{"oneOf": []map[string]any{
		successEnvelope(objectSchema(map[string]any{
			"token": writeOnlyStringSchema(), "expires_at": map[string]any{"type": "string", "format": "date-time"},
		}, "token")),
		successEnvelope(objectSchema(map[string]any{
			"requires_2fa":  map[string]any{"type": "boolean", "enum": []bool{true}},
			"partial_token": writeOnlyStringSchema(), "expires_in": map[string]any{"type": "integer", "enum": []int{300}},
		}, "requires_2fa", "partial_token", "expires_in")),
		successEnvelope(objectSchema(map[string]any{"status": map[string]any{"type": "string", "enum": []string{"pending"}}}, "status")),
	}}
}

func dateTimeSchema() map[string]any { return map[string]any{"type": "string", "format": "date-time"} }

func nullableDateTimeSchema() map[string]any {
	return map[string]any{"type": "string", "format": "date-time", "nullable": true}
}

func breachTimelineSchema() map[string]any {
	return objectSchema(map[string]any{
		"id": map[string]any{"type": "integer", "format": "int64"}, "at": dateTimeSchema(),
		"event": map[string]any{"type": "string", "enum": []string{"created", "status_changed", "updated", "notified", "late_notice", "resolved"}},
		"actor": stringSchema(), "details": objectSchema(map[string]any{
			"old_status": stringSchema(), "new_status": stringSchema(),
			"changed_fields": map[string]any{"type": "array", "items": stringSchema()},
		}),
	}, "id", "at", "event", "actor", "details")
}

func breachResourceSchema() map[string]any {
	return objectSchema(map[string]any{
		"id": stringSchema(), "status": map[string]any{"type": "string", "enum": []string{"detected", "investigating", "contained", "notifying", "remediated", "resolved"}},
		"severity": map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low"}},
		"type":     stringSchema(), "summary": stringSchema(), "description": stringSchema(),
		"occurred_at": dateTimeSchema(), "discovered_at": dateTimeSchema(), "detected_by": stringSchema(),
		"detection_method": map[string]any{"type": "string", "enum": []string{"automated", "manual", "external"}},
		"affected_data":    map[string]any{"type": "array", "items": stringSchema()}, "affected_count": map[string]any{"type": "integer", "minimum": 0},
		"contained_at": nullableDateTimeSchema(), "notified_at": nullableDateTimeSchema(), "resolved_at": nullableDateTimeSchema(),
		"root_cause": stringSchema(), "remediation": stringSchema(), "containment": stringSchema(),
		"timeline":   map[string]any{"type": "array", "items": breachTimelineSchema()},
		"compliance": map[string]any{"type": "array", "items": stringSchema()}, "notify_deadline": dateTimeSchema(),
	}, "id", "status", "severity", "type", "summary", "description", "occurred_at", "discovered_at", "detected_by", "detection_method", "affected_data", "affected_count", "timeline", "compliance", "notify_deadline")
}

func blockedIPExportSchema() map[string]any {
	return map[string]any{"type": "array", "items": objectSchema(map[string]any{
		"ip": stringSchema(), "cidr": stringSchema(), "type": stringSchema(), "reason": stringSchema(),
		"blocked_at": dateTimeSchema(), "expires_at": nullableDateTimeSchema(),
		"offense_count": map[string]any{"type": "integer", "minimum": 0},
		"auto_blocked":  map[string]any{"type": "boolean"}, "blocked_by": stringSchema(),
	}, "ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by")}
}

func userTokenMetadataSchema() map[string]any {
	return objectSchema(map[string]any{
		"id": stringSchema(), "name": stringSchema(), "prefix": stringSchema(),
		"scopes":     map[string]any{"type": "array", "items": stringSchema()},
		"created_at": dateTimeSchema(), "last_used_at": nullableDateTimeSchema(), "expires_at": nullableDateTimeSchema(),
	}, "id", "name", "prefix", "scopes", "created_at", "last_used_at", "expires_at")
}

func currentUserProfileSchema() map[string]any {
	return successEnvelope(objectSchema(map[string]any{
		"id": map[string]any{"type": "integer"}, "username": stringSchema(), "display_name": stringSchema(),
		"avatar": objectSchema(map[string]any{
			"type": map[string]any{"type": "string", "enum": []string{"gravatar", "upload"}},
			"urls": map[string]any{"type": "object", "additionalProperties": stringSchema()},
		}, "type", "urls"),
		"bio": stringSchema(), "location": stringSchema(), "website": stringSchema(),
		"visibility": map[string]any{"type": "string", "enum": []string{"public", "private"}},
		"timezone":   map[string]any{"type": "string", "nullable": true}, "verified": map[string]any{"type": "boolean"},
		"created_at": dateTimeSchema(),
	}, "id", "username", "display_name", "avatar", "verified", "created_at"))
}

func publicUserProfileSchema() map[string]any {
	return successEnvelope(objectSchema(map[string]any{
		"username": stringSchema(), "display_name": stringSchema(),
		"avatar": map[string]any{"type": "object", "additionalProperties": stringSchema()},
		"bio":    stringSchema(), "location": stringSchema(), "website": stringSchema(),
		"verified": map[string]any{"type": "boolean"}, "created_at": dateTimeSchema(),
	}, "username", "avatar", "verified", "created_at"))
}

func successEnvelope(data map[string]any) map[string]any {
	return objectSchema(map[string]any{
		"ok":   map[string]any{"type": "boolean", "enum": []bool{true}},
		"data": data,
	}, "ok", "data")
}

func projectResponseSchema() map[string]any {
	return successEnvelope(objectSchema(map[string]any{
		"id": map[string]any{"type": "integer"}, "user_id": map[string]any{"type": "integer"},
		"name": stringSchema(), "repository_url": stringSchema(), "branch": stringSchema(),
		"pipeline_config": map[string]any{"type": "object", "additionalProperties": true},
		"auto_detect":     map[string]any{"type": "boolean"}, "storage_connection_id": stringSchema(),
		"created_at": map[string]any{"type": "string", "format": "date-time"},
	}, "id", "user_id", "name", "repository_url", "branch", "auto_detect", "created_at"))
}

func projectListResponseSchema() map[string]any {
	return successEnvelope(objectSchema(map[string]any{
		"projects": map[string]any{"type": "array", "items": projectResponseSchema()["properties"].(map[string]any)["data"]},
	}, "projects"))
}

func buildResponseSchema() map[string]any {
	return successEnvelope(objectSchema(map[string]any{
		"id": map[string]any{"type": "integer"}, "project_id": map[string]any{"type": "integer"},
		"build_number": map[string]any{"type": "integer"}, "status": map[string]any{"type": "string", "enum": []string{"queued", "running", "success", "failed", "canceled"}},
		"trigger":    map[string]any{"type": "string", "enum": []string{"push", "pr", "manual", "schedule", "api"}},
		"commit_sha": stringSchema(), "commit_message": stringSchema(), "commit_author": stringSchema(), "branch": stringSchema(),
		"started_at":  map[string]any{"type": "string", "format": "date-time", "nullable": true},
		"finished_at": map[string]any{"type": "string", "format": "date-time", "nullable": true},
		"duration":    map[string]any{"type": "integer", "format": "int64"}, "failure_reason": stringSchema(),
	}, "id", "project_id", "build_number", "status", "trigger"))
}

func buildListResponseSchema() map[string]any {
	return successEnvelope(objectSchema(map[string]any{
		"builds": map[string]any{"type": "array", "items": buildResponseSchema()["properties"].(map[string]any)["data"]},
	}, "builds"))
}

func connectionResponseSchema() map[string]any {
	return successEnvelope(objectSchema(map[string]any{
		"id": stringSchema(), "kind": map[string]any{"type": "string", "enum": []string{"cloud", "private_server", "storage"}},
		"provider": stringSchema(), "name": stringSchema(), "details": stringMapSchema(),
		"secret_configured": map[string]any{"type": "boolean"}, "created_at": map[string]any{"type": "string", "format": "date-time", "nullable": true},
	}, "id", "kind", "provider", "name", "secret_configured"))
}

func connectionListResponseSchema() map[string]any {
	return successEnvelope(objectSchema(map[string]any{
		"connections": map[string]any{"type": "array", "items": connectionResponseSchema()["properties"].(map[string]any)["data"]},
	}, "connections"))
}

func budgetsResponseSchema() map[string]any {
	return successEnvelope(objectSchema(map[string]any{
		"monthly_budget":   map[string]any{"type": "number", "nullable": true},
		"provider_budgets": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "number"}},
		"provider_spend":   map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "number"}},
		"spend_available":  map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "boolean"}},
		"enforcement":      stringSchema(),
	}, "monthly_budget", "provider_budgets", "provider_spend", "spend_available", "enforcement"))
}

func sessionRefreshResponseSchema() map[string]any {
	return objectSchema(map[string]any{
		"ok": map[string]any{"type": "boolean", "enum": []bool{true}},
		"data": objectSchema(map[string]any{
			"expires_at": map[string]any{"type": "string", "format": "date-time"},
		}, "expires_at"),
	}, "ok", "data")
}

func mcpHelpResponseSchema() map[string]any {
	return objectSchema(map[string]any{
		"ok": map[string]any{"type": "boolean"},
		"data": objectSchema(map[string]any{
			"enabled": map[string]any{"type": "boolean"},
			"url":     stringSchema(),
			"aliases": map[string]any{"type": "array", "items": stringSchema()},
			"auth": objectSchema(map[string]any{
				"scheme":   stringSchema(),
				"required": map[string]any{"type": "boolean"},
				"cookies":  map[string]any{"type": "boolean"},
			}, "scheme", "required", "cookies"),
			"tools": map[string]any{"type": "array", "items": objectSchema(map[string]any{
				"name":        stringSchema(),
				"description": stringSchema(),
				"inputSchema": map[string]any{"type": "object", "additionalProperties": true},
				"annotations": map[string]any{"type": "object", "additionalProperties": true},
			}, "name", "description", "inputSchema", "annotations")},
			"project": stringSchema(),
		}, "enabled", "url", "aliases", "auth", "tools", "project"),
	}, "ok", "data")
}
