package swagger

import "strings"

func requestSchemaObject(properties map[string]any, required ...string) map[string]any {
	return objectSchema(properties, required...)
}

func requestSchemaArray(items map[string]any) map[string]any {
	return map[string]any{"type": "array", "items": items}
}

func requestSchemaStringEnum(values ...string) map[string]any {
	return map[string]any{"type": "string", "enum": values}
}

func requestSchemaInt() map[string]any { return map[string]any{"type": "integer"} }

func requestSchemaNumber() map[string]any { return map[string]any{"type": "number"} }

func requestSchemaBool() map[string]any { return map[string]any{"type": "boolean"} }

func requestSchemaMap(value map[string]any) map[string]any {
	return map[string]any{"type": "object", "additionalProperties": value}
}

func requestSchemaFor(operation Operation) map[string]any {
	if schema := requestSchemaForAdminPages(operation); schema != nil {
		return schema
	}
	if schema := requestSchemaForOperations(operation); schema != nil {
		return schema
	}
	if schema := requestSchemaForSecurity(operation); schema != nil {
		return schema
	}
	if schema := requestSchemaForAdminMisc(operation); schema != nil {
		return schema
	}
	if schema := requestSchemaForAdminMFA(operation); schema != nil {
		return schema
	}
	if schema := requestSchemaForServiceAdmin(operation); schema != nil {
		return schema
	}
	path := strings.Replace(operation.Path, "/api/v1/server/administration", "/api/v1/server/{admin_path}", 1)
	key := operation.Method + " " + path
	stringField := stringSchema()
	stringMap := requestSchemaMap(stringSchema())
	anyObject := map[string]any{"type": "object", "additionalProperties": true}
	notificationType := requestSchemaStringEnum("slack", "discord", "teams", "telegram", "matrix", "irc", "mattermost", "email", "jira", "github_issue", "gitlab_issue", "linear", "asana", "github_status", "gitlab_status", "bitbucket_status", "gitea_status", "pagerduty", "opsgenie", "victorops", "webhook", "script")
	notificationEvents := requestSchemaArray(requestSchemaStringEnum("build.started", "build.success", "build.failure", "build.cancelled", "deploy.started", "deploy.success", "deploy.failure", "security.alert"))

	switch key {
	case "post /api/graphql", "post /api/v1/server/graphql":
		return requestSchemaObject(map[string]any{
			"query":         stringField,
			"operationName": stringField,
			"variables":     anyObject,
			"extensions":    anyObject,
		}, "query")
	case "post /api/mcp", "post /api/v1/server/mcp", "post /mcp":
		return requestSchemaObject(map[string]any{
			"jsonrpc": requestSchemaStringEnum("2.0"),
			"id":      map[string]any{"oneOf": []map[string]any{{"type": "string"}, {"type": "integer"}, {"type": "null"}}},
			"method":  stringField,
			"params":  anyObject,
		}, "jsonrpc", "method")
	case "patch /api/v1/audit/config", "put /api/v1/audit/config":
		return requestSchemaObject(map[string]any{
			"enabled":   requestSchemaBool(),
			"retention": stringField,
		})
	case "patch /api/v1/compliance/config", "put /api/v1/compliance/config":
		return complianceConfigRequestSchema()
	case "post /api/v1/compliance/mode", "put /api/v1/compliance/mode":
		return requestSchemaObject(map[string]any{"mode": requestSchemaStringEnum("none", "hipaa", "sox", "pci-dss", "gdpr", "fedramp", "iso27001")}, "mode")
	case "patch /api/v1/server/{admin_path}/compliance/standards":
		return requestSchemaObject(map[string]any{
			"standard": requestSchemaStringEnum("gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa"),
			"enabled":  requestSchemaBool(),
		}, "standard", "enabled")
	case "post /api/v1/server/{admin_path}/compliance/report":
		return requestSchemaObject(map[string]any{"standard": stringField})
	case "post /api/v1/server/{admin_path}/compliance/breaches":
		return requestSchemaObject(map[string]any{
			"occurred_at":   map[string]any{"type": "string", "format": "date-time"},
			"discovered_at": map[string]any{"type": "string", "format": "date-time"},
			"severity":      requestSchemaStringEnum("critical", "high", "medium", "low"),
			"type":          stringField, "summary": stringField, "description": stringField,
			"affected_data": requestSchemaArray(stringSchema()), "affected_count": requestSchemaInt(),
			"detection_method": requestSchemaStringEnum("automated", "manual", "external"),
			"containment":      stringField,
		}, "occurred_at", "discovered_at", "severity", "type", "summary", "description", "affected_data", "detection_method")
	case "patch /api/v1/server/{admin_path}/compliance/breaches/{breach_id}":
		return requestSchemaObject(map[string]any{
			"status":      requestSchemaStringEnum("detected", "investigating", "contained", "notifying", "remediated", "resolved"),
			"containment": stringField, "root_cause": map[string]any{"type": "string", "maxLength": 4000},
			"remediation": map[string]any{"type": "string", "maxLength": 4000},
		}, "status")
	case "post /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/resolve":
		return requestSchemaObject(map[string]any{
			"root_cause":  map[string]any{"type": "string", "maxLength": 4000},
			"remediation": map[string]any{"type": "string", "maxLength": 4000},
		})
	case "post /api/v1/nodes/{node_id}/heartbeat":
		return requestSchemaObject(map[string]any{
			"status":         stringField,
			"cpu_usage":      requestSchemaNumber(),
			"memory_usage":   requestSchemaNumber(),
			"disk_usage":     requestSchemaNumber(),
			"current_builds": requestSchemaInt(),
		})
	case "post /api/v1/notifications":
		return requestSchemaObject(map[string]any{
			"name":       stringField,
			"type":       notificationType,
			"enabled":    requestSchemaBool(),
			"config":     stringMap,
			"events":     notificationEvents,
			"filter":     stringField,
			"template":   stringField,
			"project_id": requestSchemaInt(),
		}, "name", "type")
	case "patch /api/v1/notifications/{notification_id}", "put /api/v1/notifications/{notification_id}":
		return requestSchemaObject(map[string]any{
			"name":       stringField,
			"type":       notificationType,
			"enabled":    requestSchemaBool(),
			"config":     stringMap,
			"events":     notificationEvents,
			"filter":     stringField,
			"template":   stringField,
			"project_id": requestSchemaInt(),
		})
	case "put /api/v1/security/config":
		return securityConfigRequestSchema()
	case "post /api/v1/server/{admin_path}/nodes/tokens":
		return requestSchemaObject(map[string]any{"hostname": stringField, "label": stringField}, "hostname")
	case "post /api/v1/server/{admin_path}/agents/register", "post /api/v1/users/agents/register":
		return agentRegistrationRequestSchema()
	case "post /api/v1/server/{admin_path}/agents/heartbeat", "post /api/v1/users/agents/heartbeat":
		return requestSchemaObject(map[string]any{
			"uptime_seconds":   map[string]any{"type": "integer", "minimum": 0},
			"interval_seconds": map[string]any{"type": "integer", "minimum": 1},
			"version":          stringField, "update_available": stringField, "update_required": stringField,
		}, "uptime_seconds", "interval_seconds", "version", "update_available", "update_required")
	case "post /api/v1/server/{admin_path}/agents/report", "post /api/v1/users/agents/report":
		return agentReportRequestSchema()
	case "patch /api/v1/server/{admin_path}/email":
		return requestSchemaObject(map[string]any{
			"smtp": requestSchemaObject(map[string]any{
				"host": stringField, "port": map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
				"username": stringField, "tls": requestSchemaStringEnum("auto", "starttls", "tls", "none"),
				"password": map[string]any{"type": "string", "nullable": true, "writeOnly": true},
			}),
			"from": requestSchemaObject(map[string]any{
				"name": stringField, "email": map[string]any{"type": "string", "format": "email"},
			}),
		})
	case "post /api/v1/server/{admin_path}/email/test":
		return requestSchemaObject(map[string]any{"recipient": map[string]any{"type": "string", "format": "email"}})
	case "put /api/v1/server/{admin_path}/email/templates/{name}", "post /api/v1/server/{admin_path}/email/templates/{name}/preview":
		return requestSchemaObject(map[string]any{"subject": stringField, "body": stringField}, "subject", "body")
	case "post /api/v1/server/{admin_path}/email/templates/{name}/test":
		return requestSchemaObject(map[string]any{
			"to": map[string]any{"type": "string", "format": "email"}, "subject": stringField, "body": stringField,
		}, "to")
	case "post /api/v1/server/{admin_path}/admins/{username}/disable", "post /api/v1/server/{admin_path}/admins/{username}/enable":
		return requestSchemaObject(map[string]any{
			"reason": map[string]any{"type": "string", "minLength": 10, "maxLength": 500},
		}, "reason")
	case "post /api/v1/server/{admin_path}/admins/invite":
		return requestSchemaObject(map[string]any{
			"expires_at": map[string]any{"type": "string", "format": "date-time", "nullable": true},
			"max_uses":   requestSchemaInt(),
		})
	case "post /api/v1/server/{admin_path}/auth/invite/server/{token}":
		return requestSchemaObject(map[string]any{"username": stringField, "email": stringField, "password": writeOnlyStringSchema()}, "username", "email", "password")
	case "post /api/v1/server/auth/register":
		return requestSchemaObject(map[string]any{"username": stringField, "email": stringField, "password": writeOnlyStringSchema()}, "username", "email", "password")
	case "post /api/v1/server/auth/login":
		return requestSchemaObject(map[string]any{
			"identifier": stringField,
			"username":   stringField,
			"password":   writeOnlyStringSchema(),
		}, "password")
	case "post /api/v1/server/auth/2fa":
		return requestSchemaObject(map[string]any{"partial_token": writeOnlyStringSchema(), "code": stringField}, "partial_token", "code")
	case "post /api/v1/server/auth/passkey/challenge":
		return requestSchemaObject(map[string]any{"username": stringField}, "username")
	case "post /api/v1/server/auth/passkey/verify":
		return requestSchemaObject(map[string]any{
			"username":        stringField,
			"challenge_token": writeOnlyStringSchema(),
			"credential_id":   stringField,
			"assertion":       anyObject,
		}, "username", "assertion")
	case "post /api/v1/server/auth/password/forgot":
		return requestSchemaObject(map[string]any{"email": stringField, "username": stringField})
	case "post /api/v1/server/auth/password/reset":
		return requestSchemaObject(map[string]any{"token": writeOnlyStringSchema(), "password": writeOnlyStringSchema()}, "token", "password")
	case "post /api/v1/server/auth/username/forgot":
		return requestSchemaObject(map[string]any{"email": stringField}, "email")
	case "post /api/v1/server/auth/recovery/use":
		return requestSchemaObject(map[string]any{"partial_token": writeOnlyStringSchema(), "recovery_key": writeOnlyStringSchema()}, "partial_token", "recovery_key")
	case "post /api/v1/server/auth/verify":
		return requestSchemaObject(map[string]any{"token": writeOnlyStringSchema()}, "token")
	case "post /api/v1/server/auth/refresh", "post /api/v1/server/auth/logout":
		return requestSchemaObject(map[string]any{})
	case "post /api/v1/server/{admin_path}/restart":
		return requestSchemaObject(map[string]any{"confirm": stringField}, "confirm")
	case "post /api/v1/server/auth/invite/user/{token}":
		return requestSchemaObject(map[string]any{"email": stringField, "password": writeOnlyStringSchema()}, "email", "password")
	case "post /api/v1/server/auth/invite/server/{token}":
		return requestSchemaObject(map[string]any{"username": stringField, "email": stringField, "password": writeOnlyStringSchema()}, "username", "email", "password")
	case "post /api/v1/server/auth/ldap/{provider}":
		return requestSchemaObject(map[string]any{"username": stringField, "password": writeOnlyStringSchema()}, "username", "password")
	case "post /api/v1/server/auth/ldap/{provider}/exchange", "post /api/v1/server/auth/oidc/{provider}/callback", "post /api/v1/server/auth/saml/{provider}/exchange":
		return requestSchemaObject(map[string]any{"request_id": writeOnlyStringSchema(), "code": writeOnlyStringSchema()}, "request_id")
	case "post /api/v1/server/auth/saml/{provider}/slo":
		return requestSchemaObject(map[string]any{})
	case "post /api/v1/server/auth/password/change-required":
		return requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "new_password": writeOnlyStringSchema()}, "current_password", "new_password")
	case "post /api/v1/server/preferences":
		return requestSchemaObject(map[string]any{
			"language": stringField,
			"theme":    stringField,
			"timezone": stringField,
		})
	case "post /api/v1/server/contact":
		return contactRequestSchema()
	case "patch /api/v1/users":
		return userSettingsRequestSchema()
	case "post /api/v1/users/tokens":
		return requestSchemaObject(map[string]any{
			"name":       stringField,
			"scope":      requestSchemaStringEnum("global", "read-write", "read"),
			"expires_at": map[string]any{"type": "string", "format": "date-time", "nullable": true},
		}, "name")
	case "patch /api/v1/users/settings":
		return userSettingsRequestSchema()
	case "patch /api/v1/users/settings/privacy":
		return requestSchemaObject(map[string]any{
			"visibility":     requestSchemaStringEnum("public", "private"),
			"org_visibility": requestSchemaBool(),
		})
	case "patch /api/v1/users/settings/appearance":
		return requestSchemaObject(map[string]any{
			"theme":         requestSchemaStringEnum("dark", "light", "auto"),
			"font_size":     requestSchemaStringEnum("small", "medium", "large"),
			"date_format":   requestSchemaStringEnum("auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY"),
			"time_format":   requestSchemaStringEnum("auto", "12h", "24h"),
			"reduce_motion": requestSchemaBool(),
		})
	case "patch /api/v1/users/consents":
		return requestSchemaObject(map[string]any{
			"consents": requestSchemaObject(map[string]any{
				"preferences": requestSchemaBool(), "analytics": requestSchemaBool(),
			}),
		}, "consents")
	case "post /api/v1/users/consents/import":
		return requestSchemaObject(map[string]any{"cookie_consent": writeOnlyStringSchema()}, "cookie_consent")
	case "patch /api/v1/users/avatar":
		return requestSchemaObject(map[string]any{"type": requestSchemaStringEnum("gravatar", "upload")}, "type")
	case "post /api/v1/users/avatar":
		return requestSchemaObject(map[string]any{"file": map[string]any{"type": "string", "format": "binary"}}, "file")
	case "post /api/v1/users/data/export":
		return requestSchemaObject(map[string]any{})
	case "post /api/v1/users/data/delete":
		return requestSchemaObject(map[string]any{"confirm": requestSchemaBool()}, "confirm")
	case "post /api/v1/users/data/delete/{request_id}/cancel":
		return requestSchemaObject(map[string]any{})
	case "post /api/v1/users/reauthenticate":
		return requestSchemaObject(map[string]any{
			"password":      writeOnlyStringSchema(),
			"second_factor": userSecondFactorRequestSchema(),
		}, "password")
	case "post /api/v1/users/security/password":
		return requestSchemaObject(map[string]any{
			"current_password": writeOnlyStringSchema(),
			"new_password":     writeOnlyStringSchema(),
		}, "current_password", "new_password")
	case "post /api/v1/users/security/2fa/start":
		return requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema()}, "current_password")
	case "post /api/v1/users/security/2fa/verify":
		return requestSchemaObject(map[string]any{"code": stringField}, "code")
	case "post /api/v1/users/security/2fa/disable":
		return map[string]any{"oneOf": []map[string]any{
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "totp_code": stringField}, "current_password", "totp_code"),
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "recovery_key": writeOnlyStringSchema()}, "current_password", "recovery_key"),
		}}
	case "post /api/v1/users/security/recovery-keys/ack":
		return requestSchemaObject(map[string]any{"acknowledgement_id": writeOnlyStringSchema(), "acknowledged": requestSchemaBool()}, "acknowledgement_id", "acknowledged")
	case "post /api/v1/users/security/recovery/regenerate":
		return map[string]any{"oneOf": []map[string]any{
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema()}, "current_password"),
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "totp_code": stringField}, "current_password", "totp_code"),
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "challenge_id": stringField, "credential": anyObject}, "current_password", "challenge_id", "credential"),
		}}
	case "post /api/v1/users/security/passkeys/registration/start":
		return requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema()}, "current_password")
	case "post /api/v1/users/security/passkeys/registration/complete":
		return requestSchemaObject(map[string]any{"challenge_id": writeOnlyStringSchema(), "credential": anyObject, "name": stringField}, "challenge_id", "credential", "name")
	case "patch /api/v1/users/notifications/preferences":
		return requestSchemaObject(map[string]any{
			"notifications": requestSchemaObject(map[string]any{
				"webui": requestSchemaMap(requestSchemaBool()),
				"email": requestSchemaMap(requestSchemaBool()),
			}),
		}, "notifications")
	case "post /api/v1/server/{admin_path}/setup/verify":
	case "post /api/v1/server/{admin_path}/setup/recovery":
		return requestSchemaObject(map[string]any{"password": writeOnlyStringSchema()}, "password")
	case "post /api/v1/server/{admin_path}/setup/account":
		return requestSchemaObject(map[string]any{
			"username": stringField, "email": stringField,
			"password": writeOnlyStringSchema(), "confirm_password": writeOnlyStringSchema(),
		}, "username", "email", "password", "confirm_password")
	case "post /api/v1/server/{admin_path}/setup/config":
		return requestSchemaObject(map[string]any{
			"application_name": stringField, "domain": stringField, "mode": stringField,
		})
	case "post /api/v1/server/{admin_path}/setup/security":
		return requestSchemaObject(map[string]any{
			"backup_password":  writeOnlyStringSchema(),
			"confirm_password": writeOnlyStringSchema(),
			"two_factor":       stringField,
		}, "backup_password", "confirm_password", "two_factor")
	case "post /api/v1/server/{admin_path}/setup/services":
		return requestSchemaObject(map[string]any{
			"tls_configured": requestSchemaBool(),
			"tls_cert_path":  stringField, "tls_key_path": stringField,
		})
	case "post /api/v1/server/{admin_path}/setup/totp/verify":
		return requestSchemaObject(map[string]any{"code": stringField}, "code")
	case "post /api/v1/server/{admin_path}/setup/totp/recovery-keys/ack":
		return requestSchemaObject(map[string]any{"acknowledgement_id": writeOnlyStringSchema(), "acknowledged": requestSchemaBool()}, "acknowledgement_id", "acknowledged")
	}
	return nil
}

func complianceConfigRequestSchema() map[string]any {
	return requestSchemaObject(map[string]any{
		"mode":                    requestSchemaStringEnum("none", "hipaa", "sox", "pci-dss", "gdpr", "fedramp", "iso27001"),
		"enabled":                 requestSchemaBool(),
		"require_mfa":             requestSchemaBool(),
		"min_password_length":     requestSchemaInt(),
		"password_expiry_days":    requestSchemaInt(),
		"require_password_change": requestSchemaBool(),
		"max_failed_logins":       requestSchemaInt(),
		"session_timeout_minutes": requestSchemaInt(),
		"require_audit":           requestSchemaBool(),
		"require_encryption":      requestSchemaBool(),
		"data_retention_days":     requestSchemaInt(),
		"require_approvals":       requestSchemaBool(),
		"allowed_countries":       requestSchemaArray(stringSchema()),
		"denied_countries":        requestSchemaArray(stringSchema()),
	})
}

func securityConfigRequestSchema() map[string]any {
	return requestSchemaObject(map[string]any{
		"enable_vuln_scan": requestSchemaBool(), "enable_sast": requestSchemaBool(),
		"enable_secret_scan": requestSchemaBool(), "enable_license_scan": requestSchemaBool(),
		"enable_sbom": requestSchemaBool(), "fail_on_critical": requestSchemaBool(),
		"fail_on_high": requestSchemaBool(), "ignore_cves": requestSchemaArray(stringSchema()),
		"allowed_licenses": requestSchemaArray(stringSchema()), "sbom_format": stringSchema(),
	})
}

func userSettingsRequestSchema() map[string]any {
	return requestSchemaObject(map[string]any{
		"display_name": map[string]any{"type": "string", "maxLength": 100, "nullable": true},
		"bio":          map[string]any{"type": "string", "maxLength": 500, "nullable": true},
		"location":     map[string]any{"type": "string", "maxLength": 255, "nullable": true},
		"website":      map[string]any{"type": "string", "format": "uri", "nullable": true},
		"timezone":     map[string]any{"type": "string", "nullable": true},
	})
}

func contactRequestSchema() map[string]any {
	common := map[string]any{
		"name": stringSchema(), "email": stringSchema(), "form_token": writeOnlyStringSchema(),
		"step":         requestSchemaStringEnum("submit", "confirm", "edit"),
		"review_token": writeOnlyStringSchema(), "confirmed": requestSchemaBool(),
		"captcha_response": writeOnlyStringSchema(), "captcha_id": stringSchema(),
		"captcha_answer": writeOnlyStringSchema(),
	}
	makeVariant := func(kind string, fields map[string]any, required ...string) map[string]any {
		properties := make(map[string]any, len(common)+len(fields)+1)
		for name, schema := range common {
			properties[name] = schema
		}
		properties["type"] = requestSchemaStringEnum(kind)
		for name, schema := range fields {
			properties[name] = schema
		}
		required = append(required, "type", "name", "email", "form_token")
		return requestSchemaObject(properties, required...)
	}
	abuse := makeVariant("abuse", map[string]any{
		"reported_url": map[string]any{"type": "string", "format": "uri", "maxLength": 2048},
		"reason":       requestSchemaStringEnum("illegal_content", "terms_violation", "harassment", "malware_phishing", "other"),
		"subject":      map[string]any{"type": "string", "maxLength": 200},
		"message":      map[string]any{"type": "string", "maxLength": 5000},
	}, "reported_url", "reason", "subject", "message")
	dmca := makeVariant("dmca", map[string]any{
		"reported_url":         map[string]any{"type": "string", "format": "uri", "maxLength": 2048},
		"copyrighted_work":     map[string]any{"type": "string", "maxLength": 2000},
		"good_faith_statement": map[string]any{"type": "boolean", "enum": []bool{true}},
		"accuracy_statement":   map[string]any{"type": "boolean", "enum": []bool{true}},
		"signature":            map[string]any{"type": "string", "maxLength": 100},
		"subject":              map[string]any{"type": "string", "maxLength": 200},
		"message":              map[string]any{"type": "string", "maxLength": 5000},
	}, "reported_url", "copyrighted_work", "good_faith_statement", "accuracy_statement", "signature", "subject", "message")
	privacy := makeVariant("privacy", map[string]any{
		"request_kind": requestSchemaStringEnum("access", "export", "deletion", "correction", "opt_out", "other"),
		"subject":      map[string]any{"type": "string", "maxLength": 200},
		"message":      map[string]any{"type": "string", "maxLength": 5000},
	}, "request_kind", "subject", "message")
	security := makeVariant("security", map[string]any{
		"researcher_gpg": stringSchema(), "component": stringSchema(), "endpoint": stringSchema(),
		"severity": stringSchema(), "summary": stringSchema(), "reproduction": stringSchema(),
		"impact": stringSchema(), "suggested_fix": stringSchema(), "cve_requested": requestSchemaBool(),
		"disclosure_days": requestSchemaInt(), "credit_preference": stringSchema(),
		"credit_handle": stringSchema(), "disclosure_agreed": requestSchemaBool(),
	}, "summary")
	return map[string]any{"oneOf": []map[string]any{abuse, dmca, privacy, security}}
}

func agentRegistrationRequestSchema() map[string]any {
	return requestSchemaObject(map[string]any{
		"hostname": stringSchema(), "os": stringSchema(), "arch": stringSchema(),
		"version": stringSchema(), "tags": requestSchemaArray(stringSchema()),
		"interval_seconds": requestSchemaInt(), "display_name": stringSchema(),
	}, "hostname", "os", "arch", "version", "tags", "interval_seconds")
}

func agentReportRequestSchema() map[string]any {
	return requestSchemaObject(map[string]any{
		"samples": map[string]any{"type": "array", "maxItems": 100, "items": requestSchemaObject(map[string]any{
			"recorded_at": map[string]any{"type": "string", "format": "date-time"},
			"cpu_percent": requestSchemaNumber(), "memory_percent": requestSchemaNumber(),
			"memory_used_bytes": requestSchemaInt(), "memory_total_bytes": requestSchemaInt(),
			"disk_percent": requestSchemaNumber(), "disk_used_bytes": requestSchemaInt(),
			"disk_total_bytes": requestSchemaInt(), "network_rx_bytes": requestSchemaInt(),
			"network_tx_bytes": requestSchemaInt(), "load_1": requestSchemaNumber(),
			"load_5": requestSchemaNumber(), "load_15": requestSchemaNumber(),
			"custom_metrics": map[string]any{"type": "object", "additionalProperties": true},
		}, "recorded_at")},
	}, "samples")
}

func userSecondFactorRequestSchema() map[string]any {
	stringProof := requestSchemaObject(map[string]any{
		"type":  requestSchemaStringEnum("totp", "recovery_key"),
		"proof": stringSchema(),
	}, "type", "proof")
	passkeyProof := requestSchemaObject(map[string]any{
		"type":         requestSchemaStringEnum("passkey"),
		"proof":        map[string]any{"type": "object", "additionalProperties": true},
		"challenge_id": writeOnlyStringSchema(),
	}, "type", "proof", "challenge_id")
	return map[string]any{"oneOf": []map[string]any{stringProof, passkeyProof}}
}

func init() {
	for index := range Operations {
		if Operations[index].RequestBody && Operations[index].RequestSchema == nil && len(Operations[index].RequestSchemas) == 0 {
			Operations[index].RequestSchema = requestSchemaFor(Operations[index])
		}
	}
}
