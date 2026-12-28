package swagger

import "strings"

func requestSchemaForAdminPages(operation Operation) map[string]any {
	path := strings.Replace(operation.Path, "/api/v1/server/administration", "/api/v1/server/{admin_path}", 1)
	key := strings.ToLower(operation.Method) + " " + path
	stringField := stringSchema()
	localizedBody := map[string]any{
		"oneOf": []map[string]any{
			stringSchema(),
			{"type": "object", "additionalProperties": stringSchema()},
		},
	}
	pageContent := func() map[string]any {
		return requestSchemaObject(map[string]any{
			"format": requestSchemaStringEnum("md", "html", "txt"),
			"body":   localizedBody,
		}, "format", "body")
	}
	announcement := requestSchemaObject(map[string]any{
		"id": stringField, "type": requestSchemaStringEnum("info", "success", "warning", "error"),
		"title": stringField, "message": stringField,
		"start":       map[string]any{"type": "string", "format": "date-time"},
		"end":         map[string]any{"type": "string", "format": "date-time"},
		"dismissible": requestSchemaBool(),
	}, "id", "type", "title", "message", "start", "end", "dismissible")

	switch key {
	case "patch /api/v1/server/{admin_path}/announcements":
		return requestSchemaObject(map[string]any{
			"web": requestSchemaObject(map[string]any{
				"announcements": requestSchemaObject(map[string]any{
					"enabled": requestSchemaBool(), "messages": requestSchemaArray(announcement),
				}, "enabled", "messages"),
			}, "announcements"),
		}, "web")
	case "patch /api/v1/server/{admin_path}/footer":
		return requestSchemaObject(map[string]any{"html": stringField}, "html")
	case "patch /api/v1/server/{admin_path}/web/robots":
		return requestSchemaObject(map[string]any{
			"allow": requestSchemaArray(stringField), "deny": requestSchemaArray(stringField),
		})
	case "patch /api/v1/server/{admin_path}/web/security":
		return requestSchemaObject(map[string]any{
			"contact": requestSchemaArray(stringField), "expires": map[string]any{"type": "string", "format": "date-time"},
		})
	case "patch /api/v1/server/{admin_path}/web":
		return requestSchemaObject(map[string]any{
			"cors": stringField, "honor_sec_gpc": requestSchemaBool(), "honor_dnt": requestSchemaBool(),
			"reports_sample_rate": requestSchemaNumber(), "rate_limit_per_minute": requestSchemaInt(),
			"rate_limit_per_ip_burst": requestSchemaInt(),
		})
	case "patch /api/v1/server/{admin_path}/privacy":
		return requestSchemaObject(map[string]any{
			"hash_report_ips": requestSchemaBool(), "consent_policy_version": stringField,
			"consent_show_until_acknowledged": requestSchemaBool(), "consent_show_preferences": requestSchemaBool(),
			"consent_message": stringField, "consent_message_if_sold": stringField,
			"consent_policy_text": stringField, "consent_policy_url": stringField,
			"consent_decline_text": stringField, "consent_accept_text": stringField,
			"consent_preferences_text": stringField, "data_sold": requestSchemaBool(),
			"data_stored_on_server": requestSchemaBool(),
			"data_sharing": requestSchemaArray(requestSchemaObject(map[string]any{
				"condition": stringField, "when": stringField, "data": stringField,
			}, "condition", "when", "data")),
			"retention_period": stringField, "retention_export_available": requestSchemaBool(),
			"retention_deletion_available": requestSchemaBool(),
			"cookie_essential":             privacyCookieCategoryRequestSchema(),
			"cookie_preferences":           privacyCookieCategoryRequestSchema(),
			"cookie_analytics":             privacyCookieCategoryRequestSchema(),
			"third_party_services": requestSchemaArray(requestSchemaObject(map[string]any{
				"name": stringField, "purpose": stringField, "data_sent": stringField, "policy_url": stringField,
			}, "name", "purpose", "data_sent", "policy_url")),
		})
	case "patch /api/v1/server/{admin_path}/pages/about",
		"patch /api/v1/server/{admin_path}/pages/privacy",
		"patch /api/v1/server/{admin_path}/pages/help",
		"patch /api/v1/server/{admin_path}/pages/terms",
		"post /api/v1/server/{admin_path}/pages/{page}/preview":
		return pageContent()
	case "patch /api/v1/server/{admin_path}/pages/contact":
		return requestSchemaObject(map[string]any{
			"settings": requestSchemaObject(map[string]any{
				"enabled":         requestSchemaBool(),
				"recipient_email": map[string]any{"type": "string", "format": "email"},
				"captcha":         requestSchemaStringEnum("simple", "recaptcha", "hcaptcha"),
				"success_message": stringField,
			}),
		}, "settings")
	default:
		return nil
	}
}

func privacyCookieCategoryRequestSchema() map[string]any {
	return requestSchemaObject(map[string]any{
		"enabled": requestSchemaBool(), "description": stringSchema(),
		"description_suffix_not_sold": stringSchema(), "description_suffix_sold": stringSchema(),
	}, "enabled", "description")
}
