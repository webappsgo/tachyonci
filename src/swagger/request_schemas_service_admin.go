package swagger

import "strings"

func requestSchemaForServiceAdmin(operation Operation) map[string]any {
	path := strings.Replace(operation.Path, "/api/v1/server/administration", "/api/v1/server/{admin_path}", 1)
	key := operation.Method + " " + path
	stringField := stringSchema()

	switch key {
	case "patch /api/v1/server/{admin_path}/notifications":
		return requestSchemaObject(map[string]any{
			"backup_success":      requestSchemaBool(),
			"backup_failure":      requestSchemaBool(),
			"ssl_expiring":        requestSchemaBool(),
			"ssl_expiring_days":   requestSchemaInt(),
			"ssl_renewal_failure": requestSchemaBool(),
			"security_alerts":     requestSchemaBool(),
			"update_available":    requestSchemaBool(),
		})
	case "post /api/v1/server/{admin_path}/agents", "post /api/v1/users/agents":
		return requestSchemaObject(map[string]any{
			"name":       stringField,
			"tags":       requestSchemaArray(stringField),
			"expiration": requestSchemaStringEnum("1h", "24h", "7d", "never"),
		})
	case "post /api/v1/server/{admin_path}/agents/{name}/token", "post /api/v1/users/agents/{name}/token":
		return requestSchemaObject(map[string]any{
			"expiration": requestSchemaStringEnum("1h", "24h", "7d", "never"),
		})
	case "patch /api/v1/server/{admin_path}/agents/{name}", "patch /api/v1/users/agents/{name}":
		return requestSchemaObject(map[string]any{
			"name": stringField,
			"tags": requestSchemaArray(stringField),
		})
	default:
		return nil
	}
}
