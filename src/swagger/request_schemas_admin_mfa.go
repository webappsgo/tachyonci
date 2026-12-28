package swagger

import "strings"

func requestSchemaForAdminMFA(operation Operation) map[string]any {
	path := strings.Replace(operation.Path, "/api/v1/server/administration", "/api/v1/server/{admin_path}", 1)
	key := strings.ToLower(operation.Method) + " " + path

	switch key {
	case "post /api/v1/server/{admin_path}/{admin_username}/profile/security/totp/setup",
		"post /api/v1/server/{admin_path}/{admin_username}/profile/security/passkey/setup":
		return requestSchemaObject(map[string]any{
			"password": writeOnlyStringSchema(),
		}, "password")
	case "post /api/v1/server/{admin_path}/{admin_username}/profile/security/totp/verify":
		return requestSchemaObject(map[string]any{
			"code": map[string]any{"type": "string", "pattern": "^[0-9]{6}$"},
		}, "code")
	case "post /api/v1/server/{admin_path}/{admin_username}/profile/security/totp/disable":
		return map[string]any{"oneOf": []map[string]any{
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "totp_code": stringSchema()}, "current_password", "totp_code"),
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "recovery_key": writeOnlyStringSchema()}, "current_password", "recovery_key"),
		}}
	case "post /api/v1/server/{admin_path}/{admin_username}/profile/security/totp/recovery-keys":
		return map[string]any{"oneOf": []map[string]any{
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema()}, "current_password"),
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "totp_code": map[string]any{"type": "string", "pattern": "^[0-9]{6}$"}}, "current_password", "totp_code"),
			requestSchemaObject(map[string]any{"current_password": writeOnlyStringSchema(), "challenge_id": stringSchema(), "credential": map[string]any{"type": "object", "additionalProperties": true}}, "current_password", "challenge_id", "credential"),
		}}
	case "post /api/v1/server/{admin_path}/{admin_username}/profile/security/passkey/register":
		return requestSchemaObject(map[string]any{
			"challenge_id": stringSchema(),
			"credential":   map[string]any{"type": "object", "additionalProperties": true},
			"name":         map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
		}, "challenge_id", "credential", "name")
	case "patch /api/v1/server/{admin_path}/{admin_username}/profile/security/passkey/{id}":
		return requestSchemaObject(map[string]any{
			"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
		}, "name")
	default:
		return nil
	}
}
