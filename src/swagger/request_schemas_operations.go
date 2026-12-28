package swagger

import "strings"

func requestSchemaForOperations(operation Operation) map[string]any {
	path := strings.Replace(operation.Path, "/api/v1/server/administration", "/api/v1/server/{admin_path}", 1)
	key := strings.ToLower(operation.Method) + " " + path
	stringField := stringSchema()
	secretField := writeOnlyStringSchema()

	switch key {
	case "post /api/v1/server/{admin_path}/backup":
		return requestSchemaObject(map[string]any{"password": secretField})
	case "post /api/v1/server/{admin_path}/backup/test":
		return requestSchemaObject(map[string]any{"backup_file": stringField, "password": secretField})
	case "post /api/v1/server/{admin_path}/backup/restore":
		return requestSchemaObject(map[string]any{
			"backup_file":               stringField,
			"password":                  secretField,
			"scheduled_backup_password": secretField,
			"confirm":                   requestSchemaStringEnum("RESTORE"),
			"acknowledge_version":       stringField,
		}, "backup_file", "confirm")
	case "patch /api/v1/server/{admin_path}/backup/settings":
		return requestSchemaObject(map[string]any{
			"backup": requestSchemaObject(map[string]any{
				"enabled":        requestSchemaBool(),
				"hourly_enabled": requestSchemaBool(),
				"schedule":       stringField,
				"retention": requestSchemaObject(map[string]any{
					"max_backups":    requestSchemaInt(),
					"keep_weekly":    requestSchemaInt(),
					"keep_monthly":   requestSchemaInt(),
					"keep_yearly":    requestSchemaInt(),
					"max_total_size": stringField,
				}),
			}),
			"import": requestSchemaObject(map[string]any{
				"max_archive_size":  stringField,
				"max_expanded_size": stringField,
				"max_files":         requestSchemaInt(),
				"max_file_size":     stringField,
				"max_ratio":         requestSchemaInt(),
			}),
		})
	case "patch /api/v1/server/{admin_path}/scheduler/{id}":
		return requestSchemaObject(map[string]any{
			"schedule": stringField,
			"enabled":  requestSchemaBool(),
		})
	case "patch /api/v1/server/{admin_path}/updates":
		return requestSchemaObject(map[string]any{
			"update": requestSchemaObject(map[string]any{
				"branch":            requestSchemaStringEnum("stable", "beta", "devel"),
				"auto_install":      requestSchemaBool(),
				"defer_days":        map[string]any{"type": "integer", "minimum": 0, "maximum": 365},
				"cli_min_version":   stringField,
				"agent_min_version": stringField,
			}),
		})
	case "post /api/v1/server/{admin_path}/updates/apply":
		return requestSchemaObject(map[string]any{"confirm": requestSchemaStringEnum("UPDATE")}, "confirm")
	case "post /api/v1/server/{admin_path}/updates/dismiss":
		return requestSchemaObject(map[string]any{"version": stringField}, "version")
	case "post /api/v1/server/{admin_path}/nodes/join", "post /api/v1/server/{primary_admin_path}/nodes/join":
		return requestSchemaObject(map[string]any{
			"token":    writeOnlyStringSchema(),
			"version":  stringField,
			"hostname": map[string]any{"type": "string", "minLength": 1, "maxLength": 253},
		}, "version", "hostname")
	case "post /api/v1/server/{admin_path}/nodes/leave":
		return requestSchemaObject(map[string]any{"confirm": requestSchemaStringEnum("LEAVE")}, "confirm")
	case "patch /api/v1/server/{admin_path}/security/auth":
		return authSettingsRequestSchema()
	case "patch /api/v1/server/{admin_path}/security/ratelimit":
		return rateLimitSettingsRequestSchema()
	case "patch /api/v1/server/{admin_path}/url/settings":
		return requestSchemaObject(map[string]any{
			"url_detection": requestSchemaObject(map[string]any{
				"learning":      requestSchemaBool(),
				"min_samples":   map[string]any{"type": "integer", "minimum": 1},
				"sample_window": map[string]any{"type": "string", "minLength": 2},
				"log_changes":   requestSchemaBool(),
				"live_reload":   requestSchemaBool(),
			}),
			"public_origin": map[string]any{"type": "string", "maxLength": 2048},
		})
	case "patch /api/v1/server/{admin_path}/settings":
		return serverSettingsRequestSchema()
	case "post /api/v1/server/{admin_path}/roles":
		return serverRoleRequestSchema(true)
	case "patch /api/v1/server/{admin_path}/roles/{id}":
		return serverRoleRequestSchema(false)
	case "delete /api/v1/server/{admin_path}/roles/{id}":
		return requestSchemaObject(map[string]any{"replacement_role_id": requestSchemaInt()}, "replacement_role_id")
	case "post /api/v1/server/{admin_path}/restart":
		return requestSchemaObject(map[string]any{"confirm": requestSchemaStringEnum("RESTART")}, "confirm")
	case "post /api/v1/webhooks/{provider}":
		return providerWebhookRequestSchema()
	default:
		return nil
	}
}

func authSettingsRequestSchema() map[string]any {
	stringField := stringSchema()
	return requestSchemaObject(map[string]any{
		"session": requestSchemaObject(map[string]any{
			"timeout": stringField, "extend_on_activity": requestSchemaBool(),
		}),
		"mfa": requestSchemaObject(map[string]any{
			"enabled": requestSchemaBool(), "methods": requestSchemaArray(stringField),
		}),
		"password": requestSchemaObject(map[string]any{
			"min_length": requestSchemaInt(), "require_uppercase": requestSchemaBool(),
			"require_lowercase": requestSchemaBool(), "require_number": requestSchemaBool(),
			"require_special": requestSchemaBool(),
		}),
		"auth": requestSchemaObject(map[string]any{
			"oidc": requestSchemaObject(map[string]any{"enabled": requestSchemaBool()}),
			"ldap": requestSchemaObject(map[string]any{"enabled": requestSchemaBool()}),
			"saml": requestSchemaObject(map[string]any{"enabled": requestSchemaBool()}),
		}),
	})
}

func rateLimitSettingsRequestSchema() map[string]any {
	windowClass := func() map[string]any {
		return requestSchemaObject(map[string]any{
			"requests": boundedIntegerSchema(1, 1000000),
			"window":   boundedIntegerSchema(1, 86400),
		})
	}
	failedAuth := windowClass()
	failedAuth["properties"].(map[string]any)["prefix_requests"] = boundedIntegerSchema(1, 1000000)
	failedAuth["properties"].(map[string]any)["global_requests"] = boundedIntegerSchema(1, 1000000)
	return requestSchemaObject(map[string]any{
		"read": windowClass(), "write": windowClass(), "health": windowClass(),
		"strict": windowClass(), "auth_failures": failedAuth, "file_upload": windowClass(),
		"global_burst": boundedIntegerSchema(1, 1000000),
		"auth": requestSchemaObject(map[string]any{
			"login": windowClass(), "password_reset": windowClass(), "registration": windowClass(),
		}),
	})
}

func serverSettingsRequestSchema() map[string]any {
	stringField := stringSchema()
	return requestSchemaObject(map[string]any{
		"port": map[string]any{"oneOf": []map[string]any{requestSchemaInt(), stringField}},
		"mode": requestSchemaStringEnum("production", "development", "debug"),
		"fqdn": stringField, "address": stringField,
		"daemonize": requestSchemaBool(), "pidfile": requestSchemaBool(),
		"admin_path": stringField,
		"rate_limit": requestSchemaObject(map[string]any{
			"read":         requestSchemaObject(map[string]any{"requests": boundedIntegerSchema(1, 1000000), "window": boundedIntegerSchema(1, 86400)}),
			"write":        requestSchemaObject(map[string]any{"requests": boundedIntegerSchema(1, 1000000), "window": boundedIntegerSchema(1, 86400)}),
			"health":       requestSchemaObject(map[string]any{"requests": boundedIntegerSchema(1, 1000000), "window": boundedIntegerSchema(1, 86400)}),
			"global_burst": boundedIntegerSchema(1, 1000000),
		}),
		"web": requestSchemaObject(map[string]any{
			"cors": stringField,
			"csp":  requestSchemaObject(map[string]any{"enabled": requestSchemaBool()}),
			"hsts": requestSchemaObject(map[string]any{
				"enabled": requestSchemaBool(), "max_age_seconds": boundedIntegerSchema(0, 63072000),
			}),
		}),
		"account_lockout": requestSchemaObject(map[string]any{
			"soft_lock_attempts": boundedIntegerSchema(1, 1000000), "soft_lock_duration": stringField,
			"hard_lock_attempts": boundedIntegerSchema(1, 1000000), "hard_lock_duration": stringField,
			"permanent_lock_attempts": boundedIntegerSchema(1, 1000000),
			"soft_lock_window":        stringField, "hard_lock_window": stringField,
			"permanent_lock_window": stringField,
		}),
		"ip_block": requestSchemaObject(map[string]any{
			"enabled": requestSchemaBool(), "escalation": requestSchemaBool(),
			"first_duration": stringField, "max_duration": stringField,
		}),
	})
}

func providerWebhookRequestSchema() map[string]any {
	stringField := stringSchema()
	cloneURL := map[string]any{"type": "object", "properties": map[string]any{"clone_url": stringField, "html_url": stringField}, "required": []string{"clone_url"}, "additionalProperties": true}
	gitHubPush := webhookObjectSchema(map[string]any{
		"ref":        stringField,
		"repository": cloneURL,
		"head_commit": webhookObjectSchema(map[string]any{
			"id": stringField, "message": stringField,
			"author": webhookObjectSchema(map[string]any{"name": stringField, "email": stringField}, "name"),
		}, "id"),
	}, "ref", "repository", "head_commit")
	gitHubPullRequest := webhookObjectSchema(map[string]any{
		"action": requestSchemaStringEnum("opened", "synchronize"),
		"pull_request": webhookObjectSchema(map[string]any{
			"number": requestSchemaInt(),
			"head":   webhookObjectSchema(map[string]any{"ref": stringField, "sha": stringField}, "ref", "sha"),
			"base":   webhookObjectSchema(map[string]any{"ref": stringField}, "ref"),
		}, "number", "head", "base"),
		"repository": cloneURL,
	}, "action", "pull_request", "repository")
	gitLabPush := webhookObjectSchema(map[string]any{
		"ref":        stringField,
		"repository": webhookObjectSchema(map[string]any{"git_http_url": stringField}, "git_http_url"),
		"commits": requestSchemaArray(webhookObjectSchema(map[string]any{
			"id": stringField, "message": stringField,
			"author": webhookObjectSchema(map[string]any{"name": stringField, "email": stringField}, "name"),
		}, "id")),
	}, "ref", "repository", "commits")
	gitLabMergeRequest := webhookObjectSchema(map[string]any{
		"project": webhookObjectSchema(map[string]any{"git_http_url": stringField}, "git_http_url"),
		"object_attributes": webhookObjectSchema(map[string]any{
			"action": requestSchemaStringEnum("open", "update", "reopen"),
			"iid":    requestSchemaInt(), "title": stringField, "source_branch": stringField,
			"last_commit": webhookObjectSchema(map[string]any{"id": stringField}, "id"),
		}, "action", "iid", "title", "source_branch", "last_commit"),
	}, "project", "object_attributes")
	bitbucketRepository := webhookObjectSchema(map[string]any{
		"links": webhookObjectSchema(map[string]any{
			"clone": requestSchemaArray(webhookObjectSchema(map[string]any{"href": stringField}, "href")),
		}, "clone"),
	}, "links")
	bitbucketPush := webhookObjectSchema(map[string]any{
		"repository": bitbucketRepository,
		"push": webhookObjectSchema(map[string]any{
			"changes": requestSchemaArray(webhookObjectSchema(map[string]any{
				"new":     webhookObjectSchema(map[string]any{"type": stringField, "name": stringField}, "type", "name"),
				"commits": requestSchemaArray(webhookObjectSchema(map[string]any{"hash": stringField, "message": stringField}, "hash")),
			}, "new", "commits")),
		}, "changes"),
	}, "repository", "push")
	bitbucketPullRequest := webhookObjectSchema(map[string]any{
		"repository": bitbucketRepository,
		"pullrequest": webhookObjectSchema(map[string]any{
			"id": requestSchemaInt(), "title": stringField,
			"source": webhookObjectSchema(map[string]any{
				"branch": webhookObjectSchema(map[string]any{"name": stringField}, "name"),
				"commit": webhookObjectSchema(map[string]any{"hash": stringField}, "hash"),
			}, "branch", "commit"),
		}, "id", "title", "source"),
	}, "repository", "pullrequest")
	return map[string]any{"type": "object", "anyOf": []map[string]any{gitHubPush, gitHubPullRequest, gitLabPush, gitLabMergeRequest, bitbucketPush, bitbucketPullRequest}}
}

func webhookObjectSchema(properties map[string]any, required ...string) map[string]any {
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": true}
}

func boundedIntegerSchema(minimum, maximum int) map[string]any {
	return map[string]any{"type": "integer", "minimum": minimum, "maximum": maximum}
}

func serverRoleRequestSchema(create bool) map[string]any {
	properties := map[string]any{
		"name":        stringSchema(),
		"permissions": requestSchemaArray(requestSchemaStringEnum("read", "write", "delete", "moderate")),
	}
	if create {
		return requestSchemaObject(properties, "name", "permissions")
	}
	return requestSchemaObject(properties)
}
