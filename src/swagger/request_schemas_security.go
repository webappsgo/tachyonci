package swagger

import "strings"

func requestSchemaForSecurity(operation Operation) map[string]any {
	path := strings.Replace(operation.Path, "/api/v1/server/administration", "/api/v1/server/{admin_path}", 1)
	key := strings.ToLower(operation.Method) + " " + path
	stringField := stringSchema()
	stringArray := requestSchemaArray(stringField)

	switch key {
	case "patch /api/v1/server/{admin_path}/network":
		return requestSchemaObject(map[string]any{
			"address":         stringField,
			"port":            map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
			"trusted_proxies": stringArray,
		}, "address", "port", "trusted_proxies")
	case "patch /api/v1/server/{admin_path}/network/geoip":
		return requestSchemaObject(map[string]any{
			"deny_countries":       stringArray,
			"allow_countries":      stringArray,
			"unknown_behavior":     requestSchemaStringEnum("allow", "block"),
			"tor_behavior":         requestSchemaStringEnum("allow", "block"),
			"content_restrictions": map[string]any{"type": "object", "additionalProperties": stringArray},
			"presets":              map[string]any{"type": "object", "additionalProperties": stringArray},
		})
	case "patch /api/v1/server/{admin_path}/network/blocklists":
		return requestSchemaObject(map[string]any{
			"enabled":        requestSchemaBool(),
			"auto_update":    requestSchemaBool(),
			"action":         requestSchemaStringEnum("reject", "drop"),
			"reject_message": map[string]any{"type": "string", "maxLength": 512},
			"log_blocked":    requestSchemaBool(),
		})
	case "post /api/v1/server/{admin_path}/network/blocklists/sources":
		return requestSchemaObject(map[string]any{
			"id":      map[string]any{"type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,63}$"},
			"type":    requestSchemaStringEnum("ip", "domain"),
			"url":     map[string]any{"type": "string", "format": "uri", "pattern": "^https://"},
			"format":  requestSchemaStringEnum("auto", "plain", "cidr", "hosts"),
			"enabled": requestSchemaBool(),
		}, "id", "type", "url")
	case "patch /api/v1/server/{admin_path}/network/blocklists/sources/{id}":
		return requestSchemaObject(map[string]any{
			"enabled": requestSchemaBool(),
			"type":    requestSchemaStringEnum("ip", "domain"),
			"url":     map[string]any{"type": "string", "format": "uri", "pattern": "^https://"},
			"format":  requestSchemaStringEnum("auto", "plain", "cidr", "hosts"),
		})
	case "post /api/v1/server/{admin_path}/network/blocklists/update", "post /api/v1/server/{admin_path}/network/blocklists/update/{id}":
		return requestSchemaObject(map[string]any{"force": requestSchemaBool()})
	case "post /api/v1/server/{admin_path}/security/allowlist":
		return requestSchemaObject(map[string]any{
			"cidr": map[string]any{"type": "string", "description": "IPv4 address, IPv6 address, or CIDR prefix"},
			"note": stringField,
		}, "cidr")
	case "post /api/v1/server/{admin_path}/security/blocked-ips":
		return requestSchemaObject(map[string]any{
			"ip":       stringField,
			"reason":   map[string]any{"type": "string", "maxLength": 500},
			"duration": blockedIPDurationSchema(),
		}, "ip")
	case "post /api/v1/server/{admin_path}/security/blocked-ips/bulk":
		return requestSchemaObject(map[string]any{
			"action": requestSchemaStringEnum("unblock"),
			"ips":    map[string]any{"type": "array", "items": stringField, "minItems": 1, "maxItems": 500},
		}, "action", "ips")
	case "patch /api/v1/server/{admin_path}/security/blocked-ips/{ip}":
		return map[string]any{
			"type": "object",
			"oneOf": []map[string]any{
				requestSchemaObject(map[string]any{"extend": blockedIPDurationSchema()}, "extend"),
				requestSchemaObject(map[string]any{"permanent": map[string]any{"type": "boolean", "enum": []bool{true}}}, "permanent"),
			},
		}
	case "patch /api/v1/server/{admin_path}/security/reports/{tracking_id}":
		return requestSchemaObject(map[string]any{
			"status":             stringField,
			"severity":           requestSchemaStringEnum("critical", "high", "medium", "low"),
			"researcher_comment": stringField,
			"disclosure_date":    map[string]any{"type": "string", "format": "date"},
			"cve_id":             stringField,
		})
	case "patch /api/v1/server/{admin_path}/network/tor", "post /api/v1/server/{admin_path}/network/tor/validate":
		return torSettingsRequestSchema()
	case "post /api/v1/server/{admin_path}/network/tor/vanity":
		return requestSchemaObject(map[string]any{
			"prefix":  map[string]any{"type": "string", "pattern": "^[a-z2-7]{1,6}$"},
			"workers": map[string]any{"type": "integer", "minimum": 1},
		}, "prefix")
	case "post /api/v1/server/{admin_path}/network/tor/regenerate", "post /api/v1/server/{admin_path}/network/i2p/regenerate":
		return requestSchemaObject(map[string]any{"confirm": map[string]any{"type": "boolean", "enum": []bool{true}}}, "confirm")
	case "post /api/v1/server/{admin_path}/network/tor/vanity/apply":
		return requestSchemaObject(map[string]any{"address": stringField}, "address")
	case "patch /api/v1/server/{admin_path}/network/i2p", "post /api/v1/server/{admin_path}/network/i2p/validate":
		return i2pSettingsRequestSchema()
	case "patch /api/v1/server/{admin_path}/security/settings":
		return securitySettingsRequestSchema()
	case "post /api/v1/server/{admin_path}/security/auth/oidc/providers", "patch /api/v1/server/{admin_path}/security/auth/oidc/providers/{provider}":
		return identityProviderRequestSchema("oidc")
	case "post /api/v1/server/{admin_path}/security/auth/ldap/providers", "patch /api/v1/server/{admin_path}/security/auth/ldap/providers/{provider}":
		return identityProviderRequestSchema("ldap")
	case "post /api/v1/server/{admin_path}/security/auth/saml/providers", "patch /api/v1/server/{admin_path}/security/auth/saml/providers/{provider}":
		return identityProviderRequestSchema("saml")
	default:
		return nil
	}
}

func blockedIPDurationSchema() map[string]any {
	return map[string]any{
		"type":        "string",
		"pattern":     "^[1-9][0-9]*[mhd]$",
		"description": "Duration from 1 minute through 365 days, expressed as an integer followed by m, h, or d.",
	}
}

func securitySettingsRequestSchema() map[string]any {
	positiveInteger := map[string]any{"type": "integer", "minimum": 1}
	count := map[string]any{"type": "integer", "minimum": 1, "maximum": 1_000_000}
	seconds := map[string]any{"type": "integer", "minimum": 1, "maximum": 86400}
	class := requestSchemaObject(map[string]any{"requests": count, "window": seconds})
	authFailures := requestSchemaObject(map[string]any{
		"requests": count, "window": seconds,
		"prefix_requests": count, "global_requests": count,
	})
	return requestSchemaObject(map[string]any{
		"limit": requestSchemaObject(map[string]any{
			"read": class, "write": class, "health": class, "strict": class,
			"auth_failures": authFailures, "file_upload": class, "global_burst": count,
		}),
		"server": requestSchemaObject(map[string]any{
			"admin_path": stringSchema(),
			"security": requestSchemaObject(map[string]any{
				"account_lockout": requestSchemaObject(map[string]any{
					"soft_lock_attempts": positiveInteger, "soft_lock_duration": positiveInteger,
					"hard_lock_attempts": positiveInteger, "hard_lock_duration": positiveInteger,
					"permanent_lock_attempts": positiveInteger,
					"soft_lock_window":        positiveInteger, "hard_lock_window": positiveInteger,
					"permanent_lock_window": positiveInteger,
				}),
				"ip_block": requestSchemaObject(map[string]any{
					"enabled": requestSchemaBool(), "escalation": requestSchemaBool(),
					"first_duration": map[string]any{"type": "integer", "minimum": 1, "maximum": 31_536_000},
					"max_duration":   map[string]any{"type": "integer", "minimum": 1, "maximum": 31_536_000},
				}),
			}),
		}),
		"web": requestSchemaObject(map[string]any{
			"cors": stringSchema(),
			"csp":  requestSchemaObject(map[string]any{"enabled": requestSchemaBool()}),
			"hsts": requestSchemaObject(map[string]any{
				"enabled": requestSchemaBool(), "max_age_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": 63_072_000},
				"include_subdomains": requestSchemaBool(), "preload": requestSchemaBool(),
			}),
		}),
	})
}

func torSettingsRequestSchema() map[string]any {
	return requestSchemaObject(map[string]any{
		"enabled":               requestSchemaBool(),
		"use_network":           requestSchemaBool(),
		"allow_user_preference": requestSchemaBool(),
	})
}

func i2pSettingsRequestSchema() map[string]any {
	return requestSchemaObject(map[string]any{
		"enabled":           requestSchemaBool(),
		"expose":            requestSchemaBool(),
		"binary":            stringSchema(),
		"sam_address":       stringSchema(),
		"virtual_port":      requestSchemaInt(),
		"inbound_length":    requestSchemaInt(),
		"outbound_length":   requestSchemaInt(),
		"inbound_quantity":  requestSchemaInt(),
		"outbound_quantity": requestSchemaInt(),
		"signature_type":    requestSchemaInt(),
		"bootstrap_timeout": requestSchemaInt(),
	})
}

func identityProviderRequestSchema(kind string) map[string]any {
	stringField := stringSchema()
	stringArray := requestSchemaArray(stringField)
	stringMap := requestSchemaMap(stringField)
	properties := map[string]any{
		"type":          requestSchemaStringEnum(kind),
		"name":          map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[a-zA-Z0-9_-]+$"},
		"display_name":  stringField,
		"enabled":       requestSchemaBool(),
		"auto_register": requestSchemaBool(),
		"username_resolution": requestSchemaObject(map[string]any{
			"mode":                        requestSchemaStringEnum("prompt_on_first_login", "reject_if_conflict"),
			"allow_custom_on_first_login": requestSchemaBool(),
		}),
		"admin_groups": stringArray,
		"role_mapping": requestSchemaMap(stringArray),
	}
	switch kind {
	case "oidc":
		properties["oidc"] = requestSchemaObject(map[string]any{
			"issuer":              map[string]any{"type": "string", "format": "uri"},
			"client_id":           stringField,
			"client_secret":       writeOnlyStringSchema(),
			"scopes":              stringArray,
			"claims_mapping":      stringMap,
			"pkce":                requestSchemaBool(),
			"discovery_cache_ttl": stringField,
			"clock_skew":          stringField,
			"rp_initiated_logout": requestSchemaBool(),
			"backchannel_logout":  requestSchemaBool(),
		})
	case "ldap":
		properties["ldap"] = requestSchemaObject(map[string]any{
			"server":                 stringField,
			"failover_servers":       stringArray,
			"bind_dn":                stringField,
			"bind_password":          writeOnlyStringSchema(),
			"base_dn":                stringField,
			"group_base_dn":          stringField,
			"user_filter":            stringField,
			"group_filter":           stringField,
			"group_member_attribute": stringField,
			"attributes":             stringMap,
			"tls_mode":               requestSchemaStringEnum("ldaps", "starttls", "none"),
			"tls_verify":             requestSchemaBool(),
			"connect_timeout":        stringField,
			"request_timeout":        stringField,
			"page_size":              requestSchemaInt(),
			"follow_referrals":       requestSchemaBool(),
			"nested_groups":          requestSchemaBool(),
			"bind_failure_backoff":   stringField,
		})
	case "saml":
		samlConfig := requestSchemaObject(map[string]any{
			"auto_generate_cert":     requestSchemaBool(),
			"sp_cert_path":           stringField,
			"sp_key_path":            stringField,
			"idp_metadata_url":       map[string]any{"type": "string", "format": "uri"},
			"idp_metadata_xml":       stringField,
			"sp_entity_id":           map[string]any{"type": "string", "format": "uri"},
			"acs_url":                map[string]any{"type": "string", "format": "uri"},
			"slo_url":                map[string]any{"type": "string", "format": "uri"},
			"want_assertions_signed": requestSchemaBool(),
			"sign_requests":          requestSchemaBool(),
			"allow_idp_initiated":    requestSchemaBool(),
			"clock_skew":             stringField,
			"attribute_mapping":      stringMap,
			"nameid_format":          stringField,
			"slo_enabled":            requestSchemaBool(),
			"cert_expiry_days":       requestSchemaInt(),
			"sp_certificate_pem":     stringField,
			"sp_private_key_pem":     writeOnlyStringSchema(),
		})
		samlConfig["anyOf"] = []map[string]any{
			{"required": []string{"idp_metadata_url"}},
			{"required": []string{"idp_metadata_xml"}},
		}
		properties["saml"] = samlConfig
	}
	return requestSchemaObject(properties, "name", "display_name")
}
