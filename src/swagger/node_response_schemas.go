package swagger

func nodeSummarySchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"id", "display_name", "public_url", "hostname", "version", "commit_hash", "status", "last_heartbeat", "joined_at", "uptime_seconds"},
		"properties": map[string]any{
			"id":             map[string]any{"type": "string"},
			"display_name":   map[string]any{"type": "string"},
			"public_url":     map[string]any{"type": "string"},
			"hostname":       map[string]any{"type": "string"},
			"version":        map[string]any{"type": "string"},
			"commit_hash":    map[string]any{"type": "string"},
			"status":         map[string]any{"type": "string"},
			"last_heartbeat": map[string]any{"type": "string", "format": "date-time", "nullable": true},
			"joined_at":      map[string]any{"type": "string", "format": "date-time"},
			"uptime_seconds": map[string]any{"type": "integer", "format": "int64"},
		},
	}
}

func nodeListResponseSchema() map[string]any {
	return map[string]any{
		"type": "object", "required": []string{"ok", "data"},
		"properties": map[string]any{
			"ok": map[string]any{"type": "boolean", "enum": []bool{true}},
			"data": map[string]any{"type": "object", "required": []string{"nodes"}, "properties": map[string]any{
				"nodes": map[string]any{"type": "array", "items": nodeSummarySchema()},
			}},
		},
	}
}

func nodeDetailResponseSchema() map[string]any {
	properties := make(map[string]any)
	for key, value := range nodeSummarySchema()["properties"].(map[string]any) {
		properties[key] = value
	}
	metric := func() map[string]any { return map[string]any{"type": "number", "nullable": true} }
	integerMetric := func() map[string]any { return map[string]any{"type": "integer", "format": "int64", "nullable": true} }
	properties["system"] = map[string]any{"type": "object", "required": []string{"status", "cpu_percent", "memory_used_bytes", "memory_total_bytes", "disk_used_bytes", "disk_total_bytes"}, "properties": map[string]any{
		"status":      map[string]any{"type": "string", "enum": []string{"healthy", "degraded"}},
		"cpu_percent": metric(), "memory_used_bytes": integerMetric(), "memory_total_bytes": integerMetric(),
		"disk_used_bytes": integerMetric(), "disk_total_bytes": integerMetric(),
	}}
	properties["database"] = map[string]any{"type": "object", "required": []string{"status", "latency_ms"}, "properties": map[string]any{
		"status":     map[string]any{"type": "string", "enum": []string{"healthy", "degraded", "unavailable"}},
		"latency_ms": map[string]any{"type": "integer", "format": "int64", "nullable": true},
	}}
	properties["tor"] = map[string]any{"type": "object", "required": []string{"status", "onion_address"}, "properties": map[string]any{
		"status":        map[string]any{"type": "string", "enum": []string{"enabled", "disabled", "unavailable"}},
		"onion_address": map[string]any{"type": "string", "nullable": true},
	}}
	return map[string]any{
		"type": "object", "required": []string{"ok", "data"},
		"properties": map[string]any{
			"ok":   map[string]any{"type": "boolean", "enum": []bool{true}},
			"data": map[string]any{"type": "object", "required": []string{"id", "display_name", "public_url", "hostname", "version", "commit_hash", "status", "last_heartbeat", "joined_at", "uptime_seconds", "system", "database", "tor"}, "properties": properties},
		},
	}
}
