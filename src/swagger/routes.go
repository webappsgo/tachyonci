package swagger

import (
	"encoding/json"
	"fmt"
)

// DocumentRoutes returns method/path keys from an OpenAPI or Swagger document.
func DocumentRoutes(document []byte) (map[string]struct{}, error) {
	var decoded struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &decoded); err != nil {
		return nil, fmt.Errorf("decode OpenAPI paths: %w", err)
	}
	routes := make(map[string]struct{})
	for path, methods := range decoded.Paths {
		for method := range methods {
			routes[routeKey(method, path)] = struct{}{}
		}
	}
	return routes, nil
}
