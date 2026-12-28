package config

import (
	"os"
	"strings"
)

// Environment reads the canonical project-prefixed variable, then its legacy alias.
func Environment(name string) string {
	if value, exists := os.LookupEnv(name); exists {
		return value
	}
	const prefix = "TACHYONCI_"
	if strings.HasPrefix(name, prefix) {
		return os.Getenv("CASCI_" + strings.TrimPrefix(name, prefix))
	}
	return ""
}
