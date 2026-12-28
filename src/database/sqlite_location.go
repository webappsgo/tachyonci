package database

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// ResolveSQLiteLocation converts a configured SQLite path or file URL into an
// absolute path before the driver adds its own connection parameters.
func ResolveSQLiteLocation(value, databaseDir string) (string, error) {
	value = strings.TrimSpace(value)
	if value == ":memory:" {
		return value, nil
	}
	if databaseDir == "" {
		return "", fmt.Errorf("SQLite database directory is required")
	}
	if value == "" {
		value = filepath.Join(databaseDir, ServerDatabase)
	}
	path := value
	if strings.HasPrefix(value, "file:") || strings.HasPrefix(value, "sqlite:") {
		parsed, err := url.Parse(value)
		if err != nil {
			return "", fmt.Errorf("parse server.database.url: %w", err)
		}
		if parsed.RawQuery != "" || parsed.ForceQuery {
			return "", fmt.Errorf("server.database.url must not contain a query; SQLite connection options are managed by the store")
		}
		if parsed.Fragment != "" {
			return "", fmt.Errorf("server.database.url must not contain a fragment")
		}
		path = parsed.Path
		if path == "" {
			path, err = url.PathUnescape(parsed.Opaque)
			if err != nil {
				return "", fmt.Errorf("decode server.database.url path: %w", err)
			}
		}
		if parsed.Host != "" {
			return "", fmt.Errorf("server.database.url must identify a local file path")
		}
	}
	if path == "" {
		return "", fmt.Errorf("server.database.url must identify a SQLite file")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(databaseDir, path)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve server.database.url: %w", err)
	}
	return filepath.Clean(absPath), nil
}
