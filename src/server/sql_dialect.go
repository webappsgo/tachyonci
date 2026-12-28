package server

import (
	"fmt"

	"github.com/webappsgo/tachyonci/src/database"
)

func bindServerSQL(query, databaseType string) string {
	return database.BindSQLPlaceholders(databaseType, query)
}

func resolveServerSQL(query, databaseType string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(databaseType, query)
	if err != nil {
		return "", fmt.Errorf("resolve SQL table names: %w", err)
	}
	return database.BindSQLPlaceholders(databaseType, resolved), nil
}
