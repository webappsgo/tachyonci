package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

func ensureExternalIdentityColumns(ctx context.Context, db schemaDB, dialect string) error {
	if dialect == "postgres" {
		for _, table := range []string{"users", "admins"} {
			for _, statement := range []string{
				"ALTER TABLE " + table + " ADD COLUMN IF NOT EXISTS source VARCHAR(255) NOT NULL DEFAULT 'local'",
				"ALTER TABLE " + table + " ADD COLUMN IF NOT EXISTS external_id TEXT",
				"ALTER TABLE " + table + " ADD COLUMN IF NOT EXISTS \"groups\" TEXT",
				"ALTER TABLE " + table + " ADD COLUMN IF NOT EXISTS last_sync BIGINT",
			} {
				if _, err := execRemoteSchema(ctx, db, dialect, statement); err != nil {
					return fmt.Errorf("ensure %s external identity field: %w", table, err)
				}
			}
		}
		for _, statement := range []string{
			"ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login BIGINT",
			"ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_attempts INTEGER NOT NULL DEFAULT 0",
			"ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until BIGINT",
		} {
			if _, err := execRemoteSchema(ctx, db, dialect, statement); err != nil {
				return fmt.Errorf("ensure user login state column: %w", err)
			}
		}
		return ensureExternalIdentityIndexes(ctx, db, dialect)
	}
	if dialect == "mssql" {
		for _, table := range []string{"users", "admins"} {
			physical, err := ResolveTableName(dialect, table)
			if err != nil {
				return err
			}
			for name, definition := range map[string]string{
				"source":      "VARCHAR(255) NOT NULL DEFAULT 'local'",
				"external_id": "NVARCHAR(255) NULL",
				"groups":      "NVARCHAR(MAX) NULL",
				"last_sync":   "BIGINT NULL",
			} {
				statement := fmt.Sprintf("IF COL_LENGTH(N'%s', N'%s') IS NULL ALTER TABLE %s ADD [%s] %s", physical, name, physical, name, definition)
				if _, err := db.ExecContext(ctx, statement); err != nil {
					return fmt.Errorf("ensure %s.%s external identity field: %w", table, name, err)
				}
			}
			var oversized int
			if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+physical+" WHERE external_id IS NOT NULL AND DATALENGTH(external_id) > 510").Scan(&oversized); err != nil {
				return fmt.Errorf("check %s external identity length: %w", table, err)
			}
			if oversized > 0 {
				return fmt.Errorf("%s contains external identities longer than 255 characters", table)
			}
			var sourceLength int
			if err := db.QueryRowContext(ctx, "SELECT CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = N'"+strings.TrimPrefix(physical, "dbo.")+"' AND COLUMN_NAME = N'source'").Scan(&sourceLength); err != nil {
				return fmt.Errorf("inspect %s source length: %w", table, err)
			}
			if sourceLength < 0 {
				if _, err := db.ExecContext(ctx, "ALTER TABLE "+physical+" ALTER COLUMN source NVARCHAR(255) NOT NULL"); err != nil {
					return fmt.Errorf("ensure %s source indexable length: %w", table, err)
				}
			}
			var externalIDLength int
			if err := db.QueryRowContext(ctx, "SELECT CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = N'"+strings.TrimPrefix(physical, "dbo.")+"' AND COLUMN_NAME = N'external_id'").Scan(&externalIDLength); err != nil {
				return fmt.Errorf("inspect %s external identity length: %w", table, err)
			}
			if externalIDLength < 0 {
				if _, err := db.ExecContext(ctx, "ALTER TABLE "+physical+" ALTER COLUMN external_id NVARCHAR(255) NULL"); err != nil {
					return fmt.Errorf("ensure %s external identity indexable length: %w", table, err)
				}
			}
		}
		return ensureExternalIdentityIndexes(ctx, db, dialect)
	}
	for _, table := range []string{"users", "admins"} {
		columns := make(map[string]bool)
		if dialect == "sqlite" {
			rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
			if err != nil {
				return err
			}
			for rows.Next() {
				var cid, notNull, primary int
				var name, kind string
				var defaultValue sql.NullString
				if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
					_ = rows.Close()
					return err
				}
				columns[name] = true
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
		} else {
			physical, err := ResolveTableName(dialect, table)
			if err != nil {
				return err
			}
			rows, err := queryRemoteSchema(ctx, db, dialect, "SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?", physical)
			if err != nil {
				return err
			}
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					_ = rows.Close()
					return err
				}
				columns[name] = true
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
		}
		for name, definition := range map[string]string{
			"source":          "VARCHAR(255) NOT NULL DEFAULT 'local'",
			"external_id":     "TEXT",
			"groups":          "TEXT",
			"last_sync":       "BIGINT",
			"last_login":      "BIGINT",
			"failed_attempts": "INTEGER NOT NULL DEFAULT 0",
			"locked_until":    "BIGINT",
		} {
			if columns[name] {
				continue
			}
			column := name
			if dialect == "mysql" && name == "groups" {
				column = "`groups`"
			}
			statement := "ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition
			var err error
			if dialect == "mysql" {
				_, err = execRemoteSchema(ctx, db, dialect, statement)
			} else {
				_, err = db.ExecContext(ctx, statement)
			}
			if err != nil {
				return fmt.Errorf("ensure %s.%s external identity field: %w", table, name, err)
			}
		}
	}
	return ensureExternalIdentityIndexes(ctx, db, dialect)
}

func ensureExternalIdentityIndexes(ctx context.Context, db schemaDB, dialect string) error {
	duplicateCounts := make(map[string]int)
	for _, table := range []string{"users", "admins"} {
		physical, err := ResolveTableName(dialect, table)
		if err != nil {
			return err
		}
		indexName := "idx_" + table + "_source_external"
		legacyIndexName := "idx_" + strings.ReplaceAll(strings.ReplaceAll(physical, "dbo.", ""), ".", "_") + "_external_identity"
		if err := dropLegacyExternalIdentityIndex(ctx, db, dialect, table, physical, legacyIndexName); err != nil {
			return fmt.Errorf("remove legacy %s external identity uniqueness: %w", table, err)
		}
		duplicates, err := countDuplicateExternalIdentities(ctx, db, dialect, table, physical)
		if err != nil {
			return fmt.Errorf("count %s duplicate external identities: %w", table, err)
		}
		if duplicates > 0 {
			duplicateCounts[table] = duplicates
			if err := ensureNonUniqueExternalIdentityIndex(ctx, db, dialect, table, physical, indexName); err != nil {
				return fmt.Errorf("ensure lookup index for duplicate %s external identities: %w", table, err)
			}
			continue
		}
		if err := replaceWithUniqueExternalIdentityIndex(ctx, db, dialect, table, physical, indexName); err != nil {
			duplicates, countErr := countDuplicateExternalIdentities(ctx, db, dialect, table, physical)
			if countErr != nil {
				return fmt.Errorf("ensure unique %s external identity index: %v; recheck duplicate identities: %w", table, err, countErr)
			}
			if duplicates == 0 {
				return fmt.Errorf("ensure unique %s external identity index: %w", table, err)
			}
			duplicateCounts[table] = duplicates
			if indexErr := ensureNonUniqueExternalIdentityIndex(ctx, db, dialect, table, physical, indexName); indexErr != nil {
				return fmt.Errorf("ensure lookup index for duplicate %s external identities after unique promotion race: %w", table, indexErr)
			}
		}
	}
	if len(duplicateCounts) > 0 {
		total := 0
		for _, count := range duplicateCounts {
			total += count
		}
		slog.Warn("external identity uniqueness is deferred until duplicate pairs are resolved", "duplicate_pairs", total, "users_duplicate_pairs", duplicateCounts["users"], "admins_duplicate_pairs", duplicateCounts["admins"])
	}
	return nil
}

func countDuplicateExternalIdentities(ctx context.Context, db schemaDB, dialect, table, physical string) (int, error) {
	if dialect == "sqlite" {
		schema, exists, err := sqliteTableSchema(ctx, db, table)
		if err != nil || !exists {
			return 0, err
		}
		physical = schema + "." + table
	}
	query := "SELECT COUNT(*) FROM (SELECT source, external_id FROM " + physical + " WHERE external_id IS NOT NULL GROUP BY source, external_id HAVING COUNT(*) > 1) duplicate_external_identities"
	var count int
	if dialect == "postgres" || dialect == "mysql" {
		err := queryRowRemoteSchema(ctx, db, dialect, query).Scan(&count)
		return count, err
	}
	err := db.QueryRowContext(ctx, query).Scan(&count)
	return count, err
}

func ensureNonUniqueExternalIdentityIndex(ctx context.Context, db schemaDB, dialect, table, physical, indexName string) error {
	var statement string
	switch dialect {
	case "sqlite":
		schema, exists, err := sqliteTableSchema(ctx, db, table)
		if err != nil || !exists {
			return err
		}
		index := indexName
		if schema != "main" {
			index = schema + ".\"" + indexName + "\""
		}
		statement = "CREATE INDEX IF NOT EXISTS " + index + " ON " + table + " (source, external_id) WHERE external_id IS NOT NULL"
	case "postgres":
		statement = "CREATE INDEX IF NOT EXISTS " + indexName + " ON " + physical + " (source, external_id) WHERE external_id IS NOT NULL"
	case "mysql":
		var count int
		if err := queryRowRemoteSchema(ctx, db, dialect, "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?", physical, indexName).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return nil
		}
		statement = "CREATE INDEX " + indexName + " ON " + physical + " (source, external_id(255))"
	case "mssql":
		statement = "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + indexName + "' AND object_id = OBJECT_ID(N'" + physical + "')) CREATE INDEX [" + indexName + "] ON " + physical + " (source, external_id) WHERE external_id IS NOT NULL"
	default:
		return fmt.Errorf("unsupported external identity index dialect %q", dialect)
	}
	if dialect == "postgres" || dialect == "mysql" {
		_, err := execRemoteSchema(ctx, db, dialect, statement)
		return err
	}
	_, err := db.ExecContext(ctx, statement)
	return err
}

func replaceWithUniqueExternalIdentityIndex(ctx context.Context, db schemaDB, dialect, table, physical, indexName string) error {
	exists, unique, err := externalIdentityIndexState(ctx, db, dialect, table, physical, indexName)
	if err != nil {
		return err
	}
	if exists && unique {
		return nil
	}
	var drop, create string
	switch dialect {
	case "sqlite":
		schema, exists, err := sqliteTableSchema(ctx, db, table)
		if err != nil || !exists {
			return err
		}
		index := indexName
		if schema != "main" {
			index = schema + ".\"" + indexName + "\""
		}
		drop = "DROP INDEX IF EXISTS " + index
		create = "CREATE UNIQUE INDEX " + index + " ON " + table + " (source, external_id) WHERE external_id IS NOT NULL"
	case "postgres":
		drop = "DROP INDEX IF EXISTS " + indexName
		create = "CREATE UNIQUE INDEX " + indexName + " ON " + physical + " (source, external_id) WHERE external_id IS NOT NULL"
	case "mysql":
		if exists {
			drop = "ALTER TABLE " + physical + " DROP INDEX " + indexName
		}
		create = "CREATE UNIQUE INDEX " + indexName + " ON " + physical + " (source, external_id(255))"
	case "mssql":
		drop = "IF EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + indexName + "' AND object_id = OBJECT_ID(N'" + physical + "')) DROP INDEX [" + indexName + "] ON " + physical
		create = "CREATE UNIQUE INDEX [" + indexName + "] ON " + physical + " (source, external_id) WHERE external_id IS NOT NULL"
	default:
		return fmt.Errorf("unsupported external identity index dialect %q", dialect)
	}
	if drop != "" {
		if dialect == "postgres" || dialect == "mysql" {
			if _, err := execRemoteSchema(ctx, db, dialect, drop); err != nil {
				return err
			}
		} else if _, err := db.ExecContext(ctx, drop); err != nil {
			return err
		}
	}
	if dialect == "postgres" || dialect == "mysql" {
		_, err := execRemoteSchema(ctx, db, dialect, create)
		return err
	}
	_, err = db.ExecContext(ctx, create)
	return err
}

func externalIdentityIndexState(ctx context.Context, db schemaDB, dialect, table, physical, indexName string) (bool, bool, error) {
	switch dialect {
	case "sqlite":
		schema, exists, err := sqliteTableSchema(ctx, db, table)
		if err != nil || !exists {
			return false, false, err
		}
		rows, err := db.QueryContext(ctx, "PRAGMA "+schema+".index_list('"+table+"')")
		if err != nil {
			return false, false, err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var sequence, isUnique, partial int
			var name, origin string
			if err := rows.Scan(&sequence, &name, &isUnique, &origin, &partial); err != nil {
				return false, false, err
			}
			if name == indexName {
				return true, isUnique == 1, rows.Err()
			}
		}
		return false, false, rows.Err()
	case "postgres":
		rows, err := queryRemoteSchema(ctx, db, dialect, "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND tablename = ? AND indexname = ?", physical, indexName)
		if err != nil {
			return false, false, err
		}
		defer func() { _ = rows.Close() }()
		if !rows.Next() {
			return false, false, rows.Err()
		}
		var definition string
		if err := rows.Scan(&definition); err != nil {
			return false, false, err
		}
		return true, strings.Contains(strings.ToUpper(definition), "CREATE UNIQUE INDEX"), rows.Err()
	case "mysql":
		var nonUnique int
		err := queryRowRemoteSchema(ctx, db, dialect, "SELECT non_unique FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ? LIMIT 1", physical, indexName).Scan(&nonUnique)
		if errors.Is(err, sql.ErrNoRows) {
			return false, false, nil
		}
		return err == nil, nonUnique == 0, err
	case "mssql":
		var isUnique bool
		query := BindSQLPlaceholders(dialect, "SELECT is_unique FROM sys.indexes WHERE name = ? AND object_id = OBJECT_ID(?)")
		err := db.QueryRowContext(ctx, query, indexName, physical).Scan(&isUnique)
		if errors.Is(err, sql.ErrNoRows) {
			return false, false, nil
		}
		return err == nil, isUnique, err
	default:
		return false, false, fmt.Errorf("unsupported external identity index dialect %q", dialect)
	}
}

func dropLegacyExternalIdentityIndex(ctx context.Context, db schemaDB, dialect, table, physical, indexName string) error {
	switch dialect {
	case "sqlite":
		schema, exists, err := sqliteTableSchema(ctx, db, table)
		if err != nil || !exists {
			return err
		}
		name := `"` + indexName + `"`
		if schema == "users" {
			name = "users." + name
		}
		_, err = db.ExecContext(ctx, "DROP INDEX IF EXISTS "+name)
		return err
	case "postgres":
		_, err := execRemoteSchema(ctx, db, dialect, "DROP INDEX IF EXISTS "+indexName)
		return err
	case "mysql":
		rows, err := queryRemoteSchema(ctx, db, dialect, "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?", physical, indexName)
		if err != nil {
			return err
		}
		var count int
		if !rows.Next() {
			_ = rows.Close()
			return errors.New("legacy identity index lookup returned no result")
		}
		if err := rows.Scan(&count); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if count == 0 {
			return nil
		}
		_, err = execRemoteSchema(ctx, db, dialect, "ALTER TABLE "+physical+" DROP INDEX "+indexName)
		return err
	case "mssql":
		_, err := db.ExecContext(ctx, "IF EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'"+indexName+"' AND object_id = OBJECT_ID(N'"+physical+"')) DROP INDEX ["+indexName+"] ON "+physical)
		return err
	default:
		return fmt.Errorf("unsupported external identity index dialect %q", dialect)
	}
}

func sqliteTableSchema(ctx context.Context, db schemaDB, table string) (string, bool, error) {
	for _, schema := range []string{"users", "main"} {
		if schema == "users" {
			var attached bool
			rows, err := db.QueryContext(ctx, "PRAGMA database_list")
			if err != nil {
				return "", false, fmt.Errorf("list attached SQLite databases: %w", err)
			}
			for rows.Next() {
				var sequence int
				var name, file string
				if err := rows.Scan(&sequence, &name, &file); err != nil {
					_ = rows.Close()
					return "", false, fmt.Errorf("read attached SQLite database: %w", err)
				}
				attached = attached || name == "users"
			}
			rowsErr := rows.Err()
			closeErr := rows.Close()
			if rowsErr != nil {
				return "", false, fmt.Errorf("read attached SQLite databases: %w", rowsErr)
			}
			if closeErr != nil {
				return "", false, fmt.Errorf("close attached SQLite database list: %w", closeErr)
			}
			if !attached {
				continue
			}
		}
		catalog := schema + ".sqlite_master"
		var count int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+catalog+" WHERE type = 'table' AND name = ?", table).Scan(&count); err != nil {
			return "", false, fmt.Errorf("check SQLite %s.%s table: %w", schema, table, err)
		}
		if count > 0 {
			return schema, true, nil
		}
	}
	return "", false, nil
}
