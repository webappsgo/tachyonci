package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

type clusterStateColumnInfo struct {
	characterMaximumLength sql.NullInt64
	isNullable             string
	defaultValue           sql.NullString
}

func migrateClusterStateSchema(ctx context.Context, db schemaDB, dialect string) error {
	switch dialect {
	case "postgres":
		return migratePostgresClusterState(ctx, db)
	case "mysql":
		return migrateMySQLClusterState(ctx, db)
	case "mssql", "sqlserver":
		return migrateMSSQLClusterState(ctx, db)
	default:
		return fmt.Errorf("unsupported cluster state schema dialect %q", dialect)
	}
}

func migrateMSSQLClusterState(ctx context.Context, db schemaDB) error {
	create := `IF OBJECT_ID(N'dbo.srv_cluster_state', N'U') IS NULL
CREATE TABLE dbo.srv_cluster_state (
	[key] NVARCHAR(255) NOT NULL,
	node_id NVARCHAR(255) NOT NULL CONSTRAINT DF_srv_cluster_state_node_id DEFAULT N'',
	[value] NVARCHAR(MAX) NOT NULL,
	updated_at BIGINT NOT NULL CONSTRAINT DF_srv_cluster_state_updated_at DEFAULT (DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())),
	CONSTRAINT PK_srv_cluster_state PRIMARY KEY ([key], node_id)
)`
	if _, err := db.ExecContext(ctx, create); err != nil {
		return fmt.Errorf("create MSSQL cluster state table: %w", err)
	}
	columns, err := mssqlClusterStateColumns(ctx, db)
	if err != nil {
		return err
	}
	for _, rename := range []struct{ old, canonical string }{{"name", "key"}, {"state_value", "value"}} {
		if !columns[rename.canonical] && columns[rename.old] {
			statement := `EXEC sp_rename N'dbo.srv_cluster_state.` + rename.old + `', N'` + rename.canonical + `', N'COLUMN'`
			if _, err := db.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("rename MSSQL cluster state column %q: %w", rename.old, err)
			}
			columns[rename.canonical] = true
		}
	}
	for _, required := range []string{"key", "value"} {
		if !columns[required] {
			return fmt.Errorf("MSSQL cluster state table is missing its %s column", required)
		}
	}
	if !columns["node_id"] {
		if _, err := db.ExecContext(ctx, `IF COL_LENGTH(N'dbo.srv_cluster_state', N'node_id') IS NULL ALTER TABLE dbo.srv_cluster_state ADD node_id NVARCHAR(255) NOT NULL CONSTRAINT DF_srv_cluster_state_node_id DEFAULT N''`); err != nil {
			return fmt.Errorf("add MSSQL cluster state node id: %w", err)
		}
	}
	if !columns["updated_at"] {
		if _, err := db.ExecContext(ctx, `IF COL_LENGTH(N'dbo.srv_cluster_state', N'updated_at') IS NULL ALTER TABLE dbo.srv_cluster_state ADD updated_at BIGINT NOT NULL DEFAULT (DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME()))`); err != nil {
			return fmt.Errorf("add MSSQL cluster state timestamp: %w", err)
		}
	}
	if err := migrateMSSQLClusterStateTimestamp(ctx, db); err != nil {
		return err
	}
	primaryColumns, constraint, err := mssqlClusterStatePrimaryKey(ctx, db)
	if err != nil {
		return err
	}
	canonicalPrimaryKey := len(primaryColumns) == 2 && primaryColumns[0] == "key" && primaryColumns[1] == "node_id"
	if !canonicalPrimaryKey && constraint != "" {
		quotedConstraint := strings.ReplaceAll(constraint, "]", "]]")
		if _, err := db.ExecContext(ctx, `ALTER TABLE dbo.srv_cluster_state DROP CONSTRAINT [`+quotedConstraint+`]`); err != nil {
			return fmt.Errorf("replace MSSQL cluster state primary key: %w", err)
		}
	}
	if canonicalPrimaryKey {
		return nil
	}
	if _, err := db.ExecContext(ctx, `UPDATE dbo.srv_cluster_state SET node_id = N'' WHERE node_id IS NULL`); err != nil {
		return fmt.Errorf("backfill MSSQL cluster state node ids: %w", err)
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE dbo.srv_cluster_state ALTER COLUMN [key] NVARCHAR(255) NOT NULL`); err != nil {
		return fmt.Errorf("normalize MSSQL cluster state key: %w", err)
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE dbo.srv_cluster_state ALTER COLUMN node_id NVARCHAR(255) NOT NULL`); err != nil {
		return fmt.Errorf("normalize MSSQL cluster state node id: %w", err)
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE dbo.srv_cluster_state ADD CONSTRAINT PK_srv_cluster_state PRIMARY KEY ([key], node_id)`); err != nil {
		return fmt.Errorf("add MSSQL cluster state composite key: %w", err)
	}
	return nil
}

func mssqlClusterStateColumns(ctx context.Context, db schemaDB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = N'srv_cluster_state'`)
	if err != nil {
		return nil, fmt.Errorf("inspect MSSQL cluster state columns: %w", err)
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("read MSSQL cluster state columns: %w", err)
		}
		columns[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate MSSQL cluster state columns: %w", err)
	}
	return columns, nil
}

func migrateMSSQLClusterStateTimestamp(ctx context.Context, db schemaDB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin MSSQL cluster state timestamp migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var dataType, nullable string
	if err := tx.QueryRowContext(ctx, `SELECT DATA_TYPE, IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = N'srv_cluster_state' AND COLUMN_NAME = N'updated_at'`).Scan(&dataType, &nullable); err != nil {
		return fmt.Errorf("inspect MSSQL cluster state timestamp: %w", err)
	}
	var constraint, definition string
	defaultErr := tx.QueryRowContext(ctx, `SELECT dc.name, dc.definition FROM sys.default_constraints AS dc JOIN sys.columns AS c ON c.object_id = dc.parent_object_id AND c.column_id = dc.parent_column_id WHERE dc.parent_object_id = OBJECT_ID(N'dbo.srv_cluster_state') AND c.name = N'updated_at'`).Scan(&constraint, &definition)
	if defaultErr != nil && defaultErr != sql.ErrNoRows {
		return fmt.Errorf("inspect MSSQL cluster state timestamp default: %w", defaultErr)
	}
	canonicalType := strings.EqualFold(dataType, "bigint")
	canonicalDefault := defaultErr == nil && strings.Contains(strings.ToLower(definition), "datediff_big")
	if !canonicalDefault && defaultErr == nil {
		quotedConstraint := strings.ReplaceAll(constraint, "]", "]]")
		if _, err := tx.ExecContext(ctx, `ALTER TABLE dbo.srv_cluster_state DROP CONSTRAINT [`+quotedConstraint+`]`); err != nil {
			return fmt.Errorf("replace MSSQL cluster state timestamp default: %w", err)
		}
	}
	if !canonicalType {
		switch strings.ToLower(dataType) {
		case "datetime", "datetime2", "smalldatetime":
			var legacyColumnCount int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = N'srv_cluster_state' AND COLUMN_NAME = N'updated_at_legacy'`).Scan(&legacyColumnCount); err != nil {
				return fmt.Errorf("inspect legacy MSSQL cluster state timestamp column: %w", err)
			}
			if legacyColumnCount != 0 {
				return fmt.Errorf("MSSQL cluster state already has an updated_at_legacy column")
			}
			if _, err := tx.ExecContext(ctx, `ALTER TABLE dbo.srv_cluster_state ADD updated_at_unix BIGINT NULL`); err != nil {
				return fmt.Errorf("add MSSQL cluster state Unix timestamp column: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE dbo.srv_cluster_state SET updated_at_unix = DATEDIFF_BIG(SECOND, '1970-01-01', updated_at) WHERE updated_at_unix IS NULL`); err != nil {
				return fmt.Errorf("convert MSSQL cluster state timestamps to Unix seconds: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `EXEC sp_rename N'dbo.srv_cluster_state.updated_at', N'updated_at_legacy', N'COLUMN'`); err != nil {
				return fmt.Errorf("preserve legacy MSSQL cluster state timestamps: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `EXEC sp_rename N'dbo.srv_cluster_state.updated_at_unix', N'updated_at', N'COLUMN'`); err != nil {
				return fmt.Errorf("activate MSSQL cluster state Unix timestamps: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `ALTER TABLE dbo.srv_cluster_state ADD DEFAULT (SYSUTCDATETIME()) FOR updated_at_legacy`); err != nil {
				return fmt.Errorf("add retained MSSQL cluster state timestamp default: %w", err)
			}
		default:
			return fmt.Errorf("unsupported MSSQL cluster state timestamp type %q", dataType)
		}
	}
	if !canonicalType || strings.EqualFold(nullable, "YES") {
		if _, err := tx.ExecContext(ctx, `UPDATE dbo.srv_cluster_state SET updated_at = DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME()) WHERE updated_at IS NULL`); err != nil {
			return fmt.Errorf("backfill MSSQL cluster state timestamps: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE dbo.srv_cluster_state ALTER COLUMN updated_at BIGINT NOT NULL`); err != nil {
			return fmt.Errorf("normalize MSSQL cluster state timestamp: %w", err)
		}
	}
	if !canonicalDefault {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE dbo.srv_cluster_state ADD DEFAULT (DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())) FOR updated_at`); err != nil {
			return fmt.Errorf("add MSSQL cluster state timestamp default: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit MSSQL cluster state timestamp migration: %w", err)
	}
	return nil
}

func mssqlClusterStatePrimaryKey(ctx context.Context, db schemaDB) ([]string, string, error) {
	rows, err := db.QueryContext(ctx, `SELECT c.name, kc.name
		FROM sys.key_constraints AS kc
		JOIN sys.tables AS t ON t.object_id = kc.parent_object_id
		JOIN sys.schemas AS s ON s.schema_id = t.schema_id
		JOIN sys.index_columns AS ic ON ic.object_id = t.object_id AND ic.index_id = kc.unique_index_id
		JOIN sys.columns AS c ON c.object_id = t.object_id AND c.column_id = ic.column_id
		WHERE kc.type = N'PK' AND s.name = N'dbo' AND t.name = N'srv_cluster_state'
		ORDER BY ic.key_ordinal`)
	if err != nil {
		return nil, "", fmt.Errorf("inspect MSSQL cluster state primary key: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	constraint := ""
	for rows.Next() {
		var column string
		if err := rows.Scan(&column, &constraint); err != nil {
			return nil, "", fmt.Errorf("read MSSQL cluster state primary key: %w", err)
		}
		columns = append(columns, strings.ToLower(column))
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("iterate MSSQL cluster state primary key: %w", err)
	}
	return columns, constraint, nil
}

func migratePostgresClusterState(ctx context.Context, db schemaDB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS srv_cluster_state (
		"key" VARCHAR(255) NOT NULL,
		node_id VARCHAR(255) NOT NULL DEFAULT '',
		"value" TEXT NOT NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY ("key", node_id)
	)`); err != nil {
		return fmt.Errorf("create PostgreSQL cluster state table: %w", err)
	}
	columns, err := postgresClusterStateColumns(ctx, db)
	if err != nil {
		return err
	}
	if !columns["key"] && columns["name"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state RENAME COLUMN name TO "key"`); err != nil {
			return fmt.Errorf("rename PostgreSQL cluster state key column: %w", err)
		}
	}
	if !columns["value"] && columns["state_value"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state RENAME COLUMN state_value TO "value"`); err != nil {
			return fmt.Errorf("rename PostgreSQL cluster state value column: %w", err)
		}
	}
	if !columns["node_id"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state ADD COLUMN node_id VARCHAR(255) NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add PostgreSQL cluster state node id: %w", err)
		}
	}
	keyInfo, err := postgresClusterStateColumnInfo(ctx, db, "key")
	if err != nil {
		return err
	}
	if !keyInfo.characterMaximumLength.Valid || keyInfo.characterMaximumLength.Int64 < 255 {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state ALTER COLUMN "key" TYPE VARCHAR(255)`); err != nil {
			return fmt.Errorf("resize PostgreSQL cluster state key: %w", err)
		}
	}
	nodeInfo, err := postgresClusterStateColumnInfo(ctx, db, "node_id")
	if err != nil {
		return err
	}
	if nodeInfo.isNullable == "YES" {
		if _, err := db.ExecContext(ctx, `UPDATE srv_cluster_state SET node_id = '' WHERE node_id IS NULL`); err != nil {
			return fmt.Errorf("backfill PostgreSQL cluster state node ids: %w", err)
		}
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state ALTER COLUMN node_id SET NOT NULL`); err != nil {
			return fmt.Errorf("require PostgreSQL cluster state node id: %w", err)
		}
	}
	if !nodeInfo.defaultValue.Valid {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state ALTER COLUMN node_id SET DEFAULT ''`); err != nil {
			return fmt.Errorf("set PostgreSQL cluster state node id default: %w", err)
		}
	}
	primaryColumns, constraint, err := postgresClusterStatePrimaryKey(ctx, db)
	if err != nil {
		return err
	}
	if len(primaryColumns) == 2 && primaryColumns[0] == "key" && primaryColumns[1] == "node_id" {
		return nil
	}
	if constraint != "" {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state DROP CONSTRAINT "`+strings.ReplaceAll(constraint, `"`, `""`)+`"`); err != nil {
			return fmt.Errorf("replace PostgreSQL cluster state primary key: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state ADD PRIMARY KEY ("key", node_id)`); err != nil {
		return fmt.Errorf("add PostgreSQL cluster state composite key: %w", err)
	}
	return nil
}

func postgresClusterStateColumns(ctx context.Context, db schemaDB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'srv_cluster_state'`)
	if err != nil {
		return nil, fmt.Errorf("inspect PostgreSQL cluster state columns: %w", err)
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read PostgreSQL cluster state columns: %w", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate PostgreSQL cluster state columns: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close PostgreSQL cluster state columns: %w", err)
	}
	return columns, nil
}

func postgresClusterStateColumnInfo(ctx context.Context, db schemaDB, name string) (clusterStateColumnInfo, error) {
	var info clusterStateColumnInfo
	err := db.QueryRowContext(ctx, `SELECT character_maximum_length, is_nullable, column_default
		FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'srv_cluster_state' AND column_name = $1`, name).
		Scan(&info.characterMaximumLength, &info.isNullable, &info.defaultValue)
	if err != nil {
		return clusterStateColumnInfo{}, fmt.Errorf("inspect PostgreSQL cluster state column %q: %w", name, err)
	}
	return info, nil
}

func postgresClusterStatePrimaryKey(ctx context.Context, db schemaDB) ([]string, string, error) {
	rows, err := db.QueryContext(ctx, `SELECT kcu.column_name, tc.constraint_name
		FROM information_schema.table_constraints tc
		JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema AND tc.table_name = kcu.table_name
		WHERE tc.table_schema = current_schema() AND tc.table_name = 'srv_cluster_state' AND tc.constraint_type = 'PRIMARY KEY'
		ORDER BY kcu.ordinal_position`)
	if err != nil {
		return nil, "", fmt.Errorf("inspect PostgreSQL cluster state primary key: %w", err)
	}
	var columns []string
	constraint := ""
	for rows.Next() {
		var column string
		if err := rows.Scan(&column, &constraint); err != nil {
			_ = rows.Close()
			return nil, "", fmt.Errorf("read PostgreSQL cluster state primary key: %w", err)
		}
		columns = append(columns, column)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, "", fmt.Errorf("iterate PostgreSQL cluster state primary key: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, "", fmt.Errorf("close PostgreSQL cluster state primary key: %w", err)
	}
	return columns, constraint, nil
}

func migrateMySQLClusterState(ctx context.Context, db schemaDB) error {
	if _, err := db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS srv_cluster_state (`key` VARCHAR(255) NOT NULL, node_id VARCHAR(255) NOT NULL DEFAULT '', `value` MEDIUMTEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (`key`, node_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"); err != nil {
		return fmt.Errorf("create MySQL cluster state table: %w", err)
	}
	columns, err := mysqlClusterStateColumns(ctx, db)
	if err != nil {
		return err
	}
	if !columns["key"] && columns["name"] {
		if _, err := db.ExecContext(ctx, "ALTER TABLE srv_cluster_state RENAME COLUMN name TO `key`"); err != nil {
			return fmt.Errorf("rename MySQL cluster state key column: %w", err)
		}
	}
	if !columns["value"] && columns["state_value"] {
		if _, err := db.ExecContext(ctx, "ALTER TABLE srv_cluster_state RENAME COLUMN state_value TO `value`"); err != nil {
			return fmt.Errorf("rename MySQL cluster state value column: %w", err)
		}
	}
	if !columns["node_id"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state ADD COLUMN node_id VARCHAR(255) NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add MySQL cluster state node id: %w", err)
		}
	}
	keyLength, keyNullable, _, err := mysqlClusterStateColumnInfo(ctx, db, "key")
	if err != nil {
		return err
	}
	if !keyLength.Valid || keyLength.Int64 != 255 || keyNullable != "NO" {
		if _, err := db.ExecContext(ctx, "ALTER TABLE srv_cluster_state MODIFY COLUMN `key` VARCHAR(255) NOT NULL"); err != nil {
			return fmt.Errorf("resize MySQL cluster state key: %w", err)
		}
	}
	nodeLength, nodeNullable, nodeDefault, err := mysqlClusterStateColumnInfo(ctx, db, "node_id")
	if err != nil {
		return err
	}
	if nodeNullable == "YES" {
		if _, err := db.ExecContext(ctx, `UPDATE srv_cluster_state SET node_id = '' WHERE node_id IS NULL`); err != nil {
			return fmt.Errorf("backfill MySQL cluster state node ids: %w", err)
		}
	}
	if !nodeLength.Valid || nodeLength.Int64 != 255 || nodeNullable != "NO" || !nodeDefault.Valid || nodeDefault.String != "" {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_cluster_state MODIFY COLUMN node_id VARCHAR(255) NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("require MySQL cluster state node id: %w", err)
		}
	}
	primaryColumns, err := mysqlClusterStatePrimaryKey(ctx, db)
	if err != nil {
		return err
	}
	if len(primaryColumns) == 2 && primaryColumns[0] == "key" && primaryColumns[1] == "node_id" {
		return nil
	}
	alter := "ALTER TABLE srv_cluster_state "
	if len(primaryColumns) > 0 {
		alter += "DROP PRIMARY KEY, "
	}
	alter += "ADD PRIMARY KEY (`key`, node_id)"
	if _, err := db.ExecContext(ctx, alter); err != nil {
		return fmt.Errorf("add MySQL cluster state composite key: %w", err)
	}
	return nil
}

func mysqlClusterStateColumns(ctx context.Context, db schemaDB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'srv_cluster_state'`)
	if err != nil {
		return nil, fmt.Errorf("inspect MySQL cluster state columns: %w", err)
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read MySQL cluster state columns: %w", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate MySQL cluster state columns: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close MySQL cluster state columns: %w", err)
	}
	return columns, nil
}

func mysqlClusterStateColumnInfo(ctx context.Context, db schemaDB, name string) (sql.NullInt64, string, sql.NullString, error) {
	var length sql.NullInt64
	var nullable string
	var defaultValue sql.NullString
	err := db.QueryRowContext(ctx, `SELECT character_maximum_length, is_nullable, column_default
		FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'srv_cluster_state' AND column_name = ?`, name).
		Scan(&length, &nullable, &defaultValue)
	if err != nil {
		return sql.NullInt64{}, "", sql.NullString{}, fmt.Errorf("inspect MySQL cluster state column %q: %w", name, err)
	}
	return length, nullable, defaultValue, nil
}

func mysqlClusterStatePrimaryKey(ctx context.Context, db schemaDB) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT column_name FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'srv_cluster_state' AND index_name = 'PRIMARY' ORDER BY seq_in_index`)
	if err != nil {
		return nil, fmt.Errorf("inspect MySQL cluster state primary key: %w", err)
	}
	var columns []string
	for rows.Next() {
		var column string
		if err := rows.Scan(&column); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read MySQL cluster state primary key: %w", err)
		}
		columns = append(columns, column)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate MySQL cluster state primary key: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close MySQL cluster state primary key: %w", err)
	}
	return columns, nil
}
