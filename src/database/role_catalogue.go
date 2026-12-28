package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
)

type roleSchemaDB interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

// ensureRoleCatalogueSchema installs the shared regular-user role catalogue
// before accounts are migrated to role_id.
func ensureRoleCatalogueSchema(ctx context.Context, db roleSchemaDB, dialect string) error {
	statement := `CREATE TABLE IF NOT EXISTS server_roles (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name VARCHAR(64) NOT NULL UNIQUE,
		permissions_json TEXT NOT NULL,
		builtin BOOLEAN NOT NULL DEFAULT FALSE,
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`
	switch dialect {
	case "sqlite":
		attached, err := SQLiteUsersDatabaseAttached(ctx, db.(*sql.DB))
		if err != nil {
			return fmt.Errorf("inspect users database for role catalogue: %w", err)
		}
		if attached {
			statement = `CREATE TABLE IF NOT EXISTS users.server_roles (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				name VARCHAR(64) NOT NULL UNIQUE,
				permissions_json TEXT NOT NULL,
				builtin INTEGER NOT NULL DEFAULT 0,
				created_at INTEGER NOT NULL DEFAULT 0,
				updated_at INTEGER NOT NULL DEFAULT 0
			)`
		}
	default:
		var err error
		statement, err = resolveRemoteTableReferences(dialect, statement)
		if err != nil {
			return fmt.Errorf("resolve role catalogue table: %w", err)
		}
		switch dialect {
		case "postgres", "postgresql":
			statement = replaceRoleAutoID(statement, "SERIAL")
		case "mysql", "mariadb":
			statement = replaceRoleAutoID(statement, "INT AUTO_INCREMENT")
		case "mssql", "sqlserver":
			statement = replaceRoleAutoID(statement, "INT IDENTITY(1,1)")
			statement = replaceRoleBoolean(statement, "BIT")
			statement = stringsReplace(statement, "DEFAULT FALSE", "DEFAULT 0")
			statement = strings.Replace(statement, "CREATE TABLE IF NOT EXISTS dbo.usr_server_roles", "IF OBJECT_ID(N'dbo.usr_server_roles', N'U') IS NULL CREATE TABLE dbo.usr_server_roles", 1)
		}
	}
	var createErr error
	if dialect == "sqlite" || dialect == "mssql" || dialect == "sqlserver" {
		_, createErr = db.ExecContext(ctx, statement)
	} else {
		_, createErr = execRemoteSchema(ctx, db, dialect, statement)
	}
	if createErr != nil {
		return fmt.Errorf("create role catalogue table: %w", createErr)
	}
	if err := seedBuiltinRoles(ctx, db, dialect); err != nil {
		return err
	}
	return ensureUserRoleIDSchema(ctx, db, dialect)
}

func ensureUserRoleIDSchema(ctx context.Context, db roleSchemaDB, dialect string) error {
	columnExists := false
	switch dialect {
	case "sqlite":
		tableSchema := "main"
		attached, err := SQLiteUsersDatabaseAttached(ctx, db.(*sql.DB))
		if err != nil {
			return err
		}
		if attached {
			tableSchema = "users"
		}
		rows, err := db.QueryContext(ctx, `PRAGMA `+tableSchema+`.table_info(users)`)
		if err != nil {
			return fmt.Errorf("inspect regular-user role column: %w", err)
		}
		for rows.Next() {
			var index, notNull, primary int
			var name, kind string
			var defaultValue any
			if err := rows.Scan(&index, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
				_ = rows.Close()
				return err
			}
			columnExists = columnExists || name == "role_id"
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
	case "mssql", "sqlserver":
		var length sql.NullInt64
		if err := db.QueryRowContext(ctx, `SELECT COL_LENGTH('dbo.usr_users', 'role_id')`).Scan(&length); err != nil {
			return fmt.Errorf("inspect regular-user role column: %w", err)
		}
		columnExists = length.Valid
	default:
		table := "usr_users"
		var count int
		query := `SELECT COUNT(*) FROM information_schema.columns WHERE table_name = ? AND column_name = 'role_id'`
		switch dialect {
		case "postgres", "postgresql":
			query = `SELECT COUNT(*) FROM information_schema.columns WHERE table_name = $1 AND column_name = 'role_id'`
		}
		if err := db.QueryRowContext(ctx, query, table).Scan(&count); err != nil {
			return fmt.Errorf("inspect regular-user role column: %w", err)
		}
		columnExists = count > 0
	}
	if !columnExists {
		statement := `ALTER TABLE users ADD COLUMN role_id INTEGER REFERENCES server_roles(id)`
		switch dialect {
		case "mysql", "mariadb":
			statement = `ALTER TABLE users ADD COLUMN role_id INT NULL, ADD CONSTRAINT fk_users_role_id FOREIGN KEY (role_id) REFERENCES server_roles(id)`
		case "mssql", "sqlserver":
			statement = `ALTER TABLE dbo.usr_users ADD role_id INT NULL CONSTRAINT fk_users_role_id REFERENCES dbo.usr_server_roles(id)`
		}
		var err error
		if dialect == "sqlite" {
			if attached, _ := SQLiteUsersDatabaseAttached(ctx, db.(*sql.DB)); attached {
				statement = `ALTER TABLE users.users ADD COLUMN role_id INTEGER REFERENCES server_roles(id)`
			}
			_, err = db.ExecContext(ctx, statement)
		} else {
			_, err = execRemoteSchema(ctx, db, dialect, statement)
		}
		if err != nil {
			return fmt.Errorf("add regular-user role reference: %w", err)
		}
	}
	var unresolved int
	query := `SELECT COUNT(*) FROM users AS u LEFT JOIN server_roles AS r ON r.name = u.role WHERE u.role_id IS NULL AND r.id IS NULL`
	if dialect == "sqlite" {
		if attached, _ := SQLiteUsersDatabaseAttached(ctx, db.(*sql.DB)); attached {
			query = `SELECT COUNT(*) FROM users.users AS u LEFT JOIN users.server_roles AS r ON r.name = u.role WHERE u.role_id IS NULL AND r.id IS NULL`
		}
	}
	if dialect == "mssql" || dialect == "sqlserver" {
		query = `SELECT COUNT(*) FROM dbo.usr_users AS u LEFT JOIN dbo.usr_server_roles AS r ON r.name = u.role WHERE u.role_id IS NULL AND r.id IS NULL`
	}
	if err := queryRoleSchema(ctx, db, dialect, query).Scan(&unresolved); err != nil {
		return fmt.Errorf("check legacy role mappings: %w", err)
	}
	if unresolved != 0 {
		return fmt.Errorf("cannot migrate %d regular-user accounts with undefined legacy roles", unresolved)
	}
	update := `UPDATE users AS u SET role_id = (SELECT id FROM server_roles WHERE name = u.role) WHERE u.role_id IS NULL`
	if dialect == "sqlite" {
		if attached, _ := SQLiteUsersDatabaseAttached(ctx, db.(*sql.DB)); attached {
			update = `UPDATE users.users AS u SET role_id = (SELECT id FROM users.server_roles WHERE name = u.role) WHERE u.role_id IS NULL`
		}
	}
	if dialect == "mssql" || dialect == "sqlserver" {
		update = `UPDATE u SET role_id = r.id FROM dbo.usr_users u JOIN dbo.usr_server_roles r ON r.name = u.role WHERE u.role_id IS NULL`
	}
	if dialect == "sqlite" {
		if _, err := db.ExecContext(ctx, update); err != nil {
			return fmt.Errorf("backfill regular-user role references: %w", err)
		}
		if err := rebuildSQLiteRoleReference(ctx, db.(*sql.DB)); err != nil {
			return fmt.Errorf("require SQLite regular-user role reference: %w", err)
		}
	} else if _, err := execRemoteSchema(ctx, db, dialect, update); err != nil {
		return fmt.Errorf("backfill regular-user role references: %w", err)
	}
	switch dialect {
	case "postgres", "postgresql":
		if _, err := execRemoteSchema(ctx, db, dialect, `ALTER TABLE users ALTER COLUMN role_id SET NOT NULL`); err != nil {
			return fmt.Errorf("require regular-user role reference: %w", err)
		}
	case "mysql", "mariadb":
		if _, err := execRemoteSchema(ctx, db, dialect, `ALTER TABLE users MODIFY role_id INT NOT NULL`); err != nil {
			return fmt.Errorf("require regular-user role reference: %w", err)
		}
	case "mssql", "sqlserver":
		if _, err := execRemoteSchema(ctx, db, dialect, `ALTER TABLE dbo.usr_users ALTER COLUMN role_id INT NOT NULL`); err != nil {
			return fmt.Errorf("require regular-user role reference: %w", err)
		}
	}
	return nil
}

var roleIDDefinitionPattern = regexp.MustCompile(`(?i)(\brole_id\s+INTEGER\s+)(REFERENCES\s+server_roles\s*\(\s*id\s*\))`)
var roleSQLiteCreatePrefix = regexp.MustCompile(`(?is)^(\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?)("users"|users)(.*)$`)
var roleSQLiteIndexPrefix = regexp.MustCompile(`(?is)^(\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?)(?:"[^"]+"|[^\s]+)(\s+ON\s+)(?:"users"|users)(.*)$`)
var roleSQLiteTriggerPrefix = regexp.MustCompile(`(?is)^(\s*CREATE\s+TRIGGER\s+(?:IF\s+NOT\s+EXISTS\s+)?)(?:"[^"]+"|[^\s]+)(.*?\bON\s+)(?:"users"|users)(.*)$`)

func rebuildSQLiteRoleReference(ctx context.Context, db *sql.DB) error {
	attached, err := SQLiteUsersDatabaseAttached(ctx, db)
	if err != nil {
		return err
	}
	schema := "main"
	if attached {
		schema = "users"
	}
	var notNull int
	rows, err := db.QueryContext(ctx, `PRAGMA `+schema+`.table_info(users)`)
	if err != nil {
		return fmt.Errorf("inspect SQLite users role constraint: %w", err)
	}
	roleColumn := false
	for rows.Next() {
		var index, columnNotNull, primary int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&index, &name, &kind, &columnNotNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "role_id" {
			roleColumn = true
			notNull = columnNotNull
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !roleColumn {
		return fmt.Errorf("users.role_id is absent")
	}
	if notNull == 1 {
		return nil
	}
	var tableSQL string
	master := schema + `.sqlite_master`
	if err := db.QueryRowContext(ctx, `SELECT sql FROM `+master+` WHERE type = 'table' AND name = 'users'`).Scan(&tableSQL); err != nil {
		return fmt.Errorf("read users table definition: %w", err)
	}
	newDefinition, err := tightenSQLiteRoleDefinition(tableSQL)
	if err != nil {
		return err
	}
	var rowCount int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+schema+`.users`).Scan(&rowCount); err != nil {
		return fmt.Errorf("count users before rebuild: %w", err)
	}
	snapshot, err := snapshotSQLiteUsersDatabase(ctx, db, schema, rowCount)
	if err != nil {
		return err
	}
	_ = snapshot
	indexRows, err := db.QueryContext(ctx, `SELECT type, name, sql FROM `+master+` WHERE type IN ('index', 'trigger') AND tbl_name = 'users' AND sql IS NOT NULL ORDER BY type, name`)
	if err != nil {
		return fmt.Errorf("read users indexes and triggers: %w", err)
	}
	type sqliteRoleObject struct{ kind, name, definition string }
	var definitions []sqliteRoleObject
	for indexRows.Next() {
		var object sqliteRoleObject
		if err := indexRows.Scan(&object.kind, &object.name, &object.definition); err != nil {
			_ = indexRows.Close()
			return err
		}
		definitions = append(definitions, object)
	}
	if err := indexRows.Err(); err != nil {
		_ = indexRows.Close()
		return err
	}
	if err := indexRows.Close(); err != nil {
		return err
	}
	columns, err := roleSQLiteTableColumns(ctx, db, schema)
	if err != nil {
		return err
	}
	insertColumns := make([]string, 0, len(columns))
	selectColumns := make([]string, 0, len(columns))
	for _, column := range columns {
		insertColumns = append(insertColumns, quoteSQLiteIdentifier(column))
		selectColumns = append(selectColumns, `u.`+quoteSQLiteIdentifier(column))
	}
	qualifiedSchema := schema + "."
	createParts := roleSQLiteCreatePrefix.FindStringSubmatch(newDefinition)
	if createParts == nil {
		return fmt.Errorf("rebuilt users table definition has no safe CREATE TABLE prefix")
	}
	createDefinition := createParts[1] + qualifiedSchema + `"users_role_id_migration"` + createParts[3]
	insert := `INSERT INTO ` + qualifiedSchema + `"users_role_id_migration" (` + strings.Join(insertColumns, ",") + `) SELECT ` + strings.Join(selectColumns, ",") + ` FROM ` + qualifiedSchema + `users AS u`
	var foreignKeys int
	if err := db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil {
		return fmt.Errorf("inspect SQLite foreign-key enforcement: %w", err)
	}
	if foreignKeys == 1 {
		if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
			return fmt.Errorf("disable SQLite foreign keys for role migration: %w", err)
		}
	}
	defer func() {
		if foreignKeys == 1 {
			_, _ = db.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`)
		}
	}()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.ExecContext(ctx, createDefinition); err != nil {
		return fmt.Errorf("create rebuilt users table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, insert); err != nil {
		return fmt.Errorf("copy users into rebuilt table: %w", err)
	}
	var copied int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+qualifiedSchema+`"users_role_id_migration"`).Scan(&copied); err != nil || copied != rowCount {
		if err != nil {
			return fmt.Errorf("verify rebuilt users row count: %w", err)
		}
		return fmt.Errorf("rebuilt users row count %d differs from source %d", copied, rowCount)
	}
	checkRows, err := tx.QueryContext(ctx, `PRAGMA `+schema+`.foreign_key_check(users_role_id_migration)`)
	if err != nil {
		return fmt.Errorf("validate rebuilt users foreign keys: %w", err)
	}
	if checkRows.Next() {
		_ = checkRows.Close()
		return fmt.Errorf("rebuilt users table has foreign-key violations")
	}
	if err := checkRows.Err(); err != nil {
		_ = checkRows.Close()
		return err
	}
	if err := checkRows.Close(); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE `+qualifiedSchema+`users`); err != nil {
		return fmt.Errorf("replace old users table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE `+qualifiedSchema+`"users_role_id_migration" RENAME TO users`); err != nil {
		return fmt.Errorf("activate rebuilt users table: %w", err)
	}
	for _, object := range definitions {
		definition := object.definition
		if schema == "users" {
			var parts []string
			switch object.kind {
			case "index":
				parts = roleSQLiteIndexPrefix.FindStringSubmatch(definition)
				if len(parts) != 4 {
					return fmt.Errorf("users index %q cannot be safely schema-qualified", object.name)
				}
				definition = parts[1] + `users."` + object.name + `"` + parts[2] + "users" + parts[3]
			case "trigger":
				parts = roleSQLiteTriggerPrefix.FindStringSubmatch(definition)
				if len(parts) != 4 {
					return fmt.Errorf("users trigger %q cannot be safely schema-qualified", object.name)
				}
				definition = parts[1] + `users."` + object.name + `"` + parts[2] + "users" + parts[3]
			}
		}
		if _, err := tx.ExecContext(ctx, definition); err != nil {
			return fmt.Errorf("restore users index or trigger %q: %w", object.name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit users role reference rebuild: %w", err)
	}
	committed = true
	return nil
}

func tightenSQLiteRoleDefinition(definition string) (string, error) {
	updated := roleIDDefinitionPattern.ReplaceAllString(definition, `${1}NOT NULL ${2}`)
	if updated == definition {
		return "", fmt.Errorf("users table role_id definition cannot be safely tightened")
	}
	return updated, nil
}

func roleSQLiteTableColumns(ctx context.Context, db *sql.DB, schema string) (result []string, err error) {
	rows, err := db.QueryContext(ctx, `PRAGMA `+schema+`.table_info(users)`)
	if err != nil {
		return nil, fmt.Errorf("inspect SQLite users columns: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	var columns []string
	for rows.Next() {
		var index, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&index, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

func snapshotSQLiteUsersDatabase(ctx context.Context, db *sql.DB, schema string, sourceRows int64) (filename string, err error) {
	directory := filepath.Join(paths.BackupDir(), "premigration")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", fmt.Errorf("create pre-migration snapshot directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return "", fmt.Errorf("secure pre-migration snapshot directory: %w", err)
	}
	filename = filepath.Join(directory, "users.db."+time.Now().UTC().Format("20060102T150405.000000000Z")+".db")
	if _, err := os.Stat(filename); err == nil {
		return "", fmt.Errorf("pre-migration snapshot already exists")
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect pre-migration snapshot path: %w", err)
	}
	quotedPath := strings.ReplaceAll(filename, "'", "''")
	if _, err := db.ExecContext(ctx, `VACUUM `+schema+` INTO '`+quotedPath+`'`); err != nil {
		return "", fmt.Errorf("create pre-migration snapshot: %w", err)
	}
	if err := os.Chmod(filename, 0600); err != nil {
		return "", fmt.Errorf("secure pre-migration snapshot: %w", err)
	}
	snapshot, err := sql.Open("sqlite", filename)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, snapshot.Close()) }()
	var integrity string
	if err := snapshot.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		if err != nil {
			return "", fmt.Errorf("verify pre-migration snapshot integrity: %w", err)
		}
		return "", fmt.Errorf("pre-migration snapshot integrity check returned %q", integrity)
	}
	var snapshotRows int64
	if err := snapshot.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&snapshotRows); err != nil {
		return "", fmt.Errorf("verify pre-migration snapshot row count: %w", err)
	}
	if snapshotRows != sourceRows {
		return "", fmt.Errorf("pre-migration snapshot row count %d differs from source %d", snapshotRows, sourceRows)
	}
	return filename, nil
}

func quoteSQLiteIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}

type roleRowScanner interface{ Scan(...any) error }

func queryRoleSchema(ctx context.Context, db roleSchemaDB, dialect, query string) roleRowScanner {
	if dialect == "sqlite" || dialect == "mssql" || dialect == "sqlserver" {
		return db.QueryRowContext(ctx, query)
	}
	resolved, err := resolveRemoteSchemaStatement(dialect, query, nil)
	if err != nil {
		return roleErrorRow{err: err}
	}
	return db.QueryRowContext(ctx, resolved)
}

type roleErrorRow struct{ err error }

func (row roleErrorRow) Scan(...any) error { return row.err }

func replaceRoleAutoID(statement, sqlType string) string {
	statement = stringsReplace(statement, "id INTEGER PRIMARY KEY AUTOINCREMENT", "id "+sqlType+" PRIMARY KEY")
	return stringsReplace(statement, "id INTEGER PRIMARY KEY", "id "+sqlType+" PRIMARY KEY")
}

func replaceRoleBoolean(statement, sqlType string) string {
	return stringsReplace(statement, "BOOLEAN", sqlType)
}

func seedBuiltinRoles(ctx context.Context, db roleSchemaDB, dialect string) error {
	insert := `INSERT INTO server_roles (id, name, permissions_json, builtin, created_at, updated_at)
		VALUES (?, ?, ?, ?, 0, 0)`
	switch dialect {
	case "postgres", "postgresql":
		insert = `INSERT INTO server_roles (id, name, permissions_json, builtin, created_at, updated_at)
			VALUES ($1, $2, $3, $4, 0, 0) ON CONFLICT (name) DO NOTHING`
	case "mysql", "mariadb":
		insert = `INSERT IGNORE INTO server_roles (id, name, permissions_json, builtin, created_at, updated_at)
			VALUES (?, ?, ?, ?, 0, 0)`
	case "mssql", "sqlserver":
		insert = `IF NOT EXISTS (SELECT 1 FROM dbo.usr_server_roles WHERE name = @p2)
			INSERT INTO dbo.usr_server_roles (id, name, permissions_json, builtin, created_at, updated_at)
			VALUES (@p1, @p2, @p3, @p4, 0, 0)`
	}
	if dialect == "mssql" || dialect == "sqlserver" {
		if _, err := db.ExecContext(ctx, `SET IDENTITY_INSERT dbo.usr_server_roles ON`); err != nil {
			return fmt.Errorf("enable role seed identities: %w", err)
		}
		defer func() { _, _ = db.ExecContext(context.Background(), `SET IDENTITY_INSERT dbo.usr_server_roles OFF`) }()
	}
	for _, role := range []struct {
		id          int
		name        string
		permissions string
	}{
		{1, "admin", `["read","write","delete","moderate"]`},
		{2, "moderator", `["read","write","moderate"]`},
		{3, "user", `["read"]`},
	} {
		if dialect == "sqlite" {
			attached, err := SQLiteUsersDatabaseAttached(ctx, db.(*sql.DB))
			if err != nil {
				return fmt.Errorf("inspect users database while seeding roles: %w", err)
			}
			if attached {
				insert = `INSERT OR IGNORE INTO users.server_roles (id, name, permissions_json, builtin, created_at, updated_at) VALUES (?, ?, ?, 1, 0, 0)`
			} else {
				insert = `INSERT OR IGNORE INTO server_roles (id, name, permissions_json, builtin, created_at, updated_at) VALUES (?, ?, ?, 1, 0, 0)`
			}
		}
		var err error
		if dialect == "sqlite" {
			_, err = db.ExecContext(ctx, insert, role.id, role.name, role.permissions)
		} else {
			_, err = execRemoteSchema(ctx, db, dialect, insert, role.id, role.name, role.permissions, true)
		}
		if err != nil {
			return fmt.Errorf("seed built-in role %q: %w", role.name, err)
		}
	}
	if dialect == "postgres" || dialect == "postgresql" {
		var sequence int64
		if err := db.QueryRowContext(ctx, `SELECT setval(pg_get_serial_sequence('usr_server_roles', 'id'), GREATEST((SELECT MAX(id) FROM usr_server_roles), 1), true)`).Scan(&sequence); err != nil {
			return fmt.Errorf("advance built-in role ID sequence: %w", err)
		}
	}
	return nil
}

func stringsReplace(value, old, new string) string {
	return strings.ReplaceAll(value, old, new)
}
