package database

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	sqliteAuditCreatePrefix   = regexp.MustCompile(`(?i)^(\s*CREATE\s+TABLE\s+)(?:IF\s+NOT\s+EXISTS\s+)?audit_log\b`)
	sqliteAuditUserForeignKey = regexp.MustCompile(`(?i),\s*FOREIGN\s+KEY\s*\(\s*user_id\s*\)\s*REFERENCES\s*users\s*\(\s*id\s*\)(?:\s+ON\s+DELETE\s+\w+)?`)
	sqlitePortableCreateTable = regexp.MustCompile("(?i)^(\\s*CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?)(?:\"([^\"]+)\"|`([^`]+)`|\\[([^]]+)\\]|([A-Za-z_][A-Za-z0-9_]*))")
)

// AttachSQLiteUsersDatabase attaches the sibling users.db to the single
// SQLite connection pool so legacy unqualified SQL can resolve split tables.
func AttachSQLiteUsersDatabase(ctx context.Context, db *sql.DB, serverDSN string) error {
	attached, err := SQLiteUsersDatabaseAttached(ctx, db)
	if err != nil || attached {
		return err
	}
	usersDSN := ":memory:"
	if serverDSN != ":memory:" {
		serverPath, err := filepath.Abs(serverDSN)
		if err != nil {
			return fmt.Errorf("resolve server database path: %w", err)
		}
		usersDSN = filepath.Join(filepath.Dir(serverPath), UsersDatabase)
	}
	usersDB, err := (&SQLiteDriver{}).Connect(usersDSN)
	if err != nil {
		return fmt.Errorf("open users database: %w", err)
	}
	if err := usersDB.Close(); err != nil {
		return fmt.Errorf("close users database initializer: %w", err)
	}
	if _, err := db.ExecContext(ctx, "ATTACH DATABASE ? AS users", usersDSN); err != nil {
		return fmt.Errorf("attach users database: %w", err)
	}
	return nil
}

// SQLiteUsersDatabaseAttached reports whether the split users schema is
// available on this SQLite handle.
func SQLiteUsersDatabaseAttached(ctx context.Context, db *sql.DB) (bool, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA database_list")
	if err != nil {
		return false, fmt.Errorf("list attached SQLite databases: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sequence int
		var name, file string
		if err := rows.Scan(&sequence, &name, &file); err != nil {
			return false, fmt.Errorf("read attached SQLite database: %w", err)
		}
		if name == "users" {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("read attached SQLite databases: %w", err)
	}
	return false, nil
}

func migrateLegacySQLiteUsersTables(ctx context.Context, db *sql.DB) error {
	registrations := OwnershipRegistry()
	tables := make(map[string]struct{}, len(registrations)+len(canonicalUserTables))
	for _, registration := range registrations {
		if registration.Database == UsersDatabase {
			tables[registration.Table] = struct{}{}
		}
	}
	for table := range canonicalUserTables {
		tables[table] = struct{}{}
	}
	orderedTables := make([]string, 0, len(tables))
	for table := range tables {
		orderedTables = append(orderedTables, table)
	}
	sort.Strings(orderedTables)
	for _, table := range orderedTables {
		if err := migrateLegacySQLiteUsersTable(ctx, db, table); err != nil {
			return fmt.Errorf("migrate table %q: %w", table, err)
		}
	}
	return nil
}

func removeSQLiteAuditUserForeignKey(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA main.foreign_key_list("audit_log")`)
	if err != nil {
		return fmt.Errorf("inspect audit log foreign keys: %w", err)
	}
	needsRebuild := false
	for rows.Next() {
		var id, sequence int
		var table, from, to, onUpdate, onDelete, match string
		if err := rows.Scan(&id, &sequence, &table, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read audit log foreign key: %w", err)
		}
		needsRebuild = needsRebuild || (table == "users" && from == "user_id")
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !needsRebuild {
		return nil
	}
	var definition string
	if err := db.QueryRowContext(ctx, `SELECT sql FROM main.sqlite_master WHERE type = 'table' AND name = 'audit_log'`).Scan(&definition); err != nil {
		return fmt.Errorf("read audit log table definition: %w", err)
	}
	withoutForeignKey := sqliteAuditUserForeignKey.ReplaceAllString(definition, "")
	if withoutForeignKey == definition {
		return fmt.Errorf("audit log user foreign key cannot be safely removed from its definition")
	}
	match := sqliteAuditCreatePrefix.FindStringIndex(withoutForeignKey)
	if match == nil {
		return fmt.Errorf("audit log table definition cannot be safely rebuilt")
	}
	newDefinition := sqliteAuditCreatePrefix.ReplaceAllString(withoutForeignKey, "${1}audit_log_split")
	indexes, err := sqliteTableIndexes(ctx, db, "audit_log")
	if err != nil {
		return err
	}
	for _, object := range indexes {
		if object.kind == "trigger" {
			return fmt.Errorf("audit log has trigger %q that requires explicit migration", object.name)
		}
	}
	columns, err := sqliteTableColumns(ctx, db, "main", "audit_log")
	if err != nil {
		return err
	}
	if len(columns) == 0 {
		return fmt.Errorf("audit log has no columns")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin audit log rebuild: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, newDefinition); err != nil {
		return fmt.Errorf("create audit log without user foreign key: %w", err)
	}
	quotedColumns := quoteSQLiteIdentifiers(columns)
	if _, err := tx.ExecContext(ctx, "INSERT INTO audit_log_split ("+quotedColumns+") SELECT "+quotedColumns+" FROM audit_log"); err != nil {
		return fmt.Errorf("copy audit log rows: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "DROP TABLE audit_log"); err != nil {
		return fmt.Errorf("drop old audit log: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "ALTER TABLE audit_log_split RENAME TO audit_log"); err != nil {
		return fmt.Errorf("rename rebuilt audit log: %w", err)
	}
	for _, object := range indexes {
		if _, err := tx.ExecContext(ctx, object.sql); err != nil {
			return fmt.Errorf("recreate audit log index %q: %w", object.name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit audit log rebuild: %w", err)
	}
	return nil
}

type sqliteSchemaObject struct {
	kind string
	name string
	sql  string
}

func sqliteTableIndexes(ctx context.Context, db *sql.DB, table string) ([]sqliteSchemaObject, error) {
	rows, err := db.QueryContext(ctx, `SELECT type, name, sql FROM main.sqlite_master WHERE tbl_name = ? AND type IN ('index', 'trigger') AND sql IS NOT NULL ORDER BY type, name`, table)
	if err != nil {
		return nil, fmt.Errorf("list SQLite indexes and triggers for %q: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	var objects []sqliteSchemaObject
	for rows.Next() {
		var object sqliteSchemaObject
		if err := rows.Scan(&object.kind, &object.name, &object.sql); err != nil {
			return nil, fmt.Errorf("read SQLite index or trigger: %w", err)
		}
		objects = append(objects, object)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return objects, nil
}

func checkSQLiteForeignKeys(ctx context.Context, db *sql.DB, schema string) error {
	if schema != "main" && schema != "users" {
		return fmt.Errorf("unsupported SQLite schema %q", schema)
	}
	rows, err := db.QueryContext(ctx, "PRAGMA "+schema+".foreign_key_check")
	if err != nil {
		return fmt.Errorf("check SQLite foreign keys in %s: %w", schema, err)
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		var table string
		var rowID sql.NullInt64
		var parent string
		var foreignKeyID int
		if err := rows.Scan(&table, &rowID, &parent, &foreignKeyID); err != nil {
			return fmt.Errorf("read SQLite foreign key violation in %s: %w", schema, err)
		}
		return fmt.Errorf("SQLite foreign key violation in %s.%s row %v referencing %s", schema, table, rowID, parent)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read SQLite foreign key check in %s: %w", schema, err)
	}
	return nil
}

func migrateLegacySQLiteUsersTable(ctx context.Context, db *sql.DB, table string) error {
	var createSQL sql.NullString
	err := db.QueryRowContext(ctx, `SELECT sql FROM main.sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&createSQL)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read legacy table definition: %w", err)
	}
	if !createSQL.Valid {
		return fmt.Errorf("legacy table has no portable CREATE statement")
	}
	tableExists, err := sqliteObjectExists(ctx, db, "users", "table", table)
	if err != nil {
		return err
	}
	if !tableExists {
		qualified, ok := qualifySQLiteCreateTable(createSQL.String, table)
		if !ok {
			return fmt.Errorf("legacy table definition cannot be safely qualified")
		}
		if _, err := db.ExecContext(ctx, qualified); err != nil {
			return fmt.Errorf("create split table: %w", err)
		}
	}
	columns, err := sqliteTableColumns(ctx, db, "main", table)
	if err != nil {
		return err
	}
	if len(columns) == 0 {
		return fmt.Errorf("legacy table has no columns")
	}
	quotedColumns := quoteSQLiteIdentifiers(columns)
	quotedTable := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
	copySQL := "INSERT OR IGNORE INTO users." + quotedTable + " (" + quotedColumns + ") SELECT " + quotedColumns + " FROM main." + quotedTable
	if _, err := db.ExecContext(ctx, copySQL); err != nil {
		return fmt.Errorf("copy legacy table rows: %w", err)
	}
	if err := migrateLegacySQLiteIndexes(ctx, db, table); err != nil {
		return err
	}
	for _, pair := range [][2]string{{"main", "users"}, {"users", "main"}} {
		different, err := sqliteRowsDiffer(ctx, db, pair[0], pair[1], table, columns)
		if err != nil {
			return err
		}
		if different {
			return fmt.Errorf("source and destination rows differ after copy")
		}
	}
	if _, err := db.ExecContext(ctx, "DROP TABLE main."+quotedTable); err != nil {
		return fmt.Errorf("remove verified legacy table: %w", err)
	}
	return nil
}

func qualifySQLiteCreateTable(statement, expectedTable string) (string, bool) {
	match := sqlitePortableCreateTable.FindStringSubmatchIndex(statement)
	if match == nil {
		return "", false
	}
	name, end := "", 0
	for group := 2; group <= 5; group++ {
		if match[group*2] >= 0 {
			name = statement[match[group*2]:match[group*2+1]]
			end = match[1]
			break
		}
	}
	if !strings.EqualFold(name, expectedTable) {
		return "", false
	}
	return statement[:match[3]] + `users."` + expectedTable + `"` + statement[end:], true
}

func migrateLegacySQLiteIndexes(ctx context.Context, db *sql.DB, table string) error {
	rows, err := db.QueryContext(ctx, `SELECT type, name, sql FROM main.sqlite_master WHERE tbl_name = ? AND type IN ('index', 'trigger') AND sql IS NOT NULL ORDER BY type, name`, table)
	if err != nil {
		return fmt.Errorf("list legacy indexes and triggers: %w", err)
	}
	type schemaObject struct {
		kind string
		name string
		sql  string
	}
	var objects []schemaObject
	for rows.Next() {
		var object schemaObject
		if err := rows.Scan(&object.kind, &object.name, &object.sql); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read legacy index or trigger: %w", err)
		}
		objects = append(objects, object)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, object := range objects {
		if object.kind == "trigger" {
			return fmt.Errorf("legacy table has trigger %q that requires explicit migration", object.name)
		}
		if exists, err := sqliteObjectExists(ctx, db, "users", "index", object.name); err != nil {
			return err
		} else if exists {
			continue
		}
		match := sqliteCreateIndexPrefix.FindStringSubmatchIndex(object.sql)
		if match == nil || object.sql[match[8]:match[9]] != table {
			return fmt.Errorf("legacy index %q cannot be safely qualified", object.name)
		}
		qualified := object.sql[:match[4]] + `users."` + object.name + `"` + object.sql[match[5]:]
		if _, err := db.ExecContext(ctx, qualified); err != nil {
			return fmt.Errorf("copy legacy index %q: %w", object.name, err)
		}
	}
	return nil
}

func sqliteObjectExists(ctx context.Context, db *sql.DB, schema, kind, name string) (bool, error) {
	if schema != "main" && schema != "users" {
		return false, fmt.Errorf("unsupported SQLite schema %q", schema)
	}
	var exists bool
	query := `SELECT EXISTS (SELECT 1 FROM ` + schema + `.sqlite_master WHERE type = ? AND name = ?)`
	if err := db.QueryRowContext(ctx, query, kind, name).Scan(&exists); err != nil {
		return false, fmt.Errorf("check SQLite %s %q in %s: %w", kind, name, schema, err)
	}
	return exists, nil
}

func sqliteTableColumns(ctx context.Context, db *sql.DB, schema, table string) ([]string, error) {
	if schema != "main" && schema != "users" {
		return nil, fmt.Errorf("unsupported SQLite schema %q", schema)
	}
	quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
	rows, err := db.QueryContext(ctx, "PRAGMA "+schema+".table_info("+quoted+")")
	if err != nil {
		return nil, fmt.Errorf("inspect SQLite table %q: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, fmt.Errorf("read SQLite table column: %w", err)
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read SQLite table columns: %w", err)
	}
	return columns, nil
}

func sqliteRowsDiffer(ctx context.Context, db *sql.DB, left, right, table string, columns []string) (bool, error) {
	if left != "main" && left != "users" || right != "main" && right != "users" {
		return false, fmt.Errorf("unsupported SQLite schema comparison")
	}
	quotedTable := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
	var leftCount, rightCount int64
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+left+"."+quotedTable).Scan(&leftCount); err != nil {
		return false, fmt.Errorf("count SQLite table %q in %s: %w", table, left, err)
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+right+"."+quotedTable).Scan(&rightCount); err != nil {
		return false, fmt.Errorf("count SQLite table %q in %s: %w", table, right, err)
	}
	if leftCount != rightCount {
		return true, nil
	}
	query := "SELECT EXISTS (SELECT " + quoteSQLiteIdentifiers(columns) + " FROM " + left + "." + quotedTable + " EXCEPT SELECT " + quoteSQLiteIdentifiers(columns) + " FROM " + right + "." + quotedTable + ")"
	var different bool
	if err := db.QueryRowContext(ctx, query).Scan(&different); err != nil {
		return false, fmt.Errorf("compare SQLite table %q rows: %w", table, err)
	}
	return different, nil
}

func quoteSQLiteIdentifiers(values []string) string {
	quoted := make([]string, 0, len(values))
	for _, value := range values {
		quoted = append(quoted, `"`+strings.ReplaceAll(value, `"`, `""`)+`"`)
	}
	return strings.Join(quoted, ", ")
}
