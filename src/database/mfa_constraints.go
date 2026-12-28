package database

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

type mfaUniqueIndex struct {
	name       string
	columns    []string
	primary    bool
	constraint bool
}

type mfaConstraintTarget struct {
	table      string
	primary    []string
	unique     [][]string
	legacyKeys [][]string
}

func normalizeRemoteMFAConstraints(ctx context.Context, db schemaDB, dialect string) error {
	if dialect == "sqlite" {
		return nil
	}
	targets := []mfaConstraintTarget{
		{table: "usr_totp_secrets", primary: []string{"id"}, unique: [][]string{{"user_type", "user_id"}}, legacyKeys: [][]string{{"user_id"}}},
		{table: "usr_webauthn_users", primary: []string{"user_type", "user_id", "rp_id"}, unique: [][]string{{"rp_id", "user_handle"}}, legacyKeys: [][]string{{"user_id", "rp_id"}, {"rp_id", "user_id"}}},
	}
	for _, target := range targets {
		columns, exists, err := mfaTableColumns(ctx, db, dialect, target.table)
		if err != nil {
			return fmt.Errorf("inspect %s account-kind constraints: %w", target.table, err)
		}
		if !exists || !columns["user_type"] {
			continue
		}
		if err := normalizeMFAConstraintTarget(ctx, db, dialect, target); err != nil {
			return err
		}
	}
	return nil
}

func normalizeMFAConstraintTarget(ctx context.Context, db schemaDB, dialect string, target mfaConstraintTarget) error {
	indexes, err := readMFAUniqueIndexes(ctx, db, dialect, target.table)
	if err != nil {
		return fmt.Errorf("inspect unique keys on %s: %w", target.table, err)
	}
	var drop []mfaUniqueIndex
	primaryOK := false
	uniqueOK := make(map[string]bool)
	for _, index := range indexes {
		if index.primary && sameMFAColumns(index.columns, target.primary) {
			primaryOK = true
		}
		for _, key := range target.unique {
			if sameMFAColumns(index.columns, key) {
				uniqueOK[strings.Join(key, ",")] = true
			}
		}
		for _, key := range target.legacyKeys {
			if sameMFAColumns(index.columns, key) && !sameMFAColumns(index.columns, target.primary) {
				drop = append(drop, index)
			}
		}
		if index.primary && !sameMFAColumns(index.columns, target.primary) {
			drop = append(drop, index)
		}
	}
	if dialect == "mysql" || dialect == "mariadb" {
		if target.table == "usr_totp_secrets" {
			if _, err := db.ExecContext(ctx, `UPDATE usr_totp_secrets SET id = user_id WHERE id IS NULL`); err != nil {
				return fmt.Errorf("populate canonical TOTP IDs before constraint normalization: %w", err)
			}
		}
		return normalizeMySQLMFAKeys(ctx, db, target, drop, primaryOK, uniqueOK)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s constraint normalization: %w", target.table, err)
	}
	defer func() { _ = tx.Rollback() }()
	if target.table == "usr_totp_secrets" && dialect != "mssql" && dialect != "sqlserver" {
		if _, err := tx.ExecContext(ctx, `UPDATE usr_totp_secrets SET id = user_id WHERE id IS NULL`); err != nil {
			return fmt.Errorf("populate canonical TOTP IDs before constraint normalization: %w", err)
		}
	}
	for _, index := range dedupeMFAIndexes(drop) {
		statement, err := dropMFAIndexStatement(dialect, target.table, index)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("remove legacy account-only key %s from %s: %w", index.name, target.table, err)
		}
	}
	if !primaryOK {
		if _, err := tx.ExecContext(ctx, addMFAPrimaryStatement(dialect, target.table, target.primary)); err != nil {
			return fmt.Errorf("add canonical primary key to %s: %w", target.table, err)
		}
	}
	for _, key := range target.unique {
		if uniqueOK[strings.Join(key, ",")] {
			continue
		}
		if _, err := tx.ExecContext(ctx, addMFAUniqueStatement(dialect, target.table, key)); err != nil {
			return fmt.Errorf("add account-kind unique key to %s: %w", target.table, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s constraint normalization: %w", target.table, err)
	}
	return nil
}

func readMFAUniqueIndexes(ctx context.Context, db schemaDB, dialect, table string) ([]mfaUniqueIndex, error) {
	var rows *sql.Rows
	var err error
	switch dialect {
	case "postgres", "postgresql":
		rows, err = db.QueryContext(ctx, `SELECT i.relname, a.attname, (con.contype = 'p'), (con.contype IS NOT NULL), u.ord
			FROM pg_class t JOIN pg_index ix ON ix.indrelid = t.oid JOIN pg_class i ON i.oid = ix.indexrelid
			JOIN LATERAL unnest(ix.indkey) WITH ORDINALITY AS u(attnum, ord) ON true
			JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = u.attnum
			LEFT JOIN pg_constraint con ON con.conindid = i.oid
			WHERE t.relname = $1 AND ix.indisunique ORDER BY i.relname, u.ord`, table)
	case "mysql", "mariadb":
		rows, err = db.QueryContext(ctx, `SELECT INDEX_NAME, COLUMN_NAME, NON_UNIQUE, SEQ_IN_INDEX
			FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? ORDER BY INDEX_NAME, SEQ_IN_INDEX`, table)
	case "mssql", "sqlserver":
		rows, err = db.QueryContext(ctx, `SELECT i.name, c.name, i.is_primary_key, i.is_unique_constraint, ic.key_ordinal
			FROM sys.indexes i JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id
			JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
			WHERE i.object_id = OBJECT_ID(N'dbo.' + @p1) AND i.is_unique = 1 AND ic.is_included_column = 0
			ORDER BY i.name, ic.key_ordinal`, table)
	default:
		return nil, fmt.Errorf("unsupported constraint dialect %q", dialect)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	byName := make(map[string]*mfaUniqueIndex)
	for rows.Next() {
		var name, column string
		var flagA, flagB, ordinal int
		switch dialect {
		case "mysql", "mariadb":
			if err := rows.Scan(&name, &column, &flagA, &ordinal); err != nil {
				return nil, err
			}
			if flagA != 0 {
				continue
			}
		default:
			var primaryValue, constraintValue any
			if err := rows.Scan(&name, &column, &primaryValue, &constraintValue, &ordinal); err != nil {
				return nil, err
			}
			flagA = mfaFlagValue(primaryValue)
			flagB = mfaFlagValue(constraintValue)
		}
		index := byName[name]
		if index == nil {
			index = &mfaUniqueIndex{name: name}
			byName[name] = index
		}
		index.columns = append(index.columns, column)
		switch dialect {
		case "mysql", "mariadb":
			index.primary = name == "PRIMARY"
		default:
			index.primary = flagA != 0
			index.constraint = flagB != 0
		}
		_ = ordinal
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	indexes := make([]mfaUniqueIndex, 0, len(byName))
	for _, index := range byName {
		indexes = append(indexes, *index)
	}
	sort.Slice(indexes, func(i, j int) bool { return indexes[i].name < indexes[j].name })
	return indexes, nil
}

func mfaFlagValue(value any) int {
	switch typed := value.(type) {
	case bool:
		if typed {
			return 1
		}
	case int:
		return typed
	case int32:
		return int(typed)
	case int64:
		return int(typed)
	}
	return 0
}

func normalizeMySQLMFAKeys(ctx context.Context, db schemaDB, target mfaConstraintTarget, drop []mfaUniqueIndex, primaryOK bool, uniqueOK map[string]bool) error {
	clauses := make([]string, 0, len(drop)+1+len(target.unique))
	for _, index := range dedupeMFAIndexes(drop) {
		if index.primary {
			clauses = append(clauses, "DROP PRIMARY KEY")
		} else {
			clauses = append(clauses, "DROP INDEX `"+strings.ReplaceAll(index.name, "`", "``")+"`")
		}
	}
	if !primaryOK {
		clauses = append(clauses, "ADD PRIMARY KEY ("+mfaColumnList(target.primary)+")")
	}
	for _, key := range target.unique {
		if !uniqueOK[strings.Join(key, ",")] {
			clauses = append(clauses, "ADD UNIQUE ("+mfaColumnList(key)+")")
		}
	}
	if len(clauses) == 0 {
		return nil
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE "+target.table+" "+strings.Join(clauses, ", ")); err != nil {
		return fmt.Errorf("atomically normalize %s account-kind keys: %w", target.table, err)
	}
	return nil
}

func dropMFAIndexStatement(dialect, table string, index mfaUniqueIndex) (string, error) {
	if index.name == "" || strings.ContainsAny(index.name, "[]`\";") {
		return "", fmt.Errorf("unsafe discovered index name %q", index.name)
	}
	switch dialect {
	case "postgres", "postgresql":
		if index.primary || index.constraint {
			return `ALTER TABLE ` + table + ` DROP CONSTRAINT "` + index.name + `"`, nil
		}
		return `DROP INDEX "` + index.name + `"`, nil
	case "mssql", "sqlserver":
		name := strings.ReplaceAll(index.name, "]", "]]")
		if index.primary || index.constraint {
			return "ALTER TABLE dbo." + table + " DROP CONSTRAINT [" + name + "]", nil
		}
		return "DROP INDEX [" + name + "] ON dbo." + table, nil
	default:
		return "", fmt.Errorf("unsupported constraint dialect %q", dialect)
	}
}

func addMFAPrimaryStatement(dialect, table string, columns []string) string {
	if dialect == "mssql" || dialect == "sqlserver" {
		return "ALTER TABLE dbo." + table + " ADD PRIMARY KEY (" + mfaColumnList(columns) + ")"
	}
	return "ALTER TABLE " + table + " ADD PRIMARY KEY (" + mfaColumnList(columns) + ")"
}

func addMFAUniqueStatement(dialect, table string, columns []string) string {
	if dialect == "mssql" || dialect == "sqlserver" {
		index := "idx_" + table + "_account_kind"
		return "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + index + "' AND object_id = OBJECT_ID(N'dbo." + table + "')) CREATE UNIQUE INDEX [" + index + "] ON dbo." + table + " (" + mfaColumnList(columns) + ")"
	}
	return "CREATE UNIQUE INDEX IF NOT EXISTS idx_" + table + "_account_kind ON " + table + " (" + mfaColumnList(columns) + ")"
}

func mfaColumnList(columns []string) string {
	return strings.Join(columns, ", ")
}

func sameMFAColumns(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	leftCopy := append([]string(nil), left...)
	rightCopy := append([]string(nil), right...)
	sort.Strings(leftCopy)
	sort.Strings(rightCopy)
	for i := range leftCopy {
		if leftCopy[i] != rightCopy[i] {
			return false
		}
	}
	return true
}

func dedupeMFAIndexes(indexes []mfaUniqueIndex) []mfaUniqueIndex {
	seen := make(map[string]bool)
	result := make([]mfaUniqueIndex, 0, len(indexes))
	for _, index := range indexes {
		if !seen[index.name] {
			seen[index.name] = true
			result = append(result, index)
		}
	}
	return result
}
