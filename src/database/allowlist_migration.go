package database

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type allowlistMigrationDB interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

type allowlistMigrationScanner interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// migrateLegacyAllowlist copies administrator entries from the historical
// ip_allowlist table into the canonical server-owned security_allowlist table.
// The legacy table is retained so a failed or partial deployment can retry.
func migrateLegacyAllowlist(ctx context.Context, db allowlistMigrationDB, dialect string) error {
	source := "ip_allowlist"
	if dialect != "sqlite" {
		source = "srv_ip_allowlist"
	}
	target, err := ResolveTableName(dialect, "security_allowlist")
	if err != nil {
		return fmt.Errorf("resolve canonical allowlist table: %w", err)
	}
	exists, err := legacyAllowlistTableExists(ctx, db, dialect, source)
	if err != nil {
		return fmt.Errorf("inspect legacy allowlist table: %w", err)
	}
	if !exists {
		return nil
	}
	columns, err := legacyAllowlistColumns(ctx, db, dialect, source)
	if err != nil {
		return fmt.Errorf("inspect legacy allowlist columns: %w", err)
	}
	if !columns["cidr"] {
		return fmt.Errorf("legacy allowlist table %s has no cidr column", source)
	}
	descriptionColumn := allowlistColumn(columns, "description")
	timeColumn := allowlistColumn(columns, "added_at", "created_at")
	actorColumn := allowlistColumn(columns, "added_by", "created_by")
	selectPart := "cidr"
	selectPart += ", " + allowlistSelectColumn(descriptionColumn, "''")
	selectPart += ", " + allowlistSelectColumn(timeColumn, "0")
	selectPart += ", " + allowlistSelectColumn(actorColumn, "'admin'")
	query := "SELECT " + selectPart + " FROM " + source
	if columns["id"] {
		query += " ORDER BY id"
	} else {
		query += " ORDER BY cidr"
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin legacy allowlist migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("read legacy allowlist rows: %w", err)
	}
	type entry struct {
		cidr, description, addedBy string
		addedAt                    int64
	}
	entries := make([]entry, 0)
	for rows.Next() {
		var cidr, description, addedBy string
		var rawAddedAt any
		if err := rows.Scan(&cidr, &description, &rawAddedAt, &addedBy); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy allowlist row: %w", err)
		}
		prefix, err := parseLegacyAllowlistCIDR(cidr)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("invalid CIDR %q in legacy allowlist: %w", cidr, err)
		}
		addedAt, err := legacyAllowlistTimestamp(rawAddedAt)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("invalid timestamp for legacy allowlist CIDR %q: %w", cidr, err)
		}
		if strings.TrimSpace(description) == "" {
			description = "(no description)"
		}
		if strings.TrimSpace(addedBy) == "" {
			addedBy = "admin"
		}
		if strings.EqualFold(strings.TrimSpace(addedBy), "config") {
			continue
		}
		entries = append(entries, entry{cidr: prefix, description: description, addedAt: addedAt, addedBy: addedBy})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read legacy allowlist rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close legacy allowlist rows: %w", err)
	}
	insert := "INSERT INTO " + target + " (cidr, description, added_at, added_by) VALUES (?, ?, ?, ?)"
	switch dialect {
	case "postgres", "postgresql":
		insert += " ON CONFLICT (cidr) DO NOTHING"
	case "mysql", "mariadb":
		insert += " ON DUPLICATE KEY UPDATE cidr = VALUES(cidr)"
	case "mssql", "sqlserver":
		insert = "IF NOT EXISTS (SELECT 1 FROM " + target + " WHERE cidr = @p1) INSERT INTO " + target + " (cidr, description, added_at, added_by) VALUES (@p1, @p2, @p3, @p4)"
	default:
		insert = strings.Replace(insert, "INSERT INTO", "INSERT OR IGNORE INTO", 1)
	}
	insert = bindMigrationPlaceholders(dialect, insert)
	for _, item := range entries {
		if _, err := tx.ExecContext(ctx, insert, item.cidr, item.description, item.addedAt, item.addedBy); err != nil {
			return fmt.Errorf("copy legacy allowlist CIDR %q: %w", item.cidr, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit legacy allowlist migration: %w", err)
	}
	return nil
}

func legacyAllowlistTableExists(ctx context.Context, db allowlistMigrationScanner, dialect, table string) (bool, error) {
	var count int
	var query string
	switch dialect {
	case "sqlite":
		query = `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`
	case "postgres", "postgresql":
		query = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?`
	case "mysql", "mariadb":
		query = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?`
	case "mssql", "sqlserver":
		query = `SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = @p1`
	default:
		return false, fmt.Errorf("unsupported database dialect %q", dialect)
	}
	query = bindMigrationPlaceholders(dialect, query)
	if err := db.QueryRowContext(ctx, query, table).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func legacyAllowlistColumns(ctx context.Context, db allowlistMigrationScanner, dialect, table string) (map[string]bool, error) {
	var query string
	switch dialect {
	case "sqlite":
		query = "PRAGMA table_info(" + table + ")"
	case "postgres", "postgresql":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?`
	case "mysql", "mariadb":
		query = `SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?`
	case "mssql", "sqlserver":
		query = `SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = @p1`
	default:
		return nil, fmt.Errorf("unsupported database dialect %q", dialect)
	}
	query = bindMigrationPlaceholders(dialect, query)
	args := []any{table}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if dialect == "sqlite" {
			var ordinal int
			var kind string
			var notNull, primaryKey int
			var defaultValue any
			if err := rows.Scan(&ordinal, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, err
			}
		} else if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		columns[strings.ToLower(name)] = true
	}
	return columns, rows.Err()
}

func allowlistColumn(columns map[string]bool, choices ...string) string {
	for _, choice := range choices {
		if columns[choice] {
			return choice
		}
	}
	return ""
}

func allowlistSelectColumn(column, fallback string) string {
	if column == "" {
		return fallback
	}
	return column
}

func bindMigrationPlaceholders(dialect, query string) string {
	if dialect == "mssql" || dialect == "sqlserver" {
		for i := 1; strings.Contains(query, "?"); i++ {
			query = strings.Replace(query, "?", fmt.Sprintf("@p%d", i), 1)
		}
		return query
	}
	return BindSQLPlaceholders(dialect, query)
}

func parseLegacyAllowlistCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return "", fmt.Errorf("invalid mapped IPv4 prefix")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		return prefix.Masked().String(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return "", err
	}
	address = address.Unmap()
	bits := 128
	if address.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(address, bits).String(), nil
}

func legacyAllowlistTimestamp(value any) (int64, error) {
	switch typed := value.(type) {
	case nil:
		return 0, nil
	case int64:
		return typed, nil
	case int32:
		return int64(typed), nil
	case int:
		return int64(typed), nil
	case time.Time:
		return typed.UTC().Unix(), nil
	case []byte:
		return legacyAllowlistTimestamp(string(typed))
	case string:
		if parsed, err := strconv.ParseInt(strings.TrimSpace(typed), 10, 64); err == nil {
			return parsed, nil
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02 15:04:05.999999"} {
			if parsed, err := time.ParseInLocation(layout, typed, time.UTC); err == nil {
				return parsed.Unix(), nil
			}
		}
		return 0, fmt.Errorf("unsupported timestamp %q", typed)
	default:
		return 0, fmt.Errorf("unsupported timestamp type %T", value)
	}
}
