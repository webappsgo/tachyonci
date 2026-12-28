package database

import (
	"context"
	"fmt"
	"strings"
)

type managedAgentNameRow struct {
	id        string
	ownerType string
	ownerID   int64
	name      string
}

func migrateLegacyNodeTokens(ctx context.Context, db schemaDB, dialect string) error {
	var exists int
	switch dialect {
	case "postgres":
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'node_tokens'`).Scan(&exists); err != nil {
			return err
		}
	case "mysql":
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'node_tokens'`).Scan(&exists); err != nil {
			return err
		}
	case "mssql":
		if err := db.QueryRowContext(ctx, `SELECT CASE WHEN OBJECT_ID(N'dbo.node_tokens', N'U') IS NULL THEN 0 ELSE 1 END`).Scan(&exists); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported legacy token migration dialect %q", dialect)
	}
	if exists == 0 {
		return nil
	}
	table, err := ResolveTableName(dialect, "cluster_join_tokens")
	if err != nil {
		return err
	}
	var statement string
	switch dialect {
	case "postgres":
		statement = "INSERT INTO " + table + " (id, token_hash, hostname, label, created_by, created_on, created_at, expires_at, used_at, used_by, lockout_until) SELECT gen_random_uuid(), token_hash, '', '', '', '', created_at, expires_at, used_at, NULL, NULL FROM node_tokens ON CONFLICT (token_hash) DO NOTHING"
	case "mysql":
		statement = "INSERT IGNORE INTO " + table + " (id, token_hash, hostname, label, created_by, created_on, created_at, expires_at, used_at, used_by, lockout_until) SELECT UUID(), token_hash, '', '', '', '', created_at, expires_at, used_at, NULL, NULL FROM node_tokens"
	case "mssql":
		statement = "INSERT INTO " + table + " (id, token_hash, hostname, label, created_by, created_on, created_at, expires_at, used_at, used_by, lockout_until) SELECT NEWID(), legacy.token_hash, '', '', '', '', legacy.created_at, legacy.expires_at, legacy.used_at, NULL, NULL FROM dbo.node_tokens AS legacy WHERE NOT EXISTS (SELECT 1 FROM " + table + " AS current_tokens WHERE current_tokens.token_hash = legacy.token_hash)"
	}
	_, err = db.ExecContext(ctx, statement)
	return err
}

func ensureRemoteNodeColumns(ctx context.Context, db schemaDB, dialect string) error {
	definitions := []struct{ name, definition string }{
		{"public_url", "VARCHAR(2048) NOT NULL DEFAULT ''"},
		{"version", "VARCHAR(64) NOT NULL DEFAULT ''"},
		{"commit_hash", "VARCHAR(64) NOT NULL DEFAULT ''"},
		{"joined_at", "TIMESTAMP NULL"},
		{"system_info", "JSON NULL"},
		{"uptime_seconds", "BIGINT NOT NULL DEFAULT 0"},
		{"installation_secret_version", "BIGINT NOT NULL DEFAULT 0"},
		{"server_security_encryption_key_version", "BIGINT NOT NULL DEFAULT 0"},
		{"cookie_signing_key_version", "BIGINT NOT NULL DEFAULT 0"},
		{"csrf_token_secret_version", "BIGINT NOT NULL DEFAULT 0"},
		{"learned_origins_version", "TIMESTAMP NULL"},
	}
	if dialect == "postgres" {
		definitions[4].definition = "JSONB NULL"
	}
	for _, item := range definitions {
		statement := "ALTER TABLE nodes ADD COLUMN "
		if dialect != "mysql" && dialect != "mariadb" {
			statement += "IF NOT EXISTS "
		}
		statement += item.name + " " + item.definition
		if _, err := execRemoteSchema(ctx, db, dialect, statement); err != nil {
			return fmt.Errorf("ensure %s node column: %w", item.name, err)
		}
	}
	return nil
}

func ensureRemoteJoinTokenColumns(ctx context.Context, db schemaDB, dialect string) error {
	for _, item := range []struct{ name, definition string }{
		{"hostname", "VARCHAR(253) NOT NULL DEFAULT ''"},
		{"label", "VARCHAR(80) NOT NULL DEFAULT ''"},
		{"created_by", "VARCHAR(128) NOT NULL DEFAULT ''"},
		{"created_on", "VARCHAR(63) NOT NULL DEFAULT ''"},
		{"used_by", "VARCHAR(63) NULL"},
		{"lockout_until", "TIMESTAMP NULL"},
	} {
		statement := "ALTER TABLE cluster_join_tokens ADD COLUMN "
		if dialect != "mysql" && dialect != "mariadb" {
			statement += "IF NOT EXISTS "
		}
		statement += item.name + " " + item.definition
		if _, err := execRemoteSchema(ctx, db, dialect, statement); err != nil {
			return fmt.Errorf("ensure cluster join token column %s: %w", item.name, err)
		}
	}
	return nil
}

func ensureManagedAgentNameIndex(ctx context.Context, db schemaDB, dialect, updateQuery, indexExistsQuery, createIndexQuery string) error {
	queries := []*string{&updateQuery, &indexExistsQuery, &createIndexQuery}
	for _, query := range queries {
		resolved, err := resolveRemoteTableReferences(dialect, *query)
		if err != nil {
			return fmt.Errorf("resolve managed agent table name: %w", err)
		}
		*query = resolved
	}
	selectQuery, err := resolveRemoteTableReferences(dialect, "SELECT id, owner_type, owner_id, name FROM managed_agents ORDER BY owner_type, owner_id, name, created_at, id")
	if err != nil {
		return fmt.Errorf("resolve managed agent table name: %w", err)
	}
	rows, err := db.QueryContext(ctx, selectQuery)
	if err != nil {
		return err
	}
	seen := make(map[string]map[string]bool)
	items := make([]managedAgentNameRow, 0)
	for rows.Next() {
		var item managedAgentNameRow
		if err := rows.Scan(&item.id, &item.ownerType, &item.ownerID, &item.name); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range items {
		ownerKey := fmt.Sprintf("%s:%d", item.ownerType, item.ownerID)
		if seen[ownerKey] == nil {
			seen[ownerKey] = make(map[string]bool)
		}
		key := strings.ToLower(item.name)
		if key == "" || seen[ownerKey][key] {
			base := item.name
			if strings.TrimSpace(base) == "" {
				base = "Agent " + item.id[:min(8, len(item.id))]
			}
			for suffix := 2; ; suffix++ {
				candidate := boundedAgentName(base, fmt.Sprintf("-%d", suffix))
				candidateKey := strings.ToLower(candidate)
				if seen[ownerKey][candidateKey] {
					continue
				}
				if _, err := db.ExecContext(ctx, updateQuery, candidate, item.id); err != nil {
					return fmt.Errorf("rename duplicate managed agent: %w", err)
				}
				item.name, key = candidate, candidateKey
				break
			}
		}
		seen[ownerKey][key] = true
	}
	var exists int
	if err := db.QueryRowContext(ctx, indexExistsQuery, "idx_managed_agents_owner_name").Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return nil
	}
	_, err = db.ExecContext(ctx, createIndexQuery)
	return err
}

func boundedAgentName(base, suffix string) string {
	runes := []rune(base)
	for len(string(runes))+len(suffix) > 255 && len(runes) > 0 {
		runes = runes[:len(runes)-1]
	}
	return string(runes) + suffix
}
