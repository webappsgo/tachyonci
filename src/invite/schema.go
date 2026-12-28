package invite

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

func (s *Service) upgradeSchema(ctx context.Context) error {
	table, err := database.ResolveTableName(s.db.GetType(), "invites")
	if err != nil {
		return err
	}
	if s.db.Dialect() == "sqlite" {
		return s.db.WriteForTable(ctx, "invites", func(tx *sql.Tx) error {
			columns, err := inviteColumns(ctx, tx, s.db.GetType(), table)
			if err != nil {
				return err
			}
			return upgradeSQLiteInvites(ctx, tx, columns)
		})
	}
	return s.db.WithPrimarySession(ctx, func(sessionCtx context.Context, primary *sql.Conn) error {
		columns, err := inviteColumns(sessionCtx, primary, s.db.GetType(), table)
		if err != nil {
			return err
		}
		if err := upgradeRemoteInvites(sessionCtx, primary, s.db.GetType(), table, columns); err != nil {
			return err
		}
		legacyTable := legacyRemoteInviteTable(s.db.GetType())
		if legacyTable == "" || legacyTable == table {
			return nil
		}
		return migrateLegacyRemoteInvites(sessionCtx, primary, s.db.GetType(), legacyTable, table)
	})
}

type inviteColumn struct {
	name    string
	notNull bool
}

type inviteSchemaDB interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func inviteColumns(ctx context.Context, tx inviteSchemaDB, dialect, table string) (map[string]inviteColumn, error) {
	columns := make(map[string]inviteColumn)
	if dialect == "sqlite" {
		rows, err := tx.QueryContext(ctx, `PRAGMA table_info(invites)`)
		if err != nil {
			return nil, fmt.Errorf("inspect SQLite invite columns: %w", err)
		}
		for rows.Next() {
			var cid, notNull, primary int
			var name, kind string
			var defaultValue any
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("scan SQLite invite column: %w", err)
			}
			columns[name] = inviteColumn{name: name, notNull: notNull != 0}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, fmt.Errorf("close SQLite invite columns: %w", err)
		}
		return columns, nil
	}
	var query string
	var args []any
	switch dialect {
	case "postgres", "postgresql":
		query = `SELECT column_name, is_nullable FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1`
		args = []any{table}
	case "mysql", "mariadb":
		query = `SELECT column_name, is_nullable FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?`
		args = []any{table}
	case "mssql", "sqlserver":
		query = `SELECT c.name, c.is_nullable FROM sys.columns AS c WHERE c.object_id = OBJECT_ID(@p1)`
		args = []any{table}
	default:
		return nil, fmt.Errorf("unsupported invite schema dialect %q", dialect)
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("inspect %s invite columns: %w", dialect, err)
	}
	for rows.Next() {
		var name string
		var nullable any
		if err := rows.Scan(&name, &nullable); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan %s invite column: %w", dialect, err)
		}
		notNull := false
		switch value := nullable.(type) {
		case string:
			notNull = strings.EqualFold(value, "NO")
		case bool:
			notNull = !value
		case int64:
			notNull = value == 0
		case int32:
			notNull = value == 0
		}
		columns[name] = inviteColumn{name: name, notNull: notNull}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close %s invite columns: %w", dialect, err)
	}
	return columns, nil
}

func upgradeSQLiteInvites(ctx context.Context, tx *sql.Tx, columns map[string]inviteColumn) error {
	if _, legacy := columns["invite_type"]; !legacy && columns["kind"].name != "" && columns["status"].name != "" && !columns["username"].notNull && !columns["expires_at"].notNull {
		return normalizeInviteRows(ctx, tx, "sqlite", "invites")
	}
	objects, err := tx.QueryContext(ctx, `SELECT sql FROM sqlite_master WHERE tbl_name = 'invites' AND type IN ('index', 'trigger') AND sql IS NOT NULL ORDER BY type, name`)
	if err != nil {
		return fmt.Errorf("inspect SQLite invite indexes and triggers: %w", err)
	}
	var definitions []string
	for objects.Next() {
		var definition string
		if err := objects.Scan(&definition); err != nil {
			_ = objects.Close()
			return err
		}
		definitions = append(definitions, definition)
	}
	if err := objects.Err(); err != nil {
		_ = objects.Close()
		return err
	}
	if err := objects.Close(); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS invites__upgrade`); err != nil {
		return fmt.Errorf("remove stale SQLite invite upgrade table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE invites__upgrade (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		kind VARCHAR(16) NOT NULL,
		code_hash VARCHAR(64) NOT NULL UNIQUE,
		username VARCHAR(255) NULL,
		role VARCHAR(64) NOT NULL,
		email VARCHAR(255) NULL,
		max_uses INTEGER NOT NULL DEFAULT 1,
		use_count INTEGER NOT NULL DEFAULT 0,
		status VARCHAR(16) NOT NULL DEFAULT 'active',
		revoked_at BIGINT,
		expires_at BIGINT NULL,
		created_by BIGINT NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL
	)`); err != nil {
		return fmt.Errorf("create SQLite invite upgrade table: %w", err)
	}
	kindExpr := inviteColumnExpr(columns, "kind", "invite_type", "'user'")
	kindExpr = `CASE WHEN ` + kindExpr + ` = 'server' THEN 'server_admin' ELSE ` + kindExpr + ` END`
	createdAtExpr := inviteColumnExpr(columns, "created_at", "", "0")
	expiresExpr := inviteColumnExpr(columns, "expires_at", "", "NULL")
	expiresExpr = `CASE WHEN ` + kindExpr + ` = 'user' AND ` + expiresExpr + ` IS NULL THEN ` + createdAtExpr + ` + 604800 ELSE ` + expiresExpr + ` END`
	statusExpr := sqliteInviteStatusExpr(columns, kindExpr, expiresExpr)
	fields := []string{"id", "code_hash", "kind", "username", "role", "email", "max_uses", "use_count", "status", "revoked_at", "expires_at", "created_by", "created_at"}
	selects := []string{
		inviteColumnExpr(columns, "id", "", "NULL"),
		inviteColumnExpr(columns, "code_hash", "", "''"),
		kindExpr,
		`CASE WHEN ` + kindExpr + ` = 'server_admin' THEN NULL ELSE ` + inviteColumnExpr(columns, "username", "", "NULL") + ` END`,
		inviteColumnExpr(columns, "role", "", "'user'"),
		inviteColumnExpr(columns, "email", "", "NULL"),
		inviteColumnExpr(columns, "max_uses", "", "1"),
		inviteColumnExpr(columns, "use_count", "", "0"),
		statusExpr,
		inviteColumnExpr(columns, "revoked_at", "", "NULL"),
		expiresExpr,
		inviteColumnExpr(columns, "created_by", "", "0"),
		createdAtExpr,
	}
	copy := `INSERT INTO invites__upgrade (` + strings.Join(fields, ",") + `) SELECT ` + strings.Join(selects, ",") + ` FROM invites`
	if _, err := tx.ExecContext(ctx, copy); err != nil {
		return fmt.Errorf("copy SQLite invite rows: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE invites`); err != nil {
		return fmt.Errorf("replace legacy SQLite invites table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE invites__upgrade RENAME TO invites`); err != nil {
		return fmt.Errorf("rename upgraded SQLite invites table: %w", err)
	}
	for _, definition := range definitions {
		if _, err := tx.ExecContext(ctx, definition); err != nil {
			return fmt.Errorf("restore SQLite invite index or trigger: %w", err)
		}
	}
	return nil
}

func inviteColumnExpr(columns map[string]inviteColumn, preferred, legacy, fallback string) string {
	if columns[preferred].name != "" {
		return `"` + preferred + `"`
	}
	if legacy != "" && columns[legacy].name != "" {
		return `"` + legacy + `"`
	}
	return fallback
}

func sqliteInviteStatusExpr(columns map[string]inviteColumn, kindExpr, expiresExpr string) string {
	if columns["status"].name != "" {
		return `CASE WHEN revoked_at IS NOT NULL OR status='revoked' THEN 'revoked' WHEN status='expired' OR (` + expiresExpr + ` IS NOT NULL AND ` + expiresExpr + ` <= CAST(strftime('%s','now') AS INTEGER)) THEN 'expired' WHEN status='used' OR (max_uses>0 AND use_count>=max_uses) THEN 'used' ELSE 'active' END`
	}
	return `CASE WHEN ` + inviteColumnExpr(columns, "revoked_at", "", "NULL") + ` IS NOT NULL THEN 'revoked' WHEN ` + expiresExpr + ` IS NOT NULL AND ` + expiresExpr + ` <= CAST(strftime('%s','now') AS INTEGER) THEN 'expired' WHEN ` + inviteColumnExpr(columns, "max_uses", "", "1") + ` > 0 AND ` + inviteColumnExpr(columns, "use_count", "", "0") + ` >= ` + inviteColumnExpr(columns, "max_uses", "", "1") + ` THEN 'used' ELSE 'active' END`
}

func upgradeRemoteInvites(ctx context.Context, tx inviteSchemaDB, dialect, table string, columns map[string]inviteColumn) error {
	if columns["invite_type"].name != "" && columns["kind"].name == "" {
		var rename string
		switch dialect {
		case "postgres", "postgresql":
			rename = `ALTER TABLE ` + table + ` RENAME COLUMN invite_type TO kind`
		case "mysql", "mariadb":
			rename = `ALTER TABLE ` + table + ` CHANGE COLUMN invite_type kind VARCHAR(16) NOT NULL`
		case "mssql", "sqlserver":
			rename = `EXEC sp_rename N'` + table + `.invite_type', N'kind', 'COLUMN'`
		}
		if _, err := tx.ExecContext(ctx, rename); err != nil {
			return fmt.Errorf("rename legacy invite kind: %w", err)
		}
		columns["kind"] = inviteColumn{name: "kind", notNull: true}
		delete(columns, "invite_type")
	}
	if columns["kind"].name == "" {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+table+` ADD kind VARCHAR(16) NULL`); err != nil {
			return fmt.Errorf("add invite kind: %w", err)
		}
		columns["kind"] = inviteColumn{name: "kind"}
	}
	if columns["status"].name == "" {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+table+` ADD status VARCHAR(16) NULL`); err != nil {
			return fmt.Errorf("add invite lifecycle status: %w", err)
		}
		columns["status"] = inviteColumn{name: "status"}
	}
	if columns["username"].name == "" {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+table+` ADD username VARCHAR(255) NULL`); err != nil {
			return fmt.Errorf("add invite username: %w", err)
		}
	}
	if columns["expires_at"].name == "" {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+table+` ADD expires_at BIGINT NULL`); err != nil {
			return fmt.Errorf("add invite expiry: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET kind = CASE WHEN kind = 'server' THEN 'server_admin' WHEN kind IS NULL OR kind = '' THEN 'user' ELSE kind END`); err != nil {
		return fmt.Errorf("normalize invite kind: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET expires_at = created_at + 604800 WHERE kind='user' AND expires_at IS NULL`); err != nil {
		return fmt.Errorf("migrate legacy user invite expiry: %w", err)
	}
	now := inviteNowExpression(dialect)
	statusUpdate := `UPDATE ` + table + ` SET status = CASE WHEN revoked_at IS NOT NULL OR status='revoked' THEN 'revoked' WHEN status='expired' OR (expires_at IS NOT NULL AND expires_at <= ` + now + `) THEN 'expired' WHEN status='used' OR (max_uses>0 AND use_count>=max_uses) THEN 'used' ELSE 'active' END`
	if _, err := tx.ExecContext(ctx, statusUpdate); err != nil {
		return fmt.Errorf("migrate invite lifecycle state: %w", err)
	}
	var alterations []string
	switch dialect {
	case "postgres", "postgresql":
		alterations = []string{`ALTER TABLE ` + table + ` ALTER COLUMN kind SET NOT NULL`, `ALTER TABLE ` + table + ` ALTER COLUMN status SET NOT NULL`, `ALTER TABLE ` + table + ` ALTER COLUMN username DROP NOT NULL`, `ALTER TABLE ` + table + ` ALTER COLUMN expires_at DROP NOT NULL`}
	case "mysql", "mariadb":
		alterations = []string{`ALTER TABLE ` + table + ` MODIFY kind VARCHAR(16) NOT NULL`, `ALTER TABLE ` + table + ` MODIFY status VARCHAR(16) NOT NULL`, `ALTER TABLE ` + table + ` MODIFY username VARCHAR(255) NULL DEFAULT NULL`, `ALTER TABLE ` + table + ` MODIFY expires_at BIGINT NULL DEFAULT NULL`}
	case "mssql", "sqlserver":
		if err := dropMSSQLInviteDefaultConstraints(ctx, tx, table); err != nil {
			return err
		}
		alterations = []string{`ALTER TABLE ` + table + ` ALTER COLUMN kind NVARCHAR(16) NOT NULL`, `ALTER TABLE ` + table + ` ALTER COLUMN status NVARCHAR(16) NOT NULL`, `ALTER TABLE ` + table + ` ALTER COLUMN username NVARCHAR(255) NULL`, `ALTER TABLE ` + table + ` ALTER COLUMN expires_at BIGINT NULL`}
	}
	for _, alteration := range alterations {
		if _, err := tx.ExecContext(ctx, alteration); err != nil {
			return fmt.Errorf("finalize invite schema: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET username=NULL WHERE kind='server_admin' AND (username='' OR username IS NOT NULL)`); err != nil {
		return fmt.Errorf("normalize anonymous admin invite usernames: %w", err)
	}
	return nil
}

func dropMSSQLInviteDefaultConstraints(ctx context.Context, tx inviteSchemaDB, table string) error {
	rows, err := tx.QueryContext(ctx, `SELECT dc.name FROM sys.default_constraints AS dc JOIN sys.columns AS c ON c.object_id = dc.parent_object_id AND c.column_id = dc.parent_column_id WHERE dc.parent_object_id = OBJECT_ID(@p1) AND c.name IN (N'username', N'expires_at')`, table)
	if err != nil {
		return fmt.Errorf("inspect MSSQL invite defaults: %w", err)
	}
	var constraints []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read MSSQL invite default: %w", err)
		}
		constraints = append(constraints, name)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate MSSQL invite defaults: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close MSSQL invite defaults: %w", err)
	}
	for _, constraint := range constraints {
		quoted := strings.ReplaceAll(constraint, "]", "]]")
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+table+` DROP CONSTRAINT [`+quoted+`]`); err != nil {
			return fmt.Errorf("drop MSSQL invite default: %w", err)
		}
	}
	return nil
}

func inviteNowExpression(dialect string) string {
	switch dialect {
	case "postgres", "postgresql":
		return `CAST(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) AS BIGINT)`
	case "mysql", "mariadb":
		return `UNIX_TIMESTAMP()`
	case "mssql", "sqlserver":
		return `DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())`
	default:
		return `0`
	}
}

func legacyRemoteInviteTable(dialect string) string {
	switch dialect {
	case "postgres", "postgresql", "mysql", "mariadb":
		return "invites"
	case "mssql", "sqlserver":
		return "dbo.invites"
	default:
		return ""
	}
}

type remoteInviteMigrationRow struct {
	id        int64
	codeHash  string
	kind      string
	username  sql.NullString
	role      string
	email     sql.NullString
	maxUses   int64
	useCount  int64
	status    string
	revokedAt sql.NullInt64
	expiresAt sql.NullInt64
	createdBy int64
	createdAt int64
}

type inviteSchemaSession interface {
	inviteSchemaDB
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

func migrateLegacyRemoteInvites(ctx context.Context, db inviteSchemaSession, dialect, legacyTable, targetTable string) error {
	legacyColumns, err := inviteColumns(ctx, db, dialect, legacyTable)
	if err != nil {
		return err
	}
	if len(legacyColumns) == 0 {
		return nil
	}
	if err := upgradeRemoteInvites(ctx, db, dialect, legacyTable, legacyColumns); err != nil {
		return fmt.Errorf("upgrade legacy remote invite table: %w", err)
	}

	query := `SELECT id, code_hash, kind, username, role, email, max_uses, use_count, status, revoked_at, expires_at, created_by, created_at FROM ` + legacyTable + ` ORDER BY id`
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("read legacy remote invites: %w", err)
	}
	var legacyRows []remoteInviteMigrationRow
	for rows.Next() {
		var row remoteInviteMigrationRow
		if err := rows.Scan(&row.id, &row.codeHash, &row.kind, &row.username, &row.role, &row.email, &row.maxUses, &row.useCount, &row.status, &row.revokedAt, &row.expiresAt, &row.createdBy, &row.createdAt); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy remote invite: %w", err)
		}
		legacyRows = append(legacyRows, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read legacy remote invites: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close legacy remote invites: %w", err)
	}
	if len(legacyRows) == 0 {
		return nil
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin legacy invite transfer: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	identityInsert := dialect == "mssql" || dialect == "sqlserver"
	if identityInsert {
		if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT `+targetTable+` ON`); err != nil {
			return fmt.Errorf("enable invite identity preservation: %w", err)
		}
	}
	if identityInsert {
		defer func() {
			if identityInsert {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_, _ = tx.ExecContext(cleanupCtx, `SET IDENTITY_INSERT `+targetTable+` OFF`)
			}
		}()
	}

	insert := `INSERT INTO ` + targetTable + ` (id, code_hash, kind, username, role, email, max_uses, use_count, status, revoked_at, expires_at, created_by, created_at) VALUES (` + invitePlaceholders(dialect, 13) + `)`
	switch dialect {
	case "postgres", "postgresql":
		insert += ` ON CONFLICT (id) DO NOTHING`
	case "mysql", "mariadb":
		insert += ` ON DUPLICATE KEY UPDATE id = id`
	}
	readExisting := `SELECT id, code_hash, kind, username, role, email, max_uses, use_count, status, revoked_at, expires_at, created_by, created_at FROM ` + targetTable + ` WHERE id = ` + invitePlaceholder(dialect, 1)
	for _, row := range legacyRows {
		existing, found, err := readRemoteInviteMigrationRow(ctx, tx, readExisting, row.id)
		if err != nil {
			return fmt.Errorf("inspect canonical invite %d: %w", row.id, err)
		}
		if found {
			if existing != row {
				return fmt.Errorf("canonical invite %d conflicts with legacy row", row.id)
			}
			continue
		}
		values := []any{row.id, row.codeHash, row.kind, row.username, row.role, row.email, row.maxUses, row.useCount, row.status, row.revokedAt, row.expiresAt, row.createdBy, row.createdAt}
		if _, err := tx.ExecContext(ctx, insert, values...); err != nil {
			existing, found, readErr := readRemoteInviteMigrationRow(ctx, tx, readExisting, row.id)
			if readErr == nil && found && existing == row {
				continue
			}
			return fmt.Errorf("copy legacy invite %d: %w", row.id, err)
		}
		existing, found, err = readRemoteInviteMigrationRow(ctx, tx, readExisting, row.id)
		if err != nil {
			return fmt.Errorf("verify copied legacy invite %d: %w", row.id, err)
		}
		if !found || existing != row {
			return fmt.Errorf("canonical invite %d conflicts with legacy row", row.id)
		}
	}
	if identityInsert {
		if _, err := tx.ExecContext(ctx, `SET IDENTITY_INSERT `+targetTable+` OFF`); err != nil {
			return fmt.Errorf("disable invite identity preservation: %w", err)
		}
		identityInsert = false
	}
	if dialect == "postgres" || dialect == "postgresql" {
		sequenceTable := strings.TrimPrefix(targetTable, "dbo.")
		if _, err := tx.ExecContext(ctx, `SELECT setval(pg_get_serial_sequence('`+sequenceTable+`', 'id'), COALESCE(MAX(id), 1), COUNT(*) > 0) FROM `+targetTable); err != nil {
			return fmt.Errorf("advance migrated invite identifier: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit legacy invite transfer: %w", err)
	}
	return nil
}

func readRemoteInviteMigrationRow(ctx context.Context, tx *sql.Tx, query string, id int64) (remoteInviteMigrationRow, bool, error) {
	var row remoteInviteMigrationRow
	err := tx.QueryRowContext(ctx, query, id).Scan(&row.id, &row.codeHash, &row.kind, &row.username, &row.role, &row.email, &row.maxUses, &row.useCount, &row.status, &row.revokedAt, &row.expiresAt, &row.createdBy, &row.createdAt)
	if err == sql.ErrNoRows {
		return remoteInviteMigrationRow{}, false, nil
	}
	if err != nil {
		return remoteInviteMigrationRow{}, false, err
	}
	return row, true, nil
}

func invitePlaceholder(dialect string, index int) string {
	switch dialect {
	case "postgres", "postgresql":
		return fmt.Sprintf("$%d", index)
	case "mssql", "sqlserver":
		return fmt.Sprintf("@p%d", index)
	default:
		return "?"
	}
}

func invitePlaceholders(dialect string, count int) string {
	placeholders := make([]string, count)
	for index := range placeholders {
		placeholders[index] = invitePlaceholder(dialect, index+1)
	}
	return strings.Join(placeholders, ", ")
}

func normalizeInviteRows(ctx context.Context, tx *sql.Tx, dialect, table string) error {
	update := `UPDATE ` + table + ` SET kind='server_admin' WHERE kind='server'`
	if _, err := tx.ExecContext(ctx, update); err != nil {
		return fmt.Errorf("normalize legacy server invite kind: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET expires_at=created_at+604800 WHERE kind='user' AND expires_at IS NULL`); err != nil {
		return fmt.Errorf("repair user invite expiry: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET username=NULL WHERE kind='server_admin' AND username IS NOT NULL`); err != nil {
		return fmt.Errorf("normalize anonymous admin invite usernames: %w", err)
	}
	statusUpdate := `UPDATE ` + table + ` SET status = CASE WHEN revoked_at IS NOT NULL OR status='revoked' THEN 'revoked' WHEN status='expired' OR (expires_at IS NOT NULL AND expires_at <= ` + inviteNowExpression(dialect) + `) THEN 'expired' WHEN status='used' OR (max_uses>0 AND use_count>=max_uses) THEN 'used' ELSE 'active' END`
	if _, err := tx.ExecContext(ctx, statusUpdate); err != nil {
		return fmt.Errorf("refresh invite lifecycle state: %w", err)
	}
	return nil
}
