package admin

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

type Repository struct {
	db *database.Database
}

func NewRepository(db *database.Database) *Repository { return &Repository{db: db} }

type resolvedAdminRow struct {
	row *sql.Row
	err error
}

func (row resolvedAdminRow) Scan(dest ...any) error {
	if row.err != nil {
		return row.err
	}
	return row.row.Scan(dest...)
}

func adminTxSQL(dialect, query string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(dialect, query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(dialect, resolved), nil
}

func adminCountSQL(dialect string) (string, error) {
	return adminTxSQL(dialect, "SELECT COUNT(*) FROM admins")
}

func adminTxExec(ctx context.Context, tx *sql.Tx, dialect, query string, args ...any) (sql.Result, error) {
	query, err := adminTxSQL(dialect, query)
	if err != nil {
		return nil, err
	}
	return tx.ExecContext(ctx, query, args...)
}

func adminTxQuery(ctx context.Context, tx *sql.Tx, dialect, query string, args ...any) (*sql.Rows, error) {
	query, err := adminTxSQL(dialect, query)
	if err != nil {
		return nil, err
	}
	return tx.QueryContext(ctx, query, args...)
}

func adminTxQueryRow(ctx context.Context, tx *sql.Tx, dialect, query string, args ...any) resolvedAdminRow {
	query, err := adminTxSQL(dialect, query)
	if err != nil {
		return resolvedAdminRow{err: err}
	}
	return resolvedAdminRow{row: tx.QueryRowContext(ctx, query, args...)}
}

func (r *Repository) Count(ctx context.Context) (int, error) {
	var count int
	query, err := adminCountSQL(r.db.GetType())
	if err != nil {
		return 0, fmt.Errorf("count server administrators: %w", err)
	}
	if err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query).Scan(&count)
	}); err != nil {
		return 0, fmt.Errorf("count server administrators: %w", err)
	}
	return count, nil
}

func (r *Repository) readAccount(ctx context.Context, query string, args ...any) (*Account, error) {
	var account *Account
	err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		var err error
		account, err = scanAccount(read.QueryRow(query, args...))
		return err
	})
	return account, err
}

func (r *Repository) Create(ctx context.Context, account *Account) error {
	account.CreatedAt = time.Now().UTC().Truncate(time.Second)
	if account.PasswordHash != "" && account.PasswordChangedAt == 0 {
		account.PasswordChangedAt = account.CreatedAt.Unix()
	}
	account.Enabled = true
	if account.Role == "" {
		account.Role = "superadmin"
	}
	query := `INSERT INTO admins (username, password, email, role, enabled, created_at, updated_at, source, password_changed_at, must_change_password) VALUES (?, ?, ?, ?, ?, ?, ?, 'local', ?, ?)`
	dialect := r.db.GetType()
	postgres := dialect == "postgres" || dialect == "postgresql"
	if postgres {
		query += ` RETURNING id`
	}
	query = database.BindSQLPlaceholders(dialect, query)
	created := account.CreatedAt.Unix()
	args := []any{account.Username, account.PasswordHash, account.Email, account.Role, account.Enabled, created, created, account.PasswordChangedAt, account.MustChangePassword}
	var newID int
	err := r.db.WriteForTable(ctx, "admins", func(tx *sql.Tx) error {
		if postgres {
			return adminTxQueryRow(ctx, tx, dialect, query, args...).Scan(&newID)
		}
		result, err := adminTxExec(ctx, tx, dialect, query, args...)
		if err != nil {
			return fmt.Errorf("create server administrator: %w", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			return fmt.Errorf("read new administrator id: %w", err)
		}
		newID = int(id)
		return nil
	})
	if err != nil {
		return err
	}
	account.ID = int(newID)
	return nil
}

func (r *Repository) CreateTx(ctx context.Context, tx *sql.Tx, account *Account) error {
	if tx == nil {
		return fmt.Errorf("administrator creation transaction is required")
	}
	account.CreatedAt = time.Now().UTC().Truncate(time.Second)
	if account.PasswordHash != "" && account.PasswordChangedAt == 0 {
		account.PasswordChangedAt = account.CreatedAt.Unix()
	}
	account.Enabled = true
	if account.Role == "" {
		account.Role = "superadmin"
	}
	query := `INSERT INTO admins (username, password, email, role, enabled, created_at, updated_at, source, password_changed_at, must_change_password) VALUES (?, ?, ?, ?, ?, ?, ?, 'local', ?, ?)`
	created := account.CreatedAt.Unix()
	args := []any{account.Username, account.PasswordHash, account.Email, account.Role, account.Enabled, created, created, account.PasswordChangedAt, account.MustChangePassword}
	if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" {
		query = `INSERT INTO admins (username, password, email, role, enabled, created_at, updated_at, source, password_changed_at, must_change_password) VALUES ($1, $2, $3, $4, $5, $6, $7, 'local', $8, $9) RETURNING id`
		return adminTxQueryRow(ctx, tx, r.db.GetType(), query, args...).Scan(&account.ID)
	}
	result, err := adminTxExec(ctx, tx, r.db.GetType(), query, args...)
	if err != nil {
		return fmt.Errorf("create server administrator: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("read new administrator id: %w", err)
	}
	account.ID = int(id)
	return nil
}

func (r *Repository) DeleteUnconfiguredPrimary(ctx context.Context, id int) error {
	query := `DELETE FROM admins WHERE id = ? AND role = 'superadmin'`
	dialect := r.db.GetType()
	query = database.BindSQLPlaceholders(dialect, query)
	return r.db.WriteForTable(ctx, "admins", func(tx *sql.Tx) error {
		_, err := adminTxExec(ctx, tx, dialect, query, id)
		return err
	})
}

func (r *Repository) GetByUsername(ctx context.Context, username string) (*Account, error) {
	query := `SELECT id, username, password, email, role, enabled, created_at, last_login, failed_attempts, locked_until, password_changed_at, must_change_password FROM admins WHERE username = ?`
	if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" {
		query = `SELECT id, username, password, email, role, enabled, created_at, last_login, failed_attempts, locked_until, password_changed_at, must_change_password FROM admins WHERE username = $1`
	}
	return r.readAccount(ctx, query, username)
}

func (r *Repository) GetByID(ctx context.Context, id int) (*Account, error) {
	query := `SELECT id, username, password, email, role, enabled, created_at, last_login, failed_attempts, locked_until, password_changed_at, must_change_password FROM admins WHERE id = ?`
	if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" {
		query = `SELECT id, username, password, email, role, enabled, created_at, last_login, failed_attempts, locked_until, password_changed_at, must_change_password FROM admins WHERE id = $1`
	}
	return r.readAccount(ctx, query, id)
}

func (r *Repository) GetPrimary(ctx context.Context) (*Account, error) {
	var id int
	if err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow("SELECT id FROM admins ORDER BY created_at ASC, id ASC LIMIT 1").Scan(&id)
	}); err != nil {
		return nil, fmt.Errorf("get primary administrator: %w", err)
	}
	return r.GetByID(ctx, id)
}

func (r *Repository) GetByEmail(ctx context.Context, email string) (*Account, error) {
	query := `SELECT id, username, password, email, role, enabled, created_at, last_login, failed_attempts, locked_until, password_changed_at, must_change_password FROM admins WHERE email = ?`
	if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" {
		query = `SELECT id, username, password, email, role, enabled, created_at, last_login, failed_attempts, locked_until, password_changed_at, must_change_password FROM admins WHERE email = $1`
	}
	return r.readAccount(ctx, query, email)
}

func (r *Repository) UpdateEmail(ctx context.Context, id int, email string) error {
	query := `UPDATE admins SET email = ?, updated_at = ? WHERE id = ?`
	dialect := r.db.GetType()
	query = database.BindSQLPlaceholders(dialect, query)
	updatedAt := time.Now().UTC().Unix()
	return r.db.WriteForTable(ctx, "admins", func(tx *sql.Tx) error {
		_, err := adminTxExec(ctx, tx, dialect, query, email, updatedAt, id)
		return err
	})
}

func (r *Repository) CreateAPIToken(ctx context.Context, adminID int, name, tokenHash, tokenPrefix, scope string) error {
	query := `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES ('admin', ?, ?, ?, ?, ?)`
	dialect := r.db.GetType()
	query = database.BindSQLPlaceholders(dialect, query)
	err := r.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		_, err := adminTxExec(ctx, tx, dialect, query, adminID, name, tokenHash, tokenPrefix, scope)
		return err
	})
	if err != nil {
		return fmt.Errorf("store administrator API token: %w", err)
	}
	return nil
}

func (r *Repository) GetAPITokenOwner(ctx context.Context, tokenHash string) (int, time.Time, error) {
	query := `SELECT owner_id, expires_at FROM tokens WHERE owner_type = 'admin' AND token_hash = ? AND scope <> 'agent'`
	if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" {
		query = `SELECT owner_id, expires_at FROM tokens WHERE owner_type = 'admin' AND token_hash = $1 AND scope <> 'agent'`
	}
	var adminID int
	var expiresAt any
	if err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, tokenHash).Scan(&adminID, &expiresAt)
	}); err != nil {
		return 0, time.Time{}, err
	}
	return adminID, decodeTime(expiresAt), nil
}

func (r *Repository) RecordLoginFailure(ctx context.Context, account *Account) error {
	_, err := r.RecordLoginFailureWithConfig(ctx, account.ID, time.Now().UTC(), users.LockoutConfig{
		SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute,
		HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour,
		PermanentAttempts: 15, PermanentWindow: 24 * time.Hour,
	})
	return err
}

func (r *Repository) LoginLockedUntil(ctx context.Context, id int, now time.Time) (time.Time, error) {
	dialect := r.db.GetType()
	var raw sql.NullInt64
	query, err := adminTxSQL(dialect, `SELECT locked_until FROM admins WHERE id = ?`)
	if err != nil {
		return time.Time{}, err
	}
	if err := r.db.Read(ctx, func(read database.ReadQuerier) error { return read.QueryRow(query, id).Scan(&raw) }); err != nil {
		if err == sql.ErrNoRows {
			return time.Time{}, nil
		}
		return time.Time{}, err
	}
	if raw.Valid && raw.Int64 > now.UTC().Unix() {
		return time.Unix(raw.Int64, 0).UTC(), nil
	}
	if raw.Valid && raw.Int64 > 0 {
		clear, err := adminTxSQL(dialect, `UPDATE admins SET locked_until = 0 WHERE id = ? AND locked_until = ?`)
		if err != nil {
			return time.Time{}, err
		}
		if err := r.db.WriteForTable(ctx, "admins", func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, clear, id, raw.Int64)
			return err
		}); err != nil {
			return time.Time{}, err
		}
	}
	var locked int
	query, err = adminTxSQL(dialect, `SELECT 1 FROM account_locks WHERE account_kind = 'admin' AND account_id = ?`)
	if err != nil {
		return time.Time{}, err
	}
	err = r.db.Read(ctx, func(read database.ReadQuerier) error { return read.QueryRow(query, id).Scan(&locked) })
	if err == sql.ErrNoRows {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), nil
}

func (r *Repository) RecordLoginFailureWithConfig(ctx context.Context, id int, now time.Time, cfg users.LockoutConfig) (time.Time, error) {
	dialect := r.db.GetType()
	var until time.Time
	err := r.db.WriteForTable(ctx, "login_failures", func(tx *sql.Tx) error {
		if _, err := adminTxExec(ctx, tx, dialect, `INSERT INTO login_failures (account_kind, account_id, created_at) VALUES ('admin', ?, ?)`, id, now.UTC().Unix()); err != nil {
			return err
		}
		var softCount, hardCount, permanentCount int
		query := `SELECT COUNT(*) FROM login_failures WHERE account_kind = 'admin' AND account_id = ? AND created_at >= ?`
		for _, window := range []struct { duration time.Duration; target *int }{{cfg.SoftWindow, &softCount}, {cfg.HardWindow, &hardCount}, {cfg.PermanentWindow, &permanentCount}} {
			if err := adminTxQueryRow(ctx, tx, dialect, query, id, now.UTC().Add(-window.duration).Unix()).Scan(window.target); err != nil {
				return err
			}
		}
		switch {
		case permanentCount >= cfg.PermanentAttempts:
			until = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
		case hardCount >= cfg.HardAttempts:
			until = now.UTC().Add(cfg.HardDuration)
		case softCount >= cfg.SoftAttempts:
			until = now.UTC().Add(cfg.SoftDuration)
		}
		lockedUntil := int64(0)
		if !until.IsZero() && until.Year() != 9999 {
			lockedUntil = until.Unix()
		}
		if _, err := adminTxExec(ctx, tx, dialect, `UPDATE admins SET failed_attempts = failed_attempts + 1, locked_until = ? WHERE id = ?`, lockedUntil, id); err != nil {
			return err
		}
		if until.Year() == 9999 {
			upsert := `INSERT INTO account_locks (account_kind, account_id) VALUES ('admin', ?) ON CONFLICT(account_kind, account_id) DO NOTHING`
			switch dialect {
			case "mysql", "mariadb":
				upsert = `INSERT INTO account_locks (account_kind, account_id) VALUES ('admin', ?) ON DUPLICATE KEY UPDATE account_id = VALUES(account_id)`
			case "mssql", "sqlserver":
				upsert = `MERGE INTO account_locks AS target USING (VALUES (?, 'admin')) AS source (account_id, account_kind) ON target.account_kind = source.account_kind AND target.account_id = source.account_id WHEN NOT MATCHED THEN INSERT (account_kind, account_id) VALUES (source.account_kind, source.account_id);`
			}
			if _, err := adminTxExec(ctx, tx, dialect, upsert, id); err != nil {
				return err
			}
		}
		return nil
	})
	return until, err
}

func (r *Repository) RecordLoginSuccess(ctx context.Context, id int) error {
	dialect := r.db.GetType()
	lastLogin := time.Now().UTC().Unix()
	return r.db.WriteForTable(ctx, "login_failures", func(tx *sql.Tx) error {
		if _, err := adminTxExec(ctx, tx, dialect, `UPDATE admins SET failed_attempts = 0, locked_until = 0, last_login = ? WHERE id = ?`, lastLogin, id); err != nil {
			return err
		}
		for _, query := range []string{
			`DELETE FROM account_locks WHERE account_kind = 'admin' AND account_id = ?`,
			`DELETE FROM login_failures WHERE account_kind = 'admin' AND account_id = ?`,
		} {
			if _, err := adminTxExec(ctx, tx, dialect, query, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *Repository) ListLocked(ctx context.Context, now time.Time) ([]Account, error) {
	query, err := adminTxSQL(r.db.GetType(), `SELECT id, username, password, email, role, enabled, created_at, last_login, failed_attempts, locked_until FROM admins WHERE locked_until > ? ORDER BY locked_until`)
	if err != nil { return nil, err }
	var accounts []Account
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, now.Unix())
		if err != nil {
			return err
		}
		for rows.Next() {
			var account Account
			var createdAt, lastLogin, lockedUntil any
			if err := rows.Scan(&account.ID, &account.Username, &account.PasswordHash, &account.Email, &account.Role, &account.Enabled, &createdAt, &lastLogin, &account.FailedAttempts, &lockedUntil); err != nil {
				return err
			}
			account.CreatedAt = decodeTime(createdAt)
			account.LastLogin = decodeTime(lastLogin)
			account.LockedUntil = decodeTime(lockedUntil)
			accounts = append(accounts, account)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		permanentQuery, err := adminTxSQL(r.db.GetType(), `SELECT admins.id, admins.username, admins.password, admins.email, admins.role, admins.enabled, admins.created_at, admins.last_login, admins.failed_attempts, admins.locked_until FROM admins JOIN account_locks ON account_locks.account_id = admins.id WHERE account_locks.account_kind = 'admin' ORDER BY admins.id`)
		if err != nil { return err }
		permanentRows, err := read.Query(permanentQuery)
		if err != nil { return err }
		defer func() { _ = permanentRows.Close() }()
		for permanentRows.Next() {
			var account Account
			var createdAt, lastLogin, lockedUntil any
			if err := permanentRows.Scan(&account.ID, &account.Username, &account.PasswordHash, &account.Email, &account.Role, &account.Enabled, &createdAt, &lastLogin, &account.FailedAttempts, &lockedUntil); err != nil { return err }
			account.CreatedAt = decodeTime(createdAt)
			account.LastLogin = decodeTime(lastLogin)
			account.LockedUntil = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
			accounts = append(accounts, account)
		}
		return permanentRows.Err()
	})
	return accounts, err
}

func (r *Repository) Unlock(ctx context.Context, id int) error {
	return r.db.WriteForTable(ctx, "login_failures", func(tx *sql.Tx) error {
		if _, err := adminTxExec(ctx, tx, r.db.GetType(), `UPDATE admins SET failed_attempts = 0, locked_until = 0 WHERE id = ?`, id); err != nil {
			return err
		}
		for _, query := range []string{
			`DELETE FROM account_locks WHERE account_kind = 'admin' AND account_id = ?`,
			`DELETE FROM login_failures WHERE account_kind = 'admin' AND account_id = ?`,
		} {
			if _, err := adminTxExec(ctx, tx, r.db.GetType(), query, id); err != nil { return err }
		}
		return nil
	})
}

func (r *Repository) ChangeAccountStatus(ctx context.Context, actorID int, username, status string) (int, string, bool, error) {
	var targetID int
	var targetName string
	var changed bool
	err := r.db.WriteForTable(ctx, "admins", func(tx *sql.Tx) error {
		actorQuery, err := adminTxSQL(r.db.GetType(), `SELECT enabled FROM admins WHERE id = ?`)
		if err != nil {
			return err
		}
		var actorEnabled bool
		if err := tx.QueryRowContext(ctx, actorQuery, actorID).Scan(&actorEnabled); err != nil || !actorEnabled {
			return ErrAdminActorInactive
		}
		query, err := adminTxSQL(r.db.GetType(), `SELECT id, username, enabled FROM admins WHERE username = ?`)
		if err != nil {
			return err
		}
		var enabled bool
		if err := tx.QueryRowContext(ctx, query, username).Scan(&targetID, &targetName, &enabled); err != nil {
			if err == sql.ErrNoRows {
				return ErrAdminNotFound
			}
			return fmt.Errorf("load administrator lifecycle target: %w", err)
		}
		if targetID == actorID {
			return ErrAdminSelfManage
		}
		wantEnabled := status == "active"
		if enabled == wantEnabled {
			return nil
		}
		if !wantEnabled {
			query, err = adminTxSQL(r.db.GetType(), `SELECT COUNT(*) FROM admins WHERE enabled = ?`)
			if err != nil {
				return err
			}
			var active int
			if err := tx.QueryRowContext(ctx, query, true).Scan(&active); err != nil {
				return fmt.Errorf("count active administrators: %w", err)
			}
			if active <= 1 {
				return ErrFinalActiveAdmin
			}
		}
		query, err = adminTxSQL(r.db.GetType(), `UPDATE admins SET enabled = ?, updated_at = ? WHERE id = ?`)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, query, wantEnabled, time.Now().UTC().Unix(), targetID); err != nil {
			return fmt.Errorf("update administrator status: %w", err)
		}
		changed = true
		return nil
	})
	return targetID, targetName, changed, err
}

func (r *Repository) DeleteAccount(ctx context.Context, actorID int, username string) (string, int, bool, error) {
	var targetID int
	var targetName string
	var changed bool
	err := r.db.WriteForTable(ctx, "admins", func(tx *sql.Tx) error {
		actorQuery, err := adminTxSQL(r.db.GetType(), `SELECT enabled FROM admins WHERE id = ?`)
		if err != nil {
			return err
		}
		var actorEnabled bool
		if err := tx.QueryRowContext(ctx, actorQuery, actorID).Scan(&actorEnabled); err != nil || !actorEnabled {
			return ErrAdminActorInactive
		}
		query, err := adminTxSQL(r.db.GetType(), `SELECT id, username, role, enabled FROM admins WHERE username = ?`)
		if err != nil {
			return err
		}
		var role string
		var enabled bool
		if err := tx.QueryRowContext(ctx, query, username).Scan(&targetID, &targetName, &role, &enabled); err != nil {
			if err == sql.ErrNoRows {
				return ErrAdminNotFound
			}
			return fmt.Errorf("load administrator for deletion: %w", err)
		}
		if role == "superadmin" {
			return ErrPrimaryAdmin
		}
		if targetID == actorID {
			return ErrAdminSelfManage
		}
		if enabled {
			query, err = adminTxSQL(r.db.GetType(), `SELECT COUNT(*) FROM admins WHERE enabled = ?`)
			if err != nil {
				return err
			}
			var active int
			if err := tx.QueryRowContext(ctx, query, true).Scan(&active); err != nil {
				return fmt.Errorf("count active administrators before deletion: %w", err)
			}
			if active <= 1 {
				return ErrFinalActiveAdmin
			}
		}
		query, err = adminTxSQL(r.db.GetType(), `DELETE FROM admins WHERE id = ?`)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, query, targetID)
		if err != nil {
			return fmt.Errorf("delete administrator account: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		changed = rows == 1
		return nil
	})
	return targetName, targetID, changed, err
}

func (r *Repository) RevokeSessions(ctx context.Context, adminID int) (int64, error) {
	var active int64
	err := r.db.WriteForTable(ctx, "admin_sessions", func(tx *sql.Tx) error {
		query, err := adminTxSQL(r.db.GetType(), `SELECT COUNT(*) FROM admin_sessions WHERE admin_id = ? AND expires_at > ?`)
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, query, adminID, time.Now().UTC().Unix()).Scan(&active); err != nil {
			return fmt.Errorf("count active administrator sessions: %w", err)
		}
		query, err = adminTxSQL(r.db.GetType(), `DELETE FROM admin_sessions WHERE admin_id = ?`)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, query, adminID); err != nil {
			return fmt.Errorf("revoke administrator sessions: %w", err)
		}
		return nil
	})
	return active, err
}

func (r *Repository) RevokeTokens(ctx context.Context, adminID int) error {
	return r.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		query, err := adminTxSQL(r.db.GetType(), `DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, query, adminID); err != nil {
			return fmt.Errorf("revoke administrator API tokens: %w", err)
		}
		return nil
	})
}

func scanAccount(row *sql.Row) (*Account, error) {
	var account Account
	var createdAt, lastLogin, lockedUntil any
	if err := row.Scan(&account.ID, &account.Username, &account.PasswordHash, &account.Email, &account.Role, &account.Enabled, &createdAt, &lastLogin, &account.FailedAttempts, &lockedUntil, &account.PasswordChangedAt, &account.MustChangePassword); err != nil {
		return nil, err
	}
	account.CreatedAt = decodeTime(createdAt)
	account.LastLogin = decodeTime(lastLogin)
	account.LockedUntil = decodeTime(lockedUntil)
	return &account, nil
}

func decodeTime(raw any) time.Time {
	switch value := raw.(type) {
	case int64:
		if value == 0 {
			return time.Time{}
		}
		return time.Unix(value, 0).UTC()
	case []byte:
		return decodeTime(string(value))
	case string:
		if value == "" {
			return time.Time{}
		}
		if unix, err := strconv.ParseInt(value, 10, 64); err == nil {
			return time.Unix(unix, 0).UTC()
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05"} {
			if parsed, err := time.Parse(layout, value); err == nil {
				return parsed.UTC()
			}
		}
	}
	return time.Time{}
}
