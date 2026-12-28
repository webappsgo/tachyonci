package user

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

// hashAPIToken returns the SHA-256 hex digest of an API token. API tokens are
// already high-entropy random values, so a single unsalted SHA-256 round is the
// correct storage form (AI.md PART 11 - never store plaintext tokens).
func hashAPIToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Repository handles user data operations
type Repository struct {
	db *database.Database
}

type resolvedUserRow struct {
	row *sql.Row
	err error
}

func (row resolvedUserRow) Scan(dest ...any) error {
	if row.err != nil {
		return row.err
	}
	return row.row.Scan(dest...)
}

func userTxSQL(dialect, query string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(dialect, query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(dialect, resolved), nil
}

func userTxExec(ctx context.Context, tx *sql.Tx, dialect, query string, args ...any) (sql.Result, error) {
	query, err := userTxSQL(dialect, query)
	if err != nil {
		return nil, err
	}
	return tx.ExecContext(ctx, query, args...)
}

func userTxQuery(ctx context.Context, tx *sql.Tx, dialect, query string, args ...any) (*sql.Rows, error) {
	query, err := userTxSQL(dialect, query)
	if err != nil {
		return nil, err
	}
	return tx.QueryContext(ctx, query, args...)
}

func userTxQueryRow(ctx context.Context, tx *sql.Tx, dialect, query string, args ...any) resolvedUserRow {
	query, err := userTxSQL(dialect, query)
	if err != nil {
		return resolvedUserRow{err: err}
	}
	return resolvedUserRow{row: tx.QueryRowContext(ctx, query, args...)}
}

// NewRepository creates a new user repository
func NewRepository(db *database.Database) *Repository {
	return &Repository{db: db}
}

func (r *Repository) readUser(ctx context.Context, query string, args ...any) (*User, error) {
	query, err := userTxSQL(r.db.GetType(), query)
	if err != nil {
		return nil, err
	}
	user := &User{}
	var roleID sql.NullInt64
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, args...).Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.IsAdmin, &user.CreatedAt, &roleID, &user.PasswordChangedAt, &user.MustChangePassword)
	})
	if err != nil {
		return nil, err
	}
	if roleID.Valid {
		roleQuery, err := userTxSQL(r.db.GetType(), `SELECT name FROM server_roles WHERE id = ?`)
		if err != nil {
			return nil, err
		}
		err = r.db.Read(ctx, func(read database.ReadQuerier) error {
			return read.QueryRow(roleQuery, roleID.Int64).Scan(&user.Role)
		})
		if err != nil {
			return nil, fmt.Errorf("read user role: %w", err)
		}
	}
	return user, nil
}

func (r *Repository) LoginLockedUntil(ctx context.Context, userID int, now time.Time) (time.Time, error) {
	return r.AccountLockoutUntil(ctx, "user", userID, now)
}

func (r *Repository) RecordLoginFailure(ctx context.Context, userID int, now time.Time, cfg LockoutConfig) (time.Time, error) {
	return r.RecordAccountLoginFailure(ctx, "user", userID, now, cfg)
}

func (r *Repository) AccountLockoutUntil(ctx context.Context, accountKind string, accountID int, now time.Time) (time.Time, error) {
	table, err := accountTable(accountKind)
	if err != nil {
		return time.Time{}, err
	}
	query, err := userTxSQL(r.db.GetType(), `SELECT locked_until FROM `+table+` WHERE id = ?`)
	if err != nil {
		return time.Time{}, err
	}
	var raw sql.NullInt64
	if err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, accountID).Scan(&raw)
	}); err != nil {
		if err == sql.ErrNoRows {
			return time.Time{}, nil
		}
		return time.Time{}, err
	}
	if raw.Valid && raw.Int64 > now.Unix() {
		return time.Unix(raw.Int64, 0).UTC(), nil
	}
	if raw.Valid && raw.Int64 > 0 {
		clear, err := userTxSQL(r.db.GetType(), `UPDATE `+table+` SET locked_until = 0 WHERE id = ? AND locked_until = ?`)
		if err != nil {
			return time.Time{}, err
		}
		if err := r.db.WriteForTable(ctx, table, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, clear, accountID, raw.Int64)
			return err
		}); err != nil {
			return time.Time{}, err
		}
	}
	lockQuery, err := userTxSQL(r.db.GetType(), `SELECT 1 FROM account_locks WHERE account_kind = ? AND account_id = ?`)
	if err != nil {
		return time.Time{}, err
	}
	var exists int
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(lockQuery, accountKind, accountID).Scan(&exists)
	})
	if err == sql.ErrNoRows {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), nil
}

func accountTable(accountKind string) (string, error) {
	switch accountKind {
	case "user":
		return "users", nil
	case "admin":
		return "admins", nil
	default:
		return "", fmt.Errorf("unsupported account kind %q", accountKind)
	}
}

func (r *Repository) RecordAccountLoginFailure(ctx context.Context, accountKind string, accountID int, now time.Time, cfg LockoutConfig) (time.Time, error) {
	table, err := accountTable(accountKind)
	if err != nil {
		return time.Time{}, err
	}
	var until time.Time
	err = r.db.WriteForTable(ctx, "login_failures", func(tx *sql.Tx) error {
		if _, err := userTxExec(ctx, tx, r.db.GetType(), `INSERT INTO login_failures (account_kind, account_id, created_at) VALUES (?, ?, ?)`, accountKind, accountID, now.UTC().Unix()); err != nil {
			return err
		}
		var count15, count60, count24 int
		countQuery := `SELECT COUNT(*) FROM login_failures WHERE account_kind = ? AND account_id = ? AND created_at >= ?`
		for _, window := range []struct {
			duration time.Duration
			target   *int
		}{{cfg.SoftWindow, &count15}, {cfg.HardWindow, &count60}, {cfg.PermanentWindow, &count24}} {
			if err := userTxQueryRow(ctx, tx, r.db.GetType(), countQuery, accountKind, accountID, now.Add(-window.duration).Unix()).Scan(window.target); err != nil {
				return err
			}
		}
		switch {
		case count24 >= cfg.PermanentAttempts:
			until = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
		case count60 >= cfg.HardAttempts:
			until = now.Add(cfg.HardDuration)
		case count15 >= cfg.SoftAttempts:
			until = now.Add(cfg.SoftDuration)
		}
		value := until.Unix()
		if until.IsZero() || until.Year() == 9999 {
			value = 0
		}
		if _, err := userTxExec(ctx, tx, r.db.GetType(), `UPDATE `+table+` SET failed_attempts = failed_attempts + 1, locked_until = ? WHERE id = ?`, value, accountID); err != nil {
			return err
		}
		if until.Year() == 9999 {
			upsert := `INSERT INTO account_locks (account_kind, account_id) VALUES (?, ?) ON CONFLICT(account_kind, account_id) DO NOTHING`
			switch r.db.GetType() {
			case "mysql", "mariadb":
				upsert = `INSERT INTO account_locks (account_kind, account_id) VALUES (?, ?) ON DUPLICATE KEY UPDATE account_id = VALUES(account_id)`
			case "mssql", "sqlserver":
				upsert = `MERGE INTO account_locks AS target USING (VALUES (?, ?)) AS source (account_kind, account_id) ON target.account_kind = source.account_kind AND target.account_id = source.account_id WHEN NOT MATCHED THEN INSERT (account_kind, account_id) VALUES (source.account_kind, source.account_id);`
			}
			if _, err := userTxExec(ctx, tx, r.db.GetType(), upsert, accountKind, accountID); err != nil {
				return err
			}
		}
		if accountKind == "user" {
			_, err := userTxExec(ctx, tx, r.db.GetType(), `INSERT INTO user_activity (user_id, event_type, created_at, result) VALUES (?, 'login', ?, 'failure')`, accountID, now.UTC().Unix())
			return err
		}
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	return until, nil
}

func (r *Repository) RecordLoginActivity(ctx context.Context, userID int, result string, now time.Time) error {
	if userID < 1 || (result != "success" && result != "failure") {
		return fmt.Errorf("invalid user login activity")
	}
	return r.db.WriteForTable(ctx, "user_activity", func(tx *sql.Tx) error {
		_, err := userTxExec(ctx, tx, r.db.GetType(), `INSERT INTO user_activity (user_id, event_type, created_at, result) VALUES (?, 'login', ?, ?)`, userID, now.UTC().Unix(), result)
		return err
	})
}

func (r *Repository) ClearLoginFailures(ctx context.Context, userID int) error {
	return r.ClearAccountLoginFailures(ctx, "user", userID)
}

func (r *Repository) ClearAccountLoginFailures(ctx context.Context, accountKind string, accountID int) error {
	return r.db.WriteForTable(ctx, "login_failures", func(tx *sql.Tx) error {
		return r.ClearAccountLoginFailuresTx(ctx, tx, accountKind, accountID)
	})
}

func (r *Repository) ClearAccountLoginFailuresTx(ctx context.Context, tx *sql.Tx, accountKind string, accountID int) error {
	table, err := accountTable(accountKind)
	if err != nil {
		return err
	}
	if _, err := userTxExec(ctx, tx, r.db.GetType(), `UPDATE `+table+` SET failed_attempts = 0, locked_until = 0 WHERE id = ?`, accountID); err != nil {
		return err
	}
	if _, err := userTxExec(ctx, tx, r.db.GetType(), `DELETE FROM account_locks WHERE account_kind = ? AND account_id = ?`, accountKind, accountID); err != nil {
		return err
	}
	_, err = userTxExec(ctx, tx, r.db.GetType(), `DELETE FROM login_failures WHERE account_kind = ? AND account_id = ?`, accountKind, accountID)
	return err
}

func (r *Repository) CleanupLoginFailures(ctx context.Context, before time.Time) error {
	return r.db.WriteForTable(ctx, "login_failures", func(tx *sql.Tx) error {
		_, err := userTxExec(ctx, tx, r.db.GetType(), `DELETE FROM login_failures WHERE created_at < ?`, before.UTC().Unix())
		return err
	})
}

type LockedAccount struct {
	Kind        string    `json:"kind"`
	ID          int       `json:"id"`
	LockedUntil time.Time `json:"locked_until"`
}

func (r *Repository) ListLockedAccounts(ctx context.Context, now time.Time) ([]LockedAccount, error) {
	query, err := userTxSQL(r.db.GetType(), `SELECT account_id FROM account_locks WHERE account_kind = 'user' ORDER BY account_id`)
	if err != nil {
		return nil, err
	}
	var result []LockedAccount
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int
			if err := rows.Scan(&id); err != nil {
				return err
			}
			until := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
			result = append(result, LockedAccount{Kind: "user", ID: id, LockedUntil: until})
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		timedQuery, err := userTxSQL(r.db.GetType(), `SELECT id, locked_until FROM users WHERE locked_until > ? ORDER BY locked_until`)
		if err != nil {
			return err
		}
		timedRows, err := read.Query(timedQuery, now.UTC().Unix())
		if err != nil {
			return err
		}
		defer func() { _ = timedRows.Close() }()
		for timedRows.Next() {
			var id int
			var raw int64
			if err := timedRows.Scan(&id, &raw); err != nil {
				return err
			}
			result = append(result, LockedAccount{Kind: "user", ID: id, LockedUntil: time.Unix(raw, 0).UTC()})
		}
		return timedRows.Err()
	})
	return result, err
}

func (r *Repository) Unlock(ctx context.Context, userID int) error {
	return r.ClearLoginFailures(ctx, userID)
}

// Create creates a new user. The raw API token on the user is hashed before
// storage and stays on the in-memory struct so the caller can show it once.
func (r *Repository) Create(ctx context.Context, user *User) error {
	user.CreatedAt = time.Now()
	if user.PasswordHash != "" && user.PasswordChangedAt == 0 {
		user.PasswordChangedAt = user.CreatedAt.UTC().Unix()
	}
	if user.Role == "" {
		user.Role = "user"
	}
	roleID, err := r.roleID(ctx, user.Role)
	if err != nil {
		return err
	}
	tokenHash := hashAPIToken(user.APIToken)
	query := `INSERT INTO users (username, email, password_hash, api_token_hash, is_admin, created_at, role_id, password_changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	dialect := r.db.GetType()
	returnsID := dialect == "postgres" || dialect == "postgresql" || dialect == "mssql" || dialect == "sqlserver"
	switch dialect {
	case "postgres", "postgresql":
		query += " RETURNING id"
	case "mssql", "sqlserver":
		query = `INSERT INTO users (username, email, password_hash, api_token_hash, is_admin, created_at, role_id, password_changed_at) OUTPUT INSERTED.id VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	}
	args := []any{user.Username, user.Email, user.PasswordHash, tokenHash, user.IsAdmin, user.CreatedAt, roleID, user.PasswordChangedAt}
	err = r.db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		resolved, err := userTxSQL(dialect, query)
		if err != nil {
			return err
		}
		if returnsID {
			return tx.QueryRowContext(ctx, resolved, args...).Scan(&user.ID)
		}
		result, err := tx.ExecContext(ctx, resolved, args...)
		if err != nil {
			return err
		}
		id, err := result.LastInsertId()
		user.ID = int(id)
		return err
	})
	if err != nil {
		return fmt.Errorf("failed to create user: %w", err)
	}
	return nil
}

func (r *Repository) CreateTx(ctx context.Context, tx *sql.Tx, user *User, temporaryPassword bool) error {
	if tx == nil {
		return fmt.Errorf("user creation transaction is required")
	}
	user.CreatedAt = time.Now()
	if user.PasswordHash != "" && user.PasswordChangedAt == 0 {
		user.PasswordChangedAt = user.CreatedAt.UTC().Unix()
	}
	if user.Role == "" {
		user.Role = "user"
	}
	roleID, err := roleIDTx(ctx, tx, r.db.GetType(), user.Role)
	if err != nil {
		return err
	}
	query := `INSERT INTO users (username, email, password_hash, api_token_hash, is_admin, created_at, role_id, password_changed_at, must_change_password) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" {
		query = `INSERT INTO users (username, email, password_hash, api_token_hash, is_admin, created_at, role_id, password_changed_at, must_change_password) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`
	}
	args := []any{user.Username, user.Email, user.PasswordHash, hashAPIToken(user.APIToken), user.IsAdmin, user.CreatedAt, roleID, user.PasswordChangedAt, temporaryPassword}
	if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" {
		return userTxQueryRow(ctx, tx, r.db.GetType(), query, args...).Scan(&user.ID)
	}
	result, err := userTxExec(ctx, tx, r.db.GetType(), query, args...)
	if err != nil {
		return fmt.Errorf("failed to create user: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("failed to get user ID: %w", err)
	}
	user.ID = int(id)
	return nil
}

// GetByID retrieves a user by ID
func (r *Repository) GetByID(ctx context.Context, id int) (*User, error) {
	user, err := r.readUser(ctx, `SELECT id, username, email, password_hash, is_admin, created_at, role_id, password_changed_at, must_change_password FROM users WHERE id = ?`, id)
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}
	return user, nil
}

// GetByUsername retrieves a user by username
func (r *Repository) GetByUsername(ctx context.Context, username string) (*User, error) {
	user, err := r.readUser(ctx, `SELECT id, username, email, password_hash, is_admin, created_at, role_id, password_changed_at, must_change_password FROM users WHERE username = ? AND account_status = 'active'`, username)
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	return user, nil
}

// GetByEmail retrieves a user by email
func (r *Repository) GetByEmail(ctx context.Context, email string) (*User, error) {
	user, err := r.readUser(ctx, `SELECT id, username, email, password_hash, is_admin, created_at, role_id, password_changed_at, must_change_password FROM users WHERE email = ? AND account_status = 'active'`, email)
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	return user, nil
}

// GetByAPIToken retrieves a user by the SHA-256 hash of the presented API
// token. The plaintext token is never stored, so it is hashed on lookup.
func (r *Repository) GetByAPIToken(ctx context.Context, token string) (*User, error) {
	user, err := r.readUser(ctx, `SELECT id, username, email, password_hash, is_admin, created_at, role_id, password_changed_at, must_change_password FROM users WHERE api_token_hash = ? AND account_status = 'active'`, hashAPIToken(token))
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	return user, nil
}

// List retrieves all users
func (r *Repository) List(ctx context.Context) ([]*User, error) {
	query, err := userTxSQL(r.db.GetType(), `SELECT id, username, email, password_hash, is_admin, created_at, role_id, password_changed_at, must_change_password FROM users ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	var users []*User
	roleIDs := make([]sql.NullInt64, 0)
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query)
		if err != nil {
			return fmt.Errorf("failed to list users: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			user := &User{}
			var roleID sql.NullInt64
			if err := rows.Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.IsAdmin, &user.CreatedAt, &roleID, &user.PasswordChangedAt, &user.MustChangePassword); err != nil {
				return fmt.Errorf("failed to scan user: %w", err)
			}
			users = append(users, user)
			roleIDs = append(roleIDs, roleID)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	roleQuery, err := userTxSQL(r.db.GetType(), `SELECT id, name FROM server_roles`)
	if err != nil {
		return nil, err
	}
	roles := make(map[int64]string)
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(roleQuery)
		if err != nil {
			return fmt.Errorf("list user roles: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id int64
			var name string
			if err := rows.Scan(&id, &name); err != nil {
				return err
			}
			roles[id] = name
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	for index, roleID := range roleIDs {
		if roleID.Valid {
			users[index].Role = roles[roleID.Int64]
		}
	}
	return users, nil
}

// Update updates a user. The API token hash is only rewritten when the caller
// supplies a freshly generated raw token, since reads never load it back.
func (r *Repository) Update(ctx context.Context, user *User) error {
	existing, err := r.GetByID(ctx, user.ID)
	if err != nil {
		return fmt.Errorf("read user before update: %w", err)
	}
	if existing.PasswordHash != user.PasswordHash {
		return fmt.Errorf("password hash updates must use the password service")
	}
	query := `UPDATE users SET email = ?, is_admin = ? WHERE id = ?`
	args := []interface{}{user.Email, user.IsAdmin, user.ID}

	if user.APIToken != "" {
		query = `UPDATE users SET email = ?, is_admin = ?, api_token_hash = ? WHERE id = ?`
		args = []interface{}{user.Email, user.IsAdmin, hashAPIToken(user.APIToken), user.ID}
	}

	err = r.db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		_, err := userTxExec(ctx, tx, r.db.GetType(), query, args...)
		return err
	})

	if err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}

	return nil
}

// Delete deletes a user
func (r *Repository) Delete(ctx context.Context, id int) error {
	query := `DELETE FROM users WHERE id = ?`
	err := r.db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		_, err := userTxExec(ctx, tx, r.db.GetType(), query, id)
		return err
	})
	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}

	return nil
}

func (r *Repository) SetAccountStatus(ctx context.Context, id int, status string) error {
	if status != "active" && status != "disabled" && status != "pending_verification" {
		return fmt.Errorf("invalid user account status")
	}
	query := `UPDATE users SET account_status = ? WHERE id = ? AND is_admin = 0 AND account_status <> 'deleted'`
	if isPostgresUserDB(r.db.GetType()) {
		query = `UPDATE users SET account_status = ? WHERE id = ? AND is_admin = FALSE AND account_status <> 'deleted'`
	}
	return r.db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		result, err := userTxExec(ctx, tx, r.db.GetType(), query, status, id)
		if err != nil {
			return fmt.Errorf("update user account status: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read user account status update result: %w", err)
		}
		if changed == 0 && (r.db.GetType() == "mysql" || r.db.GetType() == "mariadb") {
			var current string
			if err := userTxQueryRow(ctx, tx, r.db.GetType(), `SELECT account_status FROM users WHERE id = ? AND is_admin = 0`, id).Scan(&current); err != nil || current != status {
				return ErrUserNotFound
			}
		} else if changed != 1 {
			return ErrUserNotFound
		}
		if status == "disabled" {
			now := time.Now().UTC().Unix()
			if _, err := userTxExec(ctx, tx, r.db.GetType(), `UPDATE user_sessions SET expires_at = ? WHERE user_id = ? AND expires_at > ?`, now, id, now); err != nil {
				return fmt.Errorf("revoke disabled user sessions: %w", err)
			}
		}
		return nil
	})
}

func (r *Repository) SoftDelete(ctx context.Context, id int, now time.Time) (time.Time, error) {
	purgeAfter := now.UTC().Add(30 * 24 * time.Hour)
	query := `UPDATE users SET account_status = 'deleted', deleted_at = ?, purge_after = ? WHERE id = ? AND is_admin = 0 AND account_status <> 'deleted'`
	if isPostgresUserDB(r.db.GetType()) {
		query = `UPDATE users SET account_status = 'deleted', deleted_at = ?, purge_after = ? WHERE id = ? AND is_admin = FALSE AND account_status <> 'deleted'`
	}
	err := r.db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		result, err := userTxExec(ctx, tx, r.db.GetType(), query, now.UTC().Unix(), purgeAfter.Unix(), id)
		if err != nil {
			return fmt.Errorf("soft delete user: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read soft delete result: %w", err)
		}
		if changed != 1 {
			return ErrUserNotFound
		}
		if _, err := userTxExec(ctx, tx, r.db.GetType(), `UPDATE user_sessions SET expires_at = ? WHERE user_id = ? AND expires_at > ?`, now.UTC().Unix(), id, now.UTC().Unix()); err != nil {
			return fmt.Errorf("revoke soft-deleted user sessions: %w", err)
		}
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	return purgeAfter, nil
}

// Count returns the total number of users
func (r *Repository) Count(ctx context.Context) (int, error) {
	query, err := userTxSQL(r.db.GetType(), `SELECT COUNT(*) FROM users`)
	if err != nil {
		return 0, err
	}
	var count int
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query).Scan(&count)
	})
	if err != nil {
		return 0, fmt.Errorf("failed to count users: %w", err)
	}

	return count, nil
}

// UsernameExists checks if a username already exists
func (r *Repository) UsernameExists(ctx context.Context, username string) (bool, error) {
	query, err := userTxSQL(r.db.GetType(), `SELECT COUNT(*) FROM users WHERE username = ?`)
	if err != nil {
		return false, err
	}
	var count int
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, username).Scan(&count)
	})
	if err != nil {
		return false, fmt.Errorf("failed to check username: %w", err)
	}

	return count > 0, nil
}

// EmailExists checks if an email already exists
func (r *Repository) EmailExists(ctx context.Context, email string) (bool, error) {
	query, err := userTxSQL(r.db.GetType(), `SELECT COUNT(*) FROM users WHERE email = ?`)
	if err != nil {
		return false, err
	}
	var count int
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, email).Scan(&count)
	})
	if err != nil {
		return false, fmt.Errorf("failed to check email: %w", err)
	}

	return count > 0, nil
}
