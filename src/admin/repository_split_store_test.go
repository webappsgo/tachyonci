package admin

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func newFileBackedAdminRepository(t *testing.T) (*database.Database, string) {
	t.Helper()

	serverPath := filepath.Join(t.TempDir(), "server.db")
	db, err := database.New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: serverPath, MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatalf("open file-backed database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, filepath.Join(filepath.Dir(serverPath), "users.db")
}

func readFileBackedAdmin(t *testing.T, usersPath string, id int) (string, string) {
	t.Helper()

	store, err := database.OpenSQLiteReadOnlyStore(usersPath, 1)
	if err != nil {
		t.Fatalf("open users.db for verification: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var username, email string
	if err := store.Read(context.Background(), func(query database.ReadQuerier) error {
		return query.QueryRow("SELECT username, email FROM admins WHERE id = ?", id).Scan(&username, &email)
	}); err != nil {
		t.Fatalf("read administrator from users.db: %v", err)
	}
	return username, email
}

func TestAdminCountSQLUsesCanonicalAccountTable(t *testing.T) {
	tests := []struct {
		dialect string
		want    string
	}{
		{dialect: "sqlite", want: "SELECT COUNT(*) FROM admins"},
		{dialect: "postgres", want: "SELECT COUNT(*) FROM usr_admins"},
		{dialect: "mysql", want: "SELECT COUNT(*) FROM usr_admins"},
		{dialect: "mssql", want: "SELECT COUNT(*) FROM dbo.usr_admins"},
	}
	for _, test := range tests {
		t.Run(test.dialect, func(t *testing.T) {
			got, err := adminCountSQL(test.dialect)
			if err != nil {
				t.Fatalf("resolve administrator count query: %v", err)
			}
			if got != test.want {
				t.Fatalf("administrator count query = %q, want %q", got, test.want)
			}
		})
	}
}

func TestAdminCountReadsUsersStore(t *testing.T) {
	ctx := context.Background()
	db, _ := newFileBackedAdminRepository(t)
	repository := NewRepository(db)

	count, err := repository.Count(ctx)
	if err != nil || count != 0 {
		t.Fatalf("empty administrator count = %d, %v; want 0, nil", count, err)
	}
	if err := repository.Create(ctx, &Account{
		Username:     "count-admin",
		PasswordHash: "hash",
		Email:        "count@example.test",
		Role:         "superadmin",
	}); err != nil {
		t.Fatalf("create administrator: %v", err)
	}
	count, err = repository.Count(ctx)
	if err != nil || count != 1 {
		t.Fatalf("administrator count after create = %d, %v; want 1, nil", count, err)
	}
}

func TestAdminCreateWritesToUsersStore(t *testing.T) {
	ctx := context.Background()
	db, usersPath := newFileBackedAdminRepository(t)
	repository := NewRepository(db)
	account := &Account{Username: "create-admin", PasswordHash: "hash", Email: "create@example.test", Role: "superadmin"}

	if err := repository.Create(ctx, account); err != nil {
		t.Fatalf("create administrator in users store: %v", err)
	}
	if account.ID == 0 {
		t.Fatal("create administrator did not assign an ID")
	}
	username, email := readFileBackedAdmin(t, usersPath, account.ID)
	if username != account.Username || email != account.Email {
		t.Fatalf("administrator in users.db = (%q, %q), want (%q, %q)", username, email, account.Username, account.Email)
	}
}

func TestAdminEmailUpdateWritesToUsersStore(t *testing.T) {
	ctx := context.Background()
	db, usersPath := newFileBackedAdminRepository(t)
	repository := NewRepository(db)
	account := &Account{Username: "email-admin", PasswordHash: "hash", Email: "old@example.test", Role: "superadmin"}
	if err := repository.Create(ctx, account); err != nil {
		t.Fatalf("seed administrator: %v", err)
	}

	if err := repository.UpdateEmail(ctx, account.ID, "new@example.test"); err != nil {
		t.Fatalf("update administrator email in users store: %v", err)
	}
	username, email := readFileBackedAdmin(t, usersPath, account.ID)
	if username != account.Username || email != "new@example.test" {
		t.Fatalf("administrator in users.db = (%q, %q), want (%q, %q)", username, email, account.Username, "new@example.test")
	}
}

func TestDeleteUnconfiguredPrimaryWritesToUsersStore(t *testing.T) {
	ctx := context.Background()
	db, usersPath := newFileBackedAdminRepository(t)
	repository := NewRepository(db)
	account := &Account{Username: "setup-admin", PasswordHash: "hash", Email: "setup@example.test", Role: "superadmin"}
	if err := repository.Create(ctx, account); err != nil {
		t.Fatalf("seed administrator: %v", err)
	}

	if err := repository.DeleteUnconfiguredPrimary(ctx, account.ID); err != nil {
		t.Fatalf("delete unconfigured primary from users store: %v", err)
	}
	store, err := database.OpenSQLiteReadOnlyStore(usersPath, 1)
	if err != nil {
		t.Fatalf("open users.db for verification: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var count int
	if err := store.Read(ctx, func(query database.ReadQuerier) error {
		return query.QueryRow("SELECT COUNT(*) FROM admins WHERE id = ?", account.ID).Scan(&count)
	}); err != nil {
		t.Fatalf("count administrators in users.db: %v", err)
	}
	if count != 0 {
		t.Fatalf("administrator row count in users.db = %d, want 0", count)
	}
}

func TestCreateAPITokenWritesToUsersStore(t *testing.T) {
	ctx := context.Background()
	db, usersPath := newFileBackedAdminRepository(t)
	repository := NewRepository(db)
	account := &Account{Username: "token-admin", PasswordHash: "hash", Email: "token@example.test", Role: "superadmin"}
	if err := repository.Create(ctx, account); err != nil {
		t.Fatalf("seed administrator: %v", err)
	}

	if err := repository.CreateAPIToken(ctx, account.ID, "deployment", "token-hash", "tok_prefix", "read"); err != nil {
		t.Fatalf("create API token in users store: %v", err)
	}
	store, err := database.OpenSQLiteReadOnlyStore(usersPath, 1)
	if err != nil {
		t.Fatalf("open users.db for verification: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var ownerID int
	var tokenName, tokenHash string
	if err := store.Read(ctx, func(query database.ReadQuerier) error {
		return query.QueryRow("SELECT owner_id, name, token_hash FROM tokens WHERE token_hash = ?", "token-hash").Scan(&ownerID, &tokenName, &tokenHash)
	}); err != nil {
		t.Fatalf("read API token from users.db: %v", err)
	}
	if ownerID != account.ID || tokenName != "deployment" || tokenHash != "token-hash" {
		t.Fatalf("API token in users.db = (%d, %q, %q), want (%d, %q, %q)", ownerID, tokenName, tokenHash, account.ID, "deployment", "token-hash")
	}
}

func TestRecordLoginFailureWritesToUsersStore(t *testing.T) {
	ctx := context.Background()
	db, usersPath := newFileBackedAdminRepository(t)
	repository := NewRepository(db)
	account := &Account{Username: "failure-admin", PasswordHash: "hash", Email: "failure@example.test", Role: "superadmin"}
	if err := repository.Create(ctx, account); err != nil {
		t.Fatalf("seed administrator: %v", err)
	}

	if err := repository.RecordLoginFailure(ctx, account); err != nil {
		t.Fatalf("record login failure in users store: %v", err)
	}
	store, err := database.OpenSQLiteReadOnlyStore(usersPath, 1)
	if err != nil {
		t.Fatalf("open users.db for verification: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var attempts int
	if err := store.Read(ctx, func(query database.ReadQuerier) error {
		return query.QueryRow("SELECT failed_attempts FROM admins WHERE id = ?", account.ID).Scan(&attempts)
	}); err != nil {
		t.Fatalf("read login failure count from users.db: %v", err)
	}
	if attempts != 1 {
		t.Fatalf("failed_attempts in users.db = %d, want 1", attempts)
	}
	var failures, permanentLocks int
	if err := store.Read(ctx, func(query database.ReadQuerier) error {
		if err := query.QueryRow(`SELECT COUNT(*) FROM login_failures WHERE account_kind = 'admin' AND account_id = ?`, account.ID).Scan(&failures); err != nil {
			return err
		}
		return query.QueryRow(`SELECT COUNT(*) FROM account_locks WHERE account_kind = 'admin' AND account_id = ?`, account.ID).Scan(&permanentLocks)
	}); err != nil {
		t.Fatalf("read administrator lockout history from users.db: %v", err)
	}
	if failures != 1 || permanentLocks != 0 {
		t.Fatalf("admin lockout history in users.db = (%d, %d), want (1, 0)", failures, permanentLocks)
	}
}

func TestAdminPermanentLockUsesCanonicalHistoryAndUnlockClearsBothTables(t *testing.T) {
	ctx := context.Background()
	db, usersPath := newFileBackedAdminRepository(t)
	repository := NewRepository(db)
	account := &Account{Username: "permanent-lock-admin", PasswordHash: "hash", Email: "permanent-lock@example.test", Role: "superadmin"}
	if err := repository.Create(ctx, account); err != nil {
		t.Fatal(err)
	}
	cfg := users.LockoutConfig{SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute, HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour, PermanentAttempts: 15, PermanentWindow: 24 * time.Hour}
	now := time.Now().UTC()
	for attempt := 0; attempt < cfg.PermanentAttempts; attempt++ {
		if _, err := repository.RecordLoginFailureWithConfig(ctx, account.ID, now, cfg); err != nil {
			t.Fatalf("record admin failure %d: %v", attempt+1, err)
		}
	}
	lockedUntil, err := repository.LoginLockedUntil(ctx, account.ID, now)
	if err != nil || lockedUntil.Year() != 9999 {
		t.Fatalf("admin permanent lock = (%v, %v), want year 9999", lockedUntil, err)
	}
	store, err := database.OpenSQLiteReadOnlyStore(usersPath, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var failures, locks int
	if err := store.Read(ctx, func(query database.ReadQuerier) error {
		if err := query.QueryRow(`SELECT COUNT(*) FROM login_failures WHERE account_kind = 'admin' AND account_id = ?`, account.ID).Scan(&failures); err != nil {
			return err
		}
		return query.QueryRow(`SELECT COUNT(*) FROM account_locks WHERE account_kind = 'admin' AND account_id = ?`, account.ID).Scan(&locks)
	}); err != nil {
		t.Fatal(err)
	}
	if failures != cfg.PermanentAttempts || locks != 1 {
		t.Fatalf("admin permanent-lock state = (history=%d, locks=%d), want (%d, 1)", failures, locks, cfg.PermanentAttempts)
	}
	if err := repository.Unlock(ctx, account.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(ctx, func(query database.ReadQuerier) error {
		if err := query.QueryRow(`SELECT COUNT(*) FROM login_failures WHERE account_kind = 'admin' AND account_id = ?`, account.ID).Scan(&failures); err != nil {
			return err
		}
		return query.QueryRow(`SELECT COUNT(*) FROM account_locks WHERE account_kind = 'admin' AND account_id = ?`, account.ID).Scan(&locks)
	}); err != nil {
		t.Fatal(err)
	}
	if failures != 0 || locks != 0 {
		t.Fatalf("admin unlock left lockout state (history=%d, locks=%d)", failures, locks)
	}
}

func TestAdminHardLockUsesConfiguredDuration(t *testing.T) {
	ctx := context.Background()
	db, _ := newFileBackedAdminRepository(t)
	repository := NewRepository(db)
	account := &Account{Username: "hard-lock-admin", PasswordHash: "hash", Email: "hard-lock-admin@example.test", Role: "superadmin"}
	if err := repository.Create(ctx, account); err != nil {
		t.Fatal(err)
	}
	cfg := users.LockoutConfig{SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute, HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour, PermanentAttempts: 15, PermanentWindow: 24 * time.Hour}
	now := time.Now().UTC()
	for attempt := 1; attempt <= cfg.HardAttempts; attempt++ {
		if _, err := repository.RecordLoginFailureWithConfig(ctx, account.ID, now, cfg); err != nil {
			t.Fatalf("record admin failure %d: %v", attempt, err)
		}
	}
	lockedUntil, err := repository.LoginLockedUntil(ctx, account.ID, now)
	if err != nil || lockedUntil.Unix() != now.Add(cfg.HardDuration).Unix() {
		t.Fatalf("admin hard lock = (%v, %v), want %v", lockedUntil, err, now.Add(cfg.HardDuration))
	}
}

func TestRecordLoginSuccessWritesToUsersStore(t *testing.T) {
	ctx := context.Background()
	db, usersPath := newFileBackedAdminRepository(t)
	repository := NewRepository(db)
	account := &Account{Username: "success-admin", PasswordHash: "hash", Email: "success@example.test", Role: "superadmin"}
	if err := repository.Create(ctx, account); err != nil {
		t.Fatalf("seed administrator: %v", err)
	}
	if err := repository.RecordLoginFailure(ctx, account); err != nil {
		t.Fatalf("seed failed login state: %v", err)
	}

	if err := repository.RecordLoginSuccess(ctx, account.ID); err != nil {
		t.Fatalf("record login success in users store: %v", err)
	}
	store, err := database.OpenSQLiteReadOnlyStore(usersPath, 1)
	if err != nil {
		t.Fatalf("open users.db for verification: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var attempts int
	var lastLogin int64
	if err := store.Read(ctx, func(query database.ReadQuerier) error {
		return query.QueryRow("SELECT failed_attempts, last_login FROM admins WHERE id = ?", account.ID).Scan(&attempts, &lastLogin)
	}); err != nil {
		t.Fatalf("read login success state from users.db: %v", err)
	}
	if attempts != 0 || lastLogin == 0 {
		t.Fatalf("login success state in users.db = (%d, %d), want (0, nonzero)", attempts, lastLogin)
	}
	var failures, locks int
	if err := store.Read(ctx, func(query database.ReadQuerier) error {
		if err := query.QueryRow(`SELECT COUNT(*) FROM login_failures WHERE account_kind = 'admin' AND account_id = ?`, account.ID).Scan(&failures); err != nil {
			return err
		}
		return query.QueryRow(`SELECT COUNT(*) FROM account_locks WHERE account_kind = 'admin' AND account_id = ?`, account.ID).Scan(&locks)
	}); err != nil {
		t.Fatalf("read cleared admin lockout history: %v", err)
	}
	if failures != 0 || locks != 0 {
		t.Fatalf("successful admin login left lockout state (history=%d, locks=%d)", failures, locks)
	}
}
