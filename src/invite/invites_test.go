package invite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func newInviteServiceTest(t *testing.T) (*Service, *database.Database) {
	t.Helper()
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service, err := New(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return service, db
}

func TestUserInviteIsHashedBoundAndSingleUse(t *testing.T) {
	ctx := context.Background()
	service, db := newInviteServiceTest(t)
	issued, err := service.Create(ctx, CreateRequest{Kind: User, Role: "member", Username: "alice", MaxUses: 12, CreatedBy: 4})
	if err != nil {
		t.Fatal(err)
	}
	if issued.Invite.MaxUses != 1 || issued.Invite.Username != "alice" {
		t.Fatalf("unexpected user invite: %+v", issued.Invite)
	}
	var stored string
	if err := db.QueryRow(ctx, "SELECT code_hash FROM invites WHERE id=?", issued.Invite.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(issued.Code))
	if stored != hex.EncodeToString(digest[:]) || stored == issued.Code {
		t.Fatal("invite code was not stored as a SHA-256 digest")
	}
	validated, err := service.Validate(ctx, User, issued.Code)
	if err != nil || validated.Username != "alice" {
		t.Fatalf("Validate() = (%+v, %v)", validated, err)
	}
	redeemed, err := service.Redeem(ctx, User, issued.Code)
	if err != nil || redeemed.UseCount != 1 {
		t.Fatalf("Redeem() = (%+v, %v)", redeemed, err)
	}
	if _, err := service.Redeem(ctx, User, issued.Code); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("second Redeem() error = %v, want ErrInvalidInvite", err)
	}
}

func TestFileBackedInvitesUseUsersDatabase(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(directory, "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open split SQLite databases: %v", err)
	}
	service, err := New(ctx, db)
	if err != nil {
		t.Fatalf("initialize invites: %v", err)
	}
	issued, err := service.Create(ctx, CreateRequest{Kind: User, Role: "user", Username: "alice"})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	if _, err := service.Redeem(ctx, User, issued.Code); err != nil {
		t.Fatalf("redeem invite: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close split SQLite databases: %v", err)
	}

	for _, check := range []struct {
		name      string
		wantTable bool
	}{
		{name: "users.db", wantTable: true},
		{name: "server.db", wantTable: false},
	} {
		store, err := database.OpenSQLiteReadOnlyStore(filepath.Join(directory, check.name), 1)
		if err != nil {
			t.Fatalf("open %s read-only: %v", check.name, err)
		}
		var count int
		err = store.Read(ctx, func(query database.ReadQuerier) error {
			return query.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='invites'`).Scan(&count)
		})
		closeErr := store.Close()
		if err != nil {
			t.Fatalf("inspect %s: %v", check.name, err)
		}
		if closeErr != nil {
			t.Fatalf("close %s: %v", check.name, closeErr)
		}
		if (count == 1) != check.wantTable {
			t.Fatalf("%s has invites table = %v, want %v", check.name, count == 1, check.wantTable)
		}
	}
}

func TestFileBackedInviteReadsAndRevocationUseUsersDatabase(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(directory, "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open split SQLite databases: %v", err)
	}
	defer func() { _ = db.Close() }()
	service, err := New(ctx, db)
	if err != nil {
		t.Fatalf("initialize invites: %v", err)
	}
	issued, err := service.Create(ctx, CreateRequest{Kind: User, Role: "user", Username: "alice", CreatedBy: 19})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	if _, err := service.Validate(ctx, User, issued.Code); err != nil {
		t.Fatalf("read invite for validation: %v", err)
	}
	if _, err := service.Get(ctx, issued.Invite.ID); err != nil {
		t.Fatalf("read invite by ID: %v", err)
	}
	if got, err := service.List(ctx, User); err != nil || len(got) != 1 || got[0].ID != issued.Invite.ID {
		t.Fatalf("list invites = %+v, %v", got, err)
	}
	if got, err := service.ListCreatedBy(ctx, User, 19); err != nil || len(got) != 1 || got[0].ID != issued.Invite.ID {
		t.Fatalf("list creator invites = %+v, %v", got, err)
	}
	if err := service.RevokeCreatedBy(ctx, User, issued.Invite.ID, 19); err != nil {
		t.Fatalf("revoke invite: %v", err)
	}
	got, err := service.Get(ctx, issued.Invite.ID)
	if err != nil || !got.Revoked {
		t.Fatalf("read revoked invite = %+v, %v", got, err)
	}
}

func TestServerInviteSupportsBoundedAndUnlimitedUse(t *testing.T) {
	ctx := context.Background()
	service, _ := newInviteServiceTest(t)
	issued, err := service.Create(ctx, CreateRequest{Kind: Server, Role: "admin", MaxUses: 2, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	for want := 1; want <= 2; want++ {
		got, err := service.Redeem(ctx, Server, issued.Code)
		if err != nil || got.UseCount != want {
			t.Fatalf("Redeem use %d = (%+v, %v)", want, got, err)
		}
	}
	if _, err := service.Validate(ctx, Server, issued.Code); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("exhausted invite validation error = %v", err)
	}
	unlimited, err := service.Create(ctx, CreateRequest{Kind: Server, Role: "admin", MaxUses: 0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Redeem(ctx, Server, unlimited.Code); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Redeem(ctx, Server, unlimited.Code); err != nil {
		t.Fatal(err)
	}
}

func TestInviteExpiryRevocationAndKindAreEnforced(t *testing.T) {
	ctx := context.Background()
	service, _ := newInviteServiceTest(t)
	if _, err := service.Create(ctx, CreateRequest{Kind: Kind("server"), Role: "admin"}); err == nil || err.Error() != "invite kind must be user or server_admin" {
		t.Fatalf("Create() invalid kind error = %v, want canonical server_admin kind message", err)
	}
	issued, err := service.Create(ctx, CreateRequest{Kind: User, Role: "member", Username: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Validate(ctx, Server, issued.Code); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("wrong-kind validation error = %v", err)
	}
	if err := service.Revoke(ctx, issued.Invite.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Validate(ctx, User, issued.Code); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("revoked validation error = %v", err)
	}
	if err := service.Revoke(ctx, issued.Invite.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("repeated revoke error = %v", err)
	}
	if _, err := service.Create(ctx, CreateRequest{Kind: Server, Role: "admin", ExpiresAt: time.Now().Add(-time.Minute)}); err == nil {
		t.Fatal("Create() accepted an expired invite")
	}
}

func TestLegacyInviteSchemaUpgradePreservesLifecycleAndNullableFields(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(ctx, `DROP TABLE invites`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `CREATE TABLE invites (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		code_hash VARCHAR(64) NOT NULL UNIQUE,
		kind VARCHAR(16) NOT NULL,
		role VARCHAR(64) NOT NULL,
		username VARCHAR(255) NOT NULL DEFAULT '',
		email VARCHAR(255) NOT NULL DEFAULT '',
		max_uses INTEGER NOT NULL DEFAULT 1,
		use_count INTEGER NOT NULL DEFAULT 0,
		expires_at INTEGER NULL,
		created_by INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		revoked_at INTEGER
	)`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	codes := []string{
		base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 1)),
		base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 2)),
		base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 3)),
		base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 4)),
	}
	rows := []struct {
		id                        int
		kind, role, username      string
		maxUses, useCount         int
		expires, created, revoked any
	}{
		{1, "user", "user", "expired-user", 1, 0, nil, now - int64(8*24*time.Hour/time.Second), nil},
		{2, "server", "admin", "", 1, 0, nil, now, nil},
		{3, "server_admin", "admin", "", 1, 1, nil, now, nil},
		{4, "server_admin", "admin", "", 1, 0, nil, now, now - 1},
		{5, "user", "user", "expired-used-user", 1, 1, nil, now - int64(8*24*time.Hour/time.Second), nil},
	}
	for index, row := range rows {
		digest := sha256.Sum256([]byte(codes[index]))
		if _, err := db.Exec(ctx, `INSERT INTO invites (id,code_hash,kind,role,username,max_uses,use_count,expires_at,created_by,created_at,revoked_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`, row.id, hex.EncodeToString(digest[:]), row.kind, row.role, row.username, row.maxUses, row.useCount, row.expires, 7, row.created, row.revoked); err != nil {
			t.Fatalf("insert legacy invite %d: %v", row.id, err)
		}
	}
	service, err := New(ctx, db)
	if err != nil {
		t.Fatalf("upgrade old invite schema: %v", err)
	}
	for _, want := range []struct {
		id       int
		kind     string
		username any
		expires  any
		status   string
	}{
		{1, "user", "expired-user", int64(now - int64(24*time.Hour/time.Second)), "expired"},
		{2, "server_admin", nil, nil, "active"},
		{3, "server_admin", nil, nil, "used"},
		{4, "server_admin", nil, nil, "revoked"},
		{5, "user", "expired-used-user", int64(now - int64(24*time.Hour/time.Second)), "expired"},
	} {
		var kind, status string
		var username, expiry sql.NullString
		if err := db.QueryRow(ctx, `SELECT kind,status,username,CAST(expires_at AS TEXT) FROM invites WHERE id=?`, want.id).Scan(&kind, &status, &username, &expiry); err != nil {
			t.Fatalf("read upgraded invite %d: %v", want.id, err)
		}
		if kind != want.kind || status != want.status {
			t.Errorf("invite %d kind/status = %q/%q, want %q/%q", want.id, kind, status, want.kind, want.status)
		}
		if want.username == nil && username.Valid || want.username != nil && (!username.Valid || username.String != want.username) {
			t.Errorf("invite %d username = %#v, want %#v", want.id, username, want.username)
		}
		if want.expires == nil && expiry.Valid || want.expires != nil && (!expiry.Valid || expiry.String != fmt.Sprint(want.expires)) {
			t.Errorf("invite %d expiry = %#v, want %#v", want.id, expiry, want.expires)
		}
	}
	serverInvite, err := service.Get(ctx, 2)
	if err != nil || serverInvite.Kind != Server || serverInvite.ExpiresAt != nil || serverInvite.Status != "active" {
		t.Fatalf("unbounded admin invite after upgrade = %+v, %v", serverInvite, err)
	}
	expiredInvite, err := service.Get(ctx, 5)
	if err != nil || expiredInvite.Status != "expired" {
		t.Fatalf("legacy exhausted invite after expiry backfill = %+v, %v", expiredInvite, err)
	}
}

func TestCreatorScopedListAndRevoke(t *testing.T) {
	ctx := context.Background()
	service, _ := newInviteServiceTest(t)
	first, err := service.Create(ctx, CreateRequest{Kind: Server, Role: "admin", CreatedBy: 17})
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.Create(ctx, CreateRequest{Kind: Server, Role: "admin", CreatedBy: 29})
	if err != nil {
		t.Fatal(err)
	}
	listed, err := service.ListCreatedBy(ctx, Server, 17)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != first.Invite.ID {
		t.Fatalf("ListCreatedBy() = %+v, want only invite %d", listed, first.Invite.ID)
	}
	if err := service.RevokeCreatedBy(ctx, Server, second.Invite.ID, 17); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner RevokeCreatedBy() error = %v, want ErrNotFound", err)
	}
	if err := service.RevokeCreatedBy(ctx, Server, first.Invite.ID, 17); err != nil {
		t.Fatalf("RevokeCreatedBy() error = %v", err)
	}
	if err := service.RevokeCreatedBy(ctx, Server, first.Invite.ID, 17); err != nil {
		t.Fatalf("repeated RevokeCreatedBy() error = %v", err)
	}
	listed, err = service.ListCreatedBy(ctx, Server, 17)
	if err != nil || len(listed) != 1 || !listed[0].Revoked {
		t.Fatalf("ListCreatedBy() after revoke = %+v, %v", listed, err)
	}
}

func TestTokenDeliveryIsOwnerBoundAndSingleUse(t *testing.T) {
	service, _ := newInviteServiceTest(t)
	handle, err := service.CreateTokenDelivery(17, "https://example.test/invite/raw-secret")
	if err != nil {
		t.Fatal(err)
	}
	if handle == "https://example.test/invite/raw-secret" {
		t.Fatal("delivery handle contains the secret")
	}
	if value, ok := service.ConsumeTokenDelivery(29, handle); ok || value != "" {
		t.Fatalf("cross-owner delivery = (%q, %v), want empty and false", value, ok)
	}
	if value, ok := service.ConsumeTokenDelivery(17, handle); !ok || value != "https://example.test/invite/raw-secret" {
		t.Fatalf("owned delivery = (%q, %v)", value, ok)
	}
	if value, ok := service.ConsumeTokenDelivery(17, handle); ok || value != "" {
		t.Fatalf("repeated delivery = (%q, %v), want empty and false", value, ok)
	}
}
