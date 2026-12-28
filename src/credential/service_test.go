package credential

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func newCredentialServiceTest(t *testing.T) (*Service, context.Context) {
	t.Helper()
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO users(username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "alice", "alice@example.test", "hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO projects(user_id, name, repository_url) VALUES (?, ?, ?)", 1, "sample", "https://example.test/alice/sample"); err != nil {
		t.Fatal(err)
	}
	return NewService(NewRepositoryWithDatabase(db), "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="), ctx
}

func TestCredentialIDExtractionUsesConfiguredAPIVersion(t *testing.T) {
	if got, err := extractIDFromPath("/api/v7/credentials/user/42", "/api/v1/credentials/user/"); err != nil || got != 42 {
		t.Fatalf("extractIDFromPath() = (%d, %v), want (42, nil)", got, err)
	}
}

func TestProjectCredentialServiceEncryptsAndEnforcesOwnership(t *testing.T) {
	service, ctx := newCredentialServiceTest(t)
	if _, err := service.CreateProjectCredential(ctx, 1, 2, &CreateProjectCredentialRequest{
		Type: CredentialTypeSecret, Name: "other-user", Value: "private",
	}); !errors.Is(err, ErrUnauthorizedAccess) {
		t.Fatalf("CreateProjectCredential(other user) error = %v, want unauthorized", err)
	}
	created, err := service.CreateProjectCredential(ctx, 1, 1, &CreateProjectCredentialRequest{
		Type: CredentialTypeGitToken, Name: "git", Username: "alice", Password: "secret", Metadata: map[string]string{"scope": "read"},
	})
	if err != nil {
		t.Fatalf("CreateProjectCredential() error = %v", err)
	}
	if created.ID == 0 || created.ValueEncrypted != "" {
		t.Fatalf("create response exposes ciphertext or lacks ID: %+v", created)
	}
	value, err := service.GetProjectCredentialValue(ctx, created.ID, 1)
	if err != nil || value != "alice:secret" {
		t.Fatalf("GetProjectCredentialValue() = (%q, %v)", value, err)
	}
	if _, err := service.GetProjectCredential(ctx, created.ID, 2); !errors.Is(err, ErrUnauthorizedAccess) {
		t.Fatalf("GetProjectCredential(other user) error = %v", err)
	}
	if _, err := service.GetProjectCredentialValue(ctx, created.ID, 2); !errors.Is(err, ErrUnauthorizedAccess) {
		t.Fatalf("GetProjectCredentialValue(other user) error = %v", err)
	}
	listed, err := service.ListProjectCredentials(ctx, 1, 1)
	if err != nil || len(listed) != 1 || listed[0].ValueEncrypted != "" {
		t.Fatalf("ListProjectCredentials() = (%+v, %v)", listed, err)
	}
	updated, err := service.UpdateProjectCredential(ctx, created.ID, 1, &UpdateProjectCredentialRequest{
		Name: "updated", Value: "replacement", Metadata: map[string]string{"scope": "write"},
	})
	if err != nil || updated.Name != "updated" || updated.ValueEncrypted != "" {
		t.Fatalf("UpdateProjectCredential() = (%+v, %v)", updated, err)
	}
	value, err = service.GetProjectCredentialValue(ctx, created.ID, 1)
	if err != nil || value != "replacement" {
		t.Fatalf("updated credential value = (%q, %v)", value, err)
	}
	if err := service.DeleteProjectCredential(ctx, created.ID, 2); !errors.Is(err, ErrUnauthorizedAccess) {
		t.Fatalf("DeleteProjectCredential(other user) error = %v", err)
	}
	if err := service.DeleteProjectCredential(ctx, created.ID, 1); err != nil {
		t.Fatalf("DeleteProjectCredential(owner) error = %v", err)
	}
	if _, err := service.CreateProjectCredential(ctx, 1, 1, &CreateProjectCredentialRequest{}); !errors.Is(err, ErrInvalidCredentialType) {
		t.Fatalf("invalid project credential error = %v", err)
	}
}

func TestUserCredentialServiceGeneratesEncryptsAndExpiresKeys(t *testing.T) {
	service, ctx := newCredentialServiceTest(t)
	created, err := service.CreateUserCredential(ctx, 1, &CreateUserCredentialRequest{
		Type: CredentialTypeSSH, Name: "deploy", Generate: true, IsDefault: true,
	})
	if err != nil {
		t.Fatalf("CreateUserCredential() error = %v", err)
	}
	if created.ID == 0 || created.PublicKey == "" || created.Fingerprint == "" || created.PrivateKeyEncrypted != "" || !created.IsDefault {
		t.Fatalf("generated credential response = %+v", created)
	}
	stored, err := service.repo.GetUserCredential(ctx, created.ID)
	if err != nil || stored.PrivateKeyEncrypted == "" || stored.PrivateKeyEncrypted == created.PublicKey {
		t.Fatalf("stored credential = (%+v, %v)", stored, err)
	}
	got, privateKey, err := service.GetUserCredentialWithPrivateKey(ctx, created.ID, 1)
	if err != nil || privateKey == "" || got.PrivateKeyEncrypted != "" {
		t.Fatalf("GetUserCredentialWithPrivateKey() = (%+v, %q, %v)", got, privateKey, err)
	}
	if _, _, err := service.GetUserCredentialWithPrivateKey(ctx, created.ID, 2); !errors.Is(err, ErrUnauthorizedAccess) {
		t.Fatalf("GetUserCredentialWithPrivateKey(other user) error = %v", err)
	}
	updated, err := service.UpdateUserCredential(ctx, created.ID, 1, &UpdateUserCredentialRequest{
		Name: "updated deploy", PrivateKey: "replacement-private-key", Metadata: map[string]string{"purpose": "release"},
	})
	if err != nil || updated.Name != "updated deploy" || updated.PrivateKeyEncrypted != "" {
		t.Fatalf("UpdateUserCredential() = (%+v, %v)", updated, err)
	}
	_, privateKey, err = service.GetUserCredentialWithPrivateKey(ctx, created.ID, 1)
	if err != nil || privateKey != "replacement-private-key" {
		t.Fatalf("updated decrypted key = (%q, %v)", privateKey, err)
	}

	expires := time.Now().Add(-time.Minute)
	expired, err := service.CreateProjectCredential(ctx, 1, 1, &CreateProjectCredentialRequest{
		Type: CredentialTypeSecret, Name: "expired", Value: "hidden", ExpiresAt: &expires,
	})
	if err != nil {
		t.Fatalf("CreateProjectCredential(expired) error = %v", err)
	}
	if _, err := service.GetProjectCredentialValue(ctx, expired.ID, 1); !errors.Is(err, ErrCredentialExpired) {
		t.Fatalf("expired credential access error = %v", err)
	}
	if err := service.DeleteUserCredential(ctx, created.ID, 2); !errors.Is(err, ErrUnauthorizedAccess) {
		t.Fatalf("DeleteUserCredential(other user) error = %v", err)
	}
	if err := service.DeleteUserCredential(ctx, created.ID, 1); err != nil {
		t.Fatalf("DeleteUserCredential(owner) error = %v", err)
	}
}
