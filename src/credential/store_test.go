package credential

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestCredentialRepositoryUsesUsersStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	userResult, err := db.Exec(ctx, "INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "credential-owner", "credential-owner@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := userResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	projectResult, err := db.Exec(ctx, "INSERT INTO projects (user_id, name, repository_url) VALUES (?, ?, ?)", userID, "credential-project", "https://example.test/owner/project")
	if err != nil {
		t.Fatal(err)
	}
	projectID, err := projectResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	repository := NewRepositoryWithDatabase(db)
	userCredential := &UserCredential{
		UserID: int(userID), Type: CredentialTypeSSH, Name: "deployment key", PublicKey: "ssh-ed25519 AAAA",
		PrivateKeyEncrypted: "encrypted-user-key", Metadata: map[string]string{"scope": "deploy"},
	}
	if err := repository.CreateUserCredential(ctx, userCredential); err != nil {
		t.Fatalf("create user credential in users store: %v", err)
	}
	userCredential.Name = "updated deployment key"
	if err := repository.UpdateUserCredential(ctx, userCredential); err != nil {
		t.Fatalf("update user credential in users store: %v", err)
	}
	if err := repository.DeleteUserCredential(ctx, userCredential.ID); err != nil {
		t.Fatalf("delete user credential from users store: %v", err)
	}

	projectCredential := &ProjectCredential{
		ProjectID: int(projectID), UserID: int(userID), Type: CredentialTypeSecret, Name: "deployment token",
		ValueEncrypted: "encrypted-project-secret", Metadata: map[string]string{"scope": "deploy"},
	}
	if err := repository.CreateProjectCredential(ctx, projectCredential); err != nil {
		t.Fatalf("create project credential in users store: %v", err)
	}
	projectCredential.Name = "updated deployment token"
	if err := repository.UpdateProjectCredential(ctx, projectCredential); err != nil {
		t.Fatalf("update project credential in users store: %v", err)
	}
	if err := repository.UpdateLastUsed(ctx, projectCredential.ID); err != nil {
		t.Fatalf("update project credential use time in users store: %v", err)
	}
	if err := repository.DeleteProjectCredential(ctx, projectCredential.ID); err != nil {
		t.Fatalf("delete project credential from users store: %v", err)
	}
}
