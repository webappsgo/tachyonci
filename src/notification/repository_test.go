package notification

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

const notificationTestEncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

func TestDatabaseRepositoryResolvesUserOwnedNotificationTables(t *testing.T) {
	ctx := context.Background()
	appDB, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite",
		DSN:  filepath.Join(t.TempDir(), "server.db"),
	})
	if err != nil {
		t.Fatalf("open split SQLite databases: %v", err)
	}
	t.Cleanup(func() {
		if err := appDB.Close(); err != nil {
			t.Errorf("close split SQLite databases: %v", err)
		}
	})
	if _, err := appDB.Exec(ctx, "INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "notification-owner", "owner@example.test", "test-hash"); err != nil {
		t.Fatalf("create notification owner: %v", err)
	}

	repository := NewDatabaseSQLRepository(appDB, notificationTestEncryptionKey)
	config := &NotificationConfig{
		UserID: 1,
		Name:   "user webhook",
		Type:   NotificationTypeWebhook,
		Config: map[string]string{"webhook_url": "https://hooks.example/webhook"},
		Events: []EventType{},
	}
	if err := repository.CreateConfig(ctx, config); err != nil {
		t.Fatalf("create notification configuration through the database router: %v", err)
	}
	if _, err := repository.GetConfig(ctx, config.ID); err != nil {
		t.Fatalf("read notification configuration through the database router: %v", err)
	}
}

func TestNotificationConfigValuesAreEncryptedAndUserScoped(t *testing.T) {
	repository := NewDatabaseSQLRepository(nil, notificationTestEncryptionKey)
	plain := map[string]string{"webhook_url": "https://hooks.example/secret", "channel": "builds"}
	encrypted, err := repository.encryptConfig(plain, 12)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range encrypted {
		if value == plain[key] || value != "" && !strings.HasPrefix(value, "enc:v1:") {
			t.Errorf("config value %q was not encrypted: %q", key, value)
		}
	}
	decoded, err := repository.decryptConfig(encrypted, 12)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range plain {
		if decoded[key] != value {
			t.Errorf("decrypted config %q = %q, want original", key, decoded[key])
		}
	}
	if _, err := repository.decryptConfig(encrypted, 13); err == nil {
		t.Fatal("config encrypted for another user was decrypted")
	}
}

func TestNotificationRepositoryReencryptsStoredCredentials(t *testing.T) {
	ctx := context.Background()
	appDB, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 4,
	})
	if err != nil {
		t.Fatalf("open local database: %v", err)
	}
	t.Cleanup(func() {
		if err := appDB.Close(); err != nil {
			t.Errorf("close local database: %v", err)
		}
	})
	if _, err := appDB.Exec(ctx, `INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, 3)`, "rotation-owner", "rotation@example.test", "test-hash"); err != nil {
		t.Fatalf("create notification owner: %v", err)
	}
	newKey, err := config.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	repository := NewDatabaseSQLRepository(appDB, notificationTestEncryptionKey)
	entry := &NotificationConfig{
		UserID: 1,
		Name:   "rekeyed webhook",
		Type:   NotificationTypeWebhook,
		Config: map[string]string{"webhook_url": "https://hooks.example/secret", "channel": "builds"},
		Events: []EventType{},
	}
	if err := repository.CreateConfig(ctx, entry); err != nil {
		t.Fatalf("create notification config: %v", err)
	}
	if err := repository.ReencryptAtRest(ctx, notificationTestEncryptionKey, newKey); err != nil {
		t.Fatalf("ReencryptAtRest(): %v", err)
	}
	var encoded []byte
	if err := appDB.QueryRow(ctx, `SELECT config FROM notification_configs WHERE id = ?`, entry.ID).Scan(&encoded); err != nil {
		t.Fatalf("read stored config: %v", err)
	}
	var encrypted map[string]string
	if err := json.Unmarshal(encoded, &encrypted); err != nil {
		t.Fatalf("decode stored config: %v", err)
	}
	newRepository := NewDatabaseSQLRepository(appDB, newKey)
	decoded, err := newRepository.decryptConfig(encrypted, entry.UserID)
	if err != nil || decoded["webhook_url"] != "https://hooks.example/secret" {
		t.Fatalf("new key decrypt = %#v, err %v", decoded, err)
	}
	if _, err := repository.decryptConfig(encrypted, entry.UserID); err == nil {
		t.Fatal("old key still decrypts the stored notification credential")
	}
}
