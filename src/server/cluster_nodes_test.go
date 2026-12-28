package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
	nodes "github.com/webappsgo/tachyonci/src/node"
	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

type testClusterStateStore struct {
	dialect string
	values  map[string]string
}

func TestDecodeClusterArchiveValueUsesProjectBooleanVocabulary(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{value: "true", want: true},
		{value: "yes", want: true},
		{value: "on", want: true},
		{value: "false", want: false},
		{value: "no", want: false},
		{value: "off", want: false},
	} {
		got, err := decodeClusterArchiveValue(clusterArchiveValue{Type: "bool", Value: test.value})
		if err != nil || got != test.want {
			t.Errorf("decodeClusterArchiveValue(%q) = (%v, %v), want (%t, nil)", test.value, got, err, test.want)
		}
	}
}

func TestClusterLeaveReportListsVerifiedLocalRowsAndExcludedDestinations(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), database.ServerDatabase), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	report, err := clusterLeaveReportForDatabase(context.Background(), db)
	if err != nil {
		t.Fatalf("clusterLeaveReportForDatabase() error = %v", err)
	}
	if len(report.Exported) == 0 {
		t.Fatalf("exported report = %#v", report.Exported)
	}
	foundUserTable := false
	for _, exported := range report.Exported {
		if exported.Table == "users" {
			foundUserTable = true
		}
	}
	if !foundUserTable {
		t.Fatalf("users.db table missing from report: %#v", report.Exported)
	}
	wantExcluded := []clusterLeaveExcludedTable{
		{Table: "srv_config", Destination: "file"},
		{Table: "srv_config_meta", Destination: "file"},
		{Table: "srv_secrets", Destination: "file"},
		{Table: "srv_nodes", Destination: "none"},
		{Table: "srv_cluster_join_tokens", Destination: "none"},
		{Table: "srv_cluster_state", Destination: "none"},
		{Table: "srv_outbox", Destination: "none"},
		{Table: "srv_replica_acks", Destination: "none"},
	}
	if len(report.Excluded) != len(wantExcluded) {
		t.Fatalf("excluded report = %#v", report.Excluded)
	}
	for index, want := range wantExcluded {
		if report.Excluded[index] != want {
			t.Errorf("excluded[%d] = %#v, want %#v", index, report.Excluded[index], want)
		}
	}
}

func TestClusterNodeAPIProjectionRedactsPrivateAndDegradesStaleHeartbeat(t *testing.T) {
	node := &nodes.Node{
		ID: "builder-1", DisplayName: "Builder", PublicURL: "https://builder.example",
		Hostname: "builder.example", IPAddress: "10.0.0.4", Version: "1.2.3",
		CommitHash: "abc", Status: "healthy", UptimeSeconds: 120,
	}
	summary := clusterNodeAPISummary(node)
	if len(summary) != 10 || summary["uptime_seconds"] != int64(120) {
		t.Fatalf("summary fields = %#v", summary)
	}
	if value, exists := summary["last_heartbeat"]; !exists || value != nil {
		t.Fatalf("unset last_heartbeat = %#v, want explicit null", value)
	}
	if _, ok := summary["ip_address"]; ok {
		t.Fatal("private IP was included in API summary")
	}

	now := time.Now()
	info := map[string]interface{}{
		"cpu_percent": float64(12), "memory_used_bytes": int64(3), "memory_total_bytes": int64(4),
		"disk_used_bytes": int64(5), "disk_total_bytes": int64(6),
		"database": map[string]interface{}{"status": "healthy", "latency_ms": int64(2)},
		"tor":      map[string]interface{}{"status": "enabled", "onion_address": "example.onion"},
	}
	system, database, tor := clusterNodeSection(info, now, now.Add(-clusterNodeHeartbeatStaleAfter-time.Second))
	if system["status"] != "degraded" || system["cpu_percent"] != nil {
		t.Fatalf("stale system section = %#v", system)
	}
	if database["status"] != "degraded" || database["latency_ms"] != nil {
		t.Fatalf("stale database section = %#v", database)
	}
	if tor["status"] != "unavailable" || tor["onion_address"] != nil {
		t.Fatalf("stale Tor section = %#v", tor)
	}

	system, database, tor = clusterNodeSection(info, now, now)
	if system["status"] != "healthy" || system["cpu_percent"] != float64(12) {
		t.Fatalf("fresh system section = %#v", system)
	}
	if database["status"] != "healthy" || database["latency_ms"] != int64(2) {
		t.Fatalf("fresh database section = %#v", database)
	}
	if tor["status"] != "enabled" || tor["onion_address"] != "example.onion" {
		t.Fatalf("fresh Tor section = %#v", tor)
	}
}

func TestClusterLeaveExportsAndReencryptsSharedSecrets(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "remote.db")
	remote, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if _, err := remote.ExecContext(ctx, `CREATE TABLE srv_secrets ("key" TEXT PRIMARY KEY, value_enc TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	oldKey, err := config.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := config.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := config.EncryptSensitiveValue("shared-smtp-password", oldKey, "mail.smtp_password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO srv_secrets ("key", value_enc) VALUES (?, ?)`, "mail.smtp_password", ciphertext); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"security.encryption_key_version": "7", "db.password": "remote-db-password"} {
		stored, err := config.EncryptSensitiveValue(value, oldKey, name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := remote.ExecContext(ctx, `INSERT INTO srv_secrets ("key", value_enc) VALUES (?, ?)`, name, stored); err != nil {
			t.Fatal(err)
		}
	}
	secrets, err := exportClusterLeaveSecrets(ctx, remote, "postgres", oldKey, newKey)
	if err != nil {
		t.Fatalf("exportClusterLeaveSecrets() error = %v", err)
	}
	if got, err := config.DecryptSensitiveValue(secrets["mail.smtp_password"], newKey, "mail.smtp_password"); err != nil || got != "shared-smtp-password" {
		t.Fatalf("exported secret = %q, err %v", got, err)
	}
	if _, err := config.DecryptSensitiveValue(secrets["mail.smtp_password"], oldKey, "mail.smtp_password"); err == nil {
		t.Fatal("exported secret remains decryptable with the cluster key")
	}
	if len(secrets) != 1 {
		t.Fatalf("exported %d secrets, want only retained non-connection secrets", len(secrets))
	}
}

func TestClusterLeaveReencryptsAdministratorAndUserTOTP(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	local, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", Driver: "sqlite", DSN: filepath.Join(root, database.ServerDatabase), MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := local.Close(); err != nil {
			t.Errorf("close local database: %v", err)
		}
	}()
	oldKey, err := config.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := config.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	adminCiphertext, err := credential.NewEncryptor(oldKey).Encrypt("administrator totp")
	if err != nil {
		t.Fatal(err)
	}
	userCiphertext, err := encryptTestUserTOTP("user totp", oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
		for _, record := range []struct {
			kind       string
			id         int
			ciphertext string
		}{{"admin", 11, adminCiphertext}, {"user", 22, userCiphertext}} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets (user_type, user_id, secret, state) VALUES (?, ?, ?, 'active')`, record.kind, record.id, record.ciphertext); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := reencryptClusterLeaveData(ctx, local, oldKey, newKey); err != nil {
		t.Fatalf("reencryptClusterLeaveData() error = %v", err)
	}
	var storedAdmin, storedUser string
	if err := local.QueryRow(ctx, `SELECT secret FROM totp_secrets WHERE user_type = 'admin' AND user_id = 11`).Scan(&storedAdmin); err != nil {
		t.Fatal(err)
	}
	if err := local.QueryRow(ctx, `SELECT secret FROM totp_secrets WHERE user_type = 'user' AND user_id = 22`).Scan(&storedUser); err != nil {
		t.Fatal(err)
	}
	if got, err := credential.NewEncryptor(newKey).Decrypt(storedAdmin); err != nil || got != "administrator totp" {
		t.Fatalf("new administrator TOTP key: got %q, err %v", got, err)
	}
	if _, err := credential.NewEncryptor(oldKey).Decrypt(storedAdmin); err == nil {
		t.Fatal("old key still decrypts administrator TOTP")
	}
	if got, err := decryptTestUserTOTP(storedUser, newKey); err != nil || got != "user totp" {
		t.Fatalf("new user TOTP key: got %q, err %v", got, err)
	}
	if _, err := decryptTestUserTOTP(storedUser, oldKey); err == nil {
		t.Fatal("old key still decrypts user TOTP")
	}
}

func encryptTestUserTOTP(value, keyText string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return "enc:v1:" + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(value), nil)), nil
}

func decryptTestUserTOTP(value, keyText string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", err
	}
	material, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(material)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(key) < gcm.NonceSize() {
		return "", io.ErrUnexpectedEOF
	}
	returnValue, err := gcm.Open(nil, key[:gcm.NonceSize()], key[gcm.NonceSize():], nil)
	return string(returnValue), err
}

func TestClusterLeaveCopiesRowsToSplitSQLiteStoresAndVerifiesCounts(t *testing.T) {
	ctx, source, target, archive := newClusterLeaveImportFixture(t)
	if _, err := source.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES ('install', X'00FF10', 1, '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.ExecContext(ctx, `INSERT INTO server_roles (id, name, permissions_json, builtin, created_at, updated_at) VALUES (1, 'user', '{}', 1, 0, 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.ExecContext(ctx, `INSERT INTO users (id, username, email, password_hash, role_id, display_name, bio) VALUES (11, 'cluster-user', 'cluster-user@example.test', 'hash', 1, 'Primary', 'preserve this row')`); err != nil {
		t.Fatal(err)
	}
	if err := copyClusterDatabase(ctx, source, "sqlite", target, archive); err != nil {
		t.Fatalf("copyClusterDatabase() error = %v", err)
	}
	var count int64
	var payload []byte
	if err := target.ReadSQLiteFile(ctx, database.ServerDatabase, func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*), value FROM app_secrets WHERE name = 'install'`).Scan(&count, &payload)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 1 || string(payload) != string([]byte{0, 255, 16}) {
		t.Fatalf("copied secret = (%d, %v)", count, payload)
	}
	var name string
	if err := target.ReadSQLiteFile(ctx, database.UsersDatabase, func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT display_name FROM users WHERE id = 11 AND bio = 'preserve this row'`).Scan(&name)
	}); err != nil {
		t.Fatal(err)
	}
	if name != "Primary" {
		t.Fatalf("copied user profile = %q, want preserved row", name)
	}
}

func TestClusterLeaveDoesNotCommitWhenTableColumnsDiffer(t *testing.T) {
	ctx, source, target, archive := newClusterLeaveImportFixture(t)
	if _, err := source.ExecContext(ctx, `DROP TABLE app_secrets`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.ExecContext(ctx, `CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT, extra TEXT, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := copyClusterDatabase(ctx, source, "sqlite", target, archive); err == nil {
		t.Fatal("copyClusterDatabase() accepted a schema mismatch")
	}
	var count int64
	if err := target.ReadSQLiteFile(ctx, database.ServerDatabase, func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM app_secrets`).Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("destination rows after failed import = %d, want 0", count)
	}
}

func TestClusterLeaveArchivesRemoteOnlyTables(t *testing.T) {
	ctx, source, target, archive := newClusterLeaveImportFixture(t)
	if _, err := source.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES ('installation_secret', 'preserve-me', 1, '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.ExecContext(ctx, `CREATE TABLE unexpected_remote_data (id INTEGER PRIMARY KEY, value TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := source.ExecContext(ctx, `INSERT INTO unexpected_remote_data (id, value) VALUES (1, 'must not be omitted')`); err != nil {
		t.Fatal(err)
	}
	if err := copyClusterDatabase(ctx, source, "sqlite", target, archive); err == nil {
		t.Fatal("copyClusterDatabase() accepted an unregistered remote table")
	}
	if err := verifyClusterLeaveArchive(ctx, archive); err != nil {
		t.Fatalf("verifyClusterLeaveArchive() error = %v", err)
	}
	var count int
	var valuesJSON string
	if err := archive.Read(ctx, func(q database.ReadQuerier) error {
		if err := q.QueryRow(`SELECT COUNT(*) FROM cluster_leave_rows WHERE source_table = 'unexpected_remote_data'`).Scan(&count); err != nil {
			return err
		}
		return q.QueryRow(`SELECT values_json FROM cluster_leave_rows WHERE source_table = 'app_secrets' AND values_json LIKE '%preserve-me%'`).Scan(&valuesJSON)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("archived remote-only rows = %d, want 1", count)
	}
	if !strings.Contains(valuesJSON, "preserve-me") {
		t.Fatalf("archived app secret value is missing: %s", valuesJSON)
	}
	var localCount int64
	if err := target.ReadSQLiteFile(ctx, database.ServerDatabase, func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM app_secrets WHERE name = 'installation_secret' AND value = 'preserve-me'`).Scan(&localCount)
	}); err != nil {
		t.Fatal(err)
	}
	if localCount != 0 {
		t.Fatalf("local rows imported after unexpected table rejection = %d, want zero", localCount)
	}
}

func TestClusterLeaveImportsLargeTableInBoundedBatches(t *testing.T) {
	ctx, source, target, archive := newClusterLeaveImportFixture(t)
	statement, err := source.PrepareContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, '2026-01-01T00:00:00Z')`)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 1201; index++ {
		if _, err := statement.ExecContext(ctx, fmt.Sprintf("secret-%04d", index), "value"); err != nil {
			_ = statement.Close()
			t.Fatal(err)
		}
	}
	if err := statement.Close(); err != nil {
		t.Fatal(err)
	}
	if err := copyClusterDatabase(ctx, source, "sqlite", target, archive); err != nil {
		t.Fatalf("copyClusterDatabase() error = %v", err)
	}
	var count int64
	if err := target.ReadSQLiteFile(ctx, database.ServerDatabase, func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM app_secrets`).Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 1201 {
		t.Fatalf("imported app_secrets rows = %d, want 1201", count)
	}
}

func newClusterLeaveImportFixture(t *testing.T) (context.Context, *sql.DB, *database.Database, *database.SQLiteStore) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	target, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(root, database.ServerDatabase), MaxConns: 4, MaxIdleConn: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	source, err := sql.Open("sqlite", filepath.Join(root, "source.db"))
	if err != nil {
		_ = target.Close()
		t.Fatal(err)
	}
	source.SetMaxOpenConns(1)
	for _, file := range []string{database.ServerDatabase, database.UsersDatabase} {
		var definitions []string
		if err := target.ReadSQLiteFile(ctx, file, func(q database.ReadQuerier) error {
			rows, err := q.Query(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL ORDER BY name`)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var definition string
				if err := rows.Scan(&definition); err != nil {
					return err
				}
				definitions = append(definitions, definition)
			}
			return rows.Err()
		}); err != nil {
			_ = source.Close()
			_ = target.Close()
			t.Fatal(err)
		}
		for _, definition := range definitions {
			if _, err := source.ExecContext(ctx, definition); err != nil {
				_ = source.Close()
				_ = target.Close()
				t.Fatalf("clone %s schema into source: %v", file, err)
			}
		}
	}
	archive, err := database.OpenSQLiteStore(filepath.Join(root, "archive.db"), 1)
	if err != nil {
		_ = source.Close()
		_ = target.Close()
		t.Fatal(err)
	}
	if err := initializeClusterLeaveArchive(ctx, archive); err != nil {
		_ = archive.Close()
		_ = source.Close()
		_ = target.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = archive.Close()
		_ = source.Close()
		_ = target.Close()
	})
	return ctx, source, target, archive
}

func TestClusterLeaveMaterializesVerifiedAssetsAndSkipsTombstones(t *testing.T) {
	dataDir := t.TempDir()
	assetsDir := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assetsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTombstoned := filepath.Join(assetsDir, "removed.png")
	if err := os.WriteFile(oldTombstoned, []byte("old image"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(oldTombstoned, 0o600); err != nil {
		t.Fatal(err)
	}
	image := []byte("verified image bytes")
	digest := sha256.Sum256(image)
	rows := map[string]string{
		"assets.logo.png":    `{"content_type":"image/png","sha256":"` + hex.EncodeToString(digest[:]) + `","data":"` + base64.StdEncoding.EncodeToString(image) + `"}`,
		"assets.removed.png": `{"deleted":true}`,
	}
	rollback, cleanup, err := installClusterLeaveAssets(dataDir, rows)
	if err != nil {
		t.Fatalf("installClusterLeaveAssets() error = %v", err)
	}
	defer cleanup()
	installed, err := os.ReadFile(filepath.Join(assetsDir, "logo.png"))
	if err != nil || string(installed) != string(image) {
		t.Fatalf("installed asset = %q, error = %v", installed, err)
	}
	if info, err := os.Stat(filepath.Join(assetsDir, "logo.png")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("installed asset permissions = %v, error = %v", info, err)
	}
	if _, err := os.Lstat(oldTombstoned); !os.IsNotExist(err) {
		t.Fatalf("tombstoned asset remains: error = %v", err)
	}
	if err := rollback(); err != nil {
		t.Fatalf("rollback assets: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(assetsDir, "logo.png")); !os.IsNotExist(err) {
		t.Fatalf("new asset remains after rollback: error = %v", err)
	}
	if restored, err := os.ReadFile(oldTombstoned); err != nil || string(restored) != "old image" {
		t.Fatalf("restored tombstoned asset = %q, error = %v", restored, err)
	}
}

func TestClusterLeaveRejectsInvalidAssetRowsBeforeWriting(t *testing.T) {
	dataDir := t.TempDir()
	image := []byte("image bytes")
	digest := sha256.Sum256(image)
	for name, row := range map[string]string{
		"bad digest":  `{"content_type":"image/png","sha256":"` + strings.Repeat("0", 64) + `","data":"` + base64.StdEncoding.EncodeToString(image) + `"}`,
		"unsafe name": `{"content_type":"image/png","sha256":"` + hex.EncodeToString(digest[:]) + `","data":"` + base64.StdEncoding.EncodeToString(image) + `"}`,
	} {
		key := "assets/logo.png"
		if name == "unsafe name" {
			key = "assets.../logo.png"
		}
		if _, _, err := installClusterLeaveAssets(dataDir, map[string]string{key: row}); err == nil {
			t.Errorf("installClusterLeaveAssets() accepted %s", name)
		}
	}
	if _, err := os.Lstat(filepath.Join(dataDir, "assets")); !os.IsNotExist(err) {
		t.Fatalf("invalid rows created the asset directory: error = %v", err)
	}
}

func TestReadClusterSharedSettingsSeparatesAssetMirrors(t *testing.T) {
	ctx := context.Background()
	source, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := source.Close(); err != nil {
			t.Errorf("close source database: %v", err)
		}
	}()
	if _, err := source.ExecContext(ctx, `CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	image := []byte("image bytes")
	digest := sha256.Sum256(image)
	content := `{"content_type":"image/png","sha256":"` + hex.EncodeToString(digest[:]) + `","data":"` + base64.StdEncoding.EncodeToString(image) + `"}`
	for _, row := range [][2]string{
		{"server.branding.title", `"Standalone"`},
		{"assets.logo.png", content},
		{"assets.removed.png", `{"deleted":true}`},
	} {
		if _, err := source.ExecContext(ctx, `INSERT INTO config (key, value) VALUES (?, ?)`, row[0], row[1]); err != nil {
			t.Fatal(err)
		}
	}
	settings, assets, err := readClusterSharedSettings(ctx, source, "sqlite")
	if err != nil {
		t.Fatalf("readClusterSharedSettings() error = %v", err)
	}
	if settings["server.branding.title"] != `"Standalone"` {
		t.Fatalf("shared branding setting = %q", settings["server.branding.title"])
	}
	if len(settings) != 1 || len(assets) != 2 || assets["assets.logo.png"] != content || assets["assets.removed.png"] != `{"deleted":true}` {
		t.Fatalf("settings/assets = %#v / %#v", settings, assets)
	}
}

func TestClusterLeavePendingReturnsConflict(t *testing.T) {
	srv := &Server{clusterLeavePending: true}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/leave", strings.NewReader(`{"confirm":"LEAVE"}`))
	response := httptest.NewRecorder()
	srv.handleClusterNodeLeaveAPI(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error":"LEAVE_IN_PROGRESS"`) {
		t.Fatalf("pending leave response = %d %s", response.Code, response.Body.String())
	}
}

func TestClusterLeaveRetryStillRequiresTypedConfirmation(t *testing.T) {
	srv := &Server{clusterLeavePending: true}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/nodes/leave", strings.NewReader(`{"confirm":"leave"}`))
	response := httptest.NewRecorder()
	srv.handleClusterNodeLeaveAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid repeated leave confirmation status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
}

func TestClusterLeaveRequiresConfirmationAndRemoteClusterReadiness(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/server/administration/nodes/leave", strings.NewReader(body))
		response := httptest.NewRecorder()
		srv.handleClusterNodeLeaveAPI(response, req)
		return response
	}
	if response := request(http.MethodGet, ""); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET cluster leave = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
	for _, body := range []string{`{`, `{"confirm":"leave"}`, `{"confirm":"LEAVE","extra":true}`, `{"confirm":"LEAVE"} {}`} {
		if response := request(http.MethodPost, body); response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid leave confirmation %q = %d %s", body, response.Code, response.Body.String())
		}
	}
	if response := request(http.MethodPost, `{"confirm":"LEAVE"}`); response.Code != http.StatusConflict {
		t.Fatalf("standalone node leave = %d %s, want 409", response.Code, response.Body.String())
	}
	srv.config.Cluster.Enabled = true
	if response := request(http.MethodPost, `{"confirm":"LEAVE"}`); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("cluster leave without restart channel = %d %s, want 503", response.Code, response.Body.String())
	}
	srv.updateRestartChannel = make(chan struct{}, 1)
	if response := request(http.MethodPost, `{"confirm":"LEAVE"}`); response.Code != http.StatusInternalServerError {
		t.Fatalf("SQLite cluster leave = %d %s, want fail-closed 500", response.Code, response.Body.String())
	}
}

func newTestClusterStateStore() *testClusterStateStore {
	return &testClusterStateStore{dialect: "postgres", values: make(map[string]string)}
}

func (s *testClusterStateStore) Dialect() string { return s.dialect }

func (s *testClusterStateStore) GetClusterState(_ context.Context, key string) (string, bool, error) {
	value, found := s.values[key]
	return value, found, nil
}

func (s *testClusterStateStore) SetClusterState(_ context.Context, key, value string) error {
	s.values[key] = value
	return nil
}

func (s *testClusterStateStore) DeleteClusterState(_ context.Context, key string) error {
	delete(s.values, key)
	return nil
}

func (s *testClusterStateStore) DeleteClusterStateIfValue(_ context.Context, key, expected string) (bool, error) {
	if s.values[key] != expected {
		return false, nil
	}
	delete(s.values, key)
	return true, nil
}

func (s *testClusterStateStore) CompareAndSetClusterState(_ context.Context, key, expected, replacement string) (bool, error) {
	if s.values[key] != expected {
		return false, nil
	}
	s.values[key] = replacement
	return true, nil
}

func TestHandoffClusterPrimaryPromotesLowestHealthyNode(t *testing.T) {
	now := time.Now().UTC()
	state := newTestClusterStateStore()
	state.values[clusterPrimaryState] = `{"node_id":"node-a","epoch":7}`
	registered := []*nodes.Node{
		{ID: "node-c", Status: "healthy", LastHeartbeat: now},
		{ID: "node-a", Status: "healthy", LastHeartbeat: now},
		{ID: "node-b", Status: "healthy", LastHeartbeat: now},
		{ID: "node-old", Status: "healthy", LastHeartbeat: now.Add(-2 * time.Minute)},
	}
	if err := handoffClusterPrimary(context.Background(), state, registered, "node-a", now); err != nil {
		t.Fatal(err)
	}
	if got := state.values[clusterPrimaryState]; got != `{"node_id":"node-b","epoch":8}` {
		t.Fatalf("cluster.primary = %s, want node-b at epoch 8", got)
	}
}

func TestHandoffClusterPrimaryDeletesRecordForLastNode(t *testing.T) {
	state := newTestClusterStateStore()
	state.values[clusterPrimaryState] = `{"node_id":"node-a","epoch":7}`
	if err := handoffClusterPrimary(context.Background(), state, []*nodes.Node{{ID: "node-a", Status: "healthy", LastHeartbeat: time.Now()}}, "node-a", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, found := state.values[clusterPrimaryState]; found {
		t.Fatal("last-node departure retained cluster.primary")
	}
}

func TestElectClusterPrimaryKeepsHealthyPrimaryAndPromotesLowestHealthyNode(t *testing.T) {
	now := time.Now().UTC()
	state := newTestClusterStateStore()
	state.values[clusterPrimaryState] = `{"node_id":"node-b","epoch":4}`
	registered := []*nodes.Node{
		{ID: "node-a", Status: "healthy", LastHeartbeat: now},
		{ID: "node-b", Status: "healthy", LastHeartbeat: now},
		{ID: "node-c", Status: "healthy", LastHeartbeat: now},
	}
	primary, err := electClusterPrimary(context.Background(), state, registered, "node-a", now)
	if err != nil || primary || state.values[clusterPrimaryState] != `{"node_id":"node-b","epoch":4}` {
		t.Fatalf("healthy primary election = (%t, %v), state=%s; want node-b without preemption", primary, err, state.values[clusterPrimaryState])
	}

	registered[1].Status = "offline"
	primary, err = electClusterPrimary(context.Background(), state, registered, "node-a", now)
	if err != nil || !primary || state.values[clusterPrimaryState] != `{"node_id":"node-a","epoch":5}` {
		t.Fatalf("lowest healthy candidate election = (%t, %v), state=%s; want node-a at epoch 5", primary, err, state.values[clusterPrimaryState])
	}
}

func TestElectClusterPrimaryDoesNotPromoteStaleNodesOrInvalidState(t *testing.T) {
	now := time.Now().UTC()
	state := newTestClusterStateStore()
	state.values[clusterPrimaryState] = `{"node_id":"removed","epoch":2}`
	registered := []*nodes.Node{{ID: "node-a", Status: "healthy", LastHeartbeat: now.Add(-91 * time.Second)}}
	primary, err := electClusterPrimary(context.Background(), state, registered, "node-a", now)
	if err != nil || primary || state.values[clusterPrimaryState] != `{"node_id":"removed","epoch":2}` {
		t.Fatalf("stale node election = (%t, %v), state=%s; want no promotion", primary, err, state.values[clusterPrimaryState])
	}
	state.values[clusterPrimaryState] = `not-json`
	if _, err := electClusterPrimary(context.Background(), state, registered, "node-a", now); err == nil {
		t.Fatal("invalid primary state was accepted")
	}
}

func TestClusterNodeRoutesUseRouteRegistry(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	want := map[string]struct {
		auth   string
		listed bool
	}{
		"GET /api/v1/server/administration/nodes":            {auth: "operator"},
		"POST /api/v1/server/administration/nodes/tokens":    {auth: "operator"},
		"POST /api/v1/server/administration/nodes/join":      {auth: "token"},
		"POST /api/v1/server/administration/nodes/leave":     {auth: "operator"},
		"GET /api/v1/server/administration/nodes/{node_id}":  {auth: "operator"},
		"GET /api/v1/server/administration/nodes/settings":   {auth: "operator"},
		"PATCH /api/v1/server/administration/nodes/settings": {auth: "operator"},
		"PUT /api/v1/server/administration/nodes/api-key":    {auth: "operator"},
		"DELETE /api/v1/server/administration/nodes/api-key": {auth: "operator"},
		"GET /api/v1/server/cluster/identity":                {auth: "operator"},
	}
	for _, route := range srv.routeRegistry.MountedRoutes() {
		key := route.Method + " " + route.Path
		if expectation, ok := want[key]; ok {
			if route.Kind != string(RouteClassAPI) || route.Auth != expectation.auth || route.Listed != expectation.listed || route.OperationID == "" {
				t.Errorf("route %q metadata = (kind=%q, auth=%q, listed=%t, operationID=%q)", key, route.Kind, route.Auth, route.Listed, route.OperationID)
			}
			delete(want, key)
		}
	}
	if len(want) != 0 {
		t.Errorf("cluster node routes missing from RouteRegistry: %v", want)
	}
	forbidden := map[string]struct{}{
		"PUT /api/v1/server/administration/nodes/{node_id}":    {},
		"PATCH /api/v1/server/administration/nodes/{node_id}":  {},
		"DELETE /api/v1/server/administration/nodes/{node_id}": {},
		"POST /api/v1/nodes/register":                          {},
	}
	for _, route := range srv.routeRegistry.MountedRoutes() {
		if _, unexpected := forbidden[route.Method+" "+route.Path]; unexpected {
			t.Errorf("undocumented node route is registered: %s %s", route.Method, route.Path)
		}
	}
	patterns := registeredPatterns(srv.router)
	for key := range map[string]struct{}{
		"GET /api/v1/server/administration/nodes":                  {},
		"POST /api/v1/server/administration/nodes/tokens":          {},
		"POST /api/v1/server/administration/nodes/join":            {},
		"POST /api/v1/server/administration/nodes/leave":           {},
		"GET /api/v1/server/administration/nodes/{node_id}":        {},
		"POST /api/v1/server/administration/nodes/{node_id}/drain": {},
		"GET /api/v1/server/administration/nodes/settings":         {},
		"PATCH /api/v1/server/administration/nodes/settings":       {},
		"PUT /api/v1/server/administration/nodes/api-key":          {},
		"DELETE /api/v1/server/administration/nodes/api-key":       {},
		"GET /api/v1/server/cluster/identity":                      {},
	} {
		found := false
		for _, pattern := range patterns {
			if pattern == key {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("route registry did not mount %q on the production router", key)
		}
	}
	for _, pattern := range patterns {
		if _, unexpected := forbidden[pattern]; unexpected {
			t.Errorf("undocumented node route is mounted on the production router: %s", pattern)
		}
	}
}

func TestClusterJoinVersionMismatchIsRejectedBeforeTokenLookup(t *testing.T) {
	srv := &Server{config: &config.Config{
		Server:  config.ServerSettings{AdminPath: "administration", APIVersion: "v1", TLSEnabled: true},
		Cluster: config.ClusterConfig{Enabled: true},
	}}
	request := httptest.NewRequest(http.MethodPost, "https://primary.example.test/api/v1/server/administration/nodes/join", strings.NewReader(`{"token":"node_0123456789abcdefghijklmnopqrstuv","version":"different","hostname":"node2.example.test"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.handleClusterNodeJoinAPI(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("version mismatch status/body = %d/%s, want 409", response.Code, response.Body.String())
	}
}

func TestClusterDatabaseDSNUsesDocumentedConnectionFields(t *testing.T) {
	for _, test := range []struct {
		driver string
		want   string
	}{
		// trufflehog:ignore
		{driver: "postgres", want: "postgres://app:secret@db.example.test:5432/tachyonci?sslmode=require"}, // trufflehog:ignore
		{driver: "mysql", want: "mysql://app:secret@db.example.test:3306/tachyonci?tls=true"},
		{driver: "mssql", want: "sqlserver://app:secret@db.example.test:1433?database=tachyonci&encrypt=true"},
	} {
		t.Run(test.driver, func(t *testing.T) {
			got, err := clusterDatabaseDSN(config.DatabaseConfig{
				Driver: test.driver, Type: test.driver, Host: "db.example.test", Name: "tachyonci",
				Username: "app", Password: "secret", SSLMode: "require",
			})
			if err != nil || got != test.want {
				t.Fatalf("clusterDatabaseDSN() = %q, error = %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestClusterAPIKeyRoutesStoreOnlyHashAndProtectIdentity(t *testing.T) {
	ctx := context.Background()
	state := newTestClusterStateStore()
	srv := &Server{
		clusterStateStore: state, instanceID: "0123456789abcdef0123456789abcdef",
		config: &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}, Cluster: config.ClusterConfig{NodeID: "node-one", DisplayName: "Node One"}},
	}
	key := strings.Repeat("a", 64)
	put := httptest.NewRecorder()
	srv.handleClusterAPIKeyAPI(put, httptest.NewRequest(http.MethodPut, "/nodes/api-key", strings.NewReader(`{"key":"`+key+`"}`)))
	if put.Code != http.StatusOK || !strings.Contains(put.Body.String(), `"configured":true`) {
		t.Fatalf("set cluster API key status/body = %d/%s", put.Code, put.Body.String())
	}
	digest := sha256.Sum256([]byte(key))
	wantHash := hex.EncodeToString(digest[:])
	stored, found, err := state.GetClusterState(ctx, clusterAPIKeyState)
	if err != nil || !found || stored != wantHash || strings.Contains(stored, key) {
		t.Fatalf("stored cluster API key = %q, found=%v, error=%v", stored, found, err)
	}
	if err := state.SetClusterState(ctx, "cluster.id", "cluster_0123456789ab"); err != nil {
		t.Fatal(err)
	}
	if err := state.SetClusterState(ctx, clusterPrimaryState, `{"node_id":"node-one","epoch":1}`); err != nil {
		t.Fatal(err)
	}

	identity := httptest.NewRecorder()
	srv.handleClusterIdentityAPI(identity, httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil))
	if identity.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated identity status/body = %d/%s", identity.Code, identity.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	identity = httptest.NewRecorder()
	srv.handleClusterIdentityAPI(identity, request)
	if identity.Code != http.StatusOK || !strings.Contains(identity.Body.String(), `"instance_id":"0123456789abcdef0123456789abcdef"`) || !strings.Contains(identity.Body.String(), `"cluster_id":"cluster_0123456789ab"`) || !strings.Contains(identity.Body.String(), `"role":"primary"`) {
		t.Fatalf("authenticated identity status/body = %d/%s", identity.Code, identity.Body.String())
	}

	removed := httptest.NewRecorder()
	srv.handleClusterAPIKeyAPI(removed, httptest.NewRequest(http.MethodDelete, "/nodes/api-key", nil))
	if removed.Code != http.StatusOK {
		t.Fatalf("remove cluster API key status/body = %d/%s", removed.Code, removed.Body.String())
	}
	identity = httptest.NewRecorder()
	srv.handleClusterIdentityAPI(identity, request)
	if identity.Code != http.StatusUnauthorized {
		t.Fatalf("removed cluster key identity status/body = %d/%s", identity.Code, identity.Body.String())
	}
}

func TestClusterNodeSettingsPersistAtomicallyAndRespectJoinedIdentity(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration"}, Cluster: config.ClusterConfig{NodeID: "node-one", DisplayName: "Node One"}}}
	call := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/nodes/settings", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		srv.handleClusterNodeSettingsAPI(response, request)
		return response
	}
	updated := call(`{"id":"node-two","display_name":"Node Two","public_url":""}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"display_name":"Node Two"`) {
		t.Fatalf("settings update status/body = %d/%s", updated.Code, updated.Body.String())
	}
	if srv.config.Cluster.NodeID != "node-two" || srv.config.Cluster.DisplayName != "Node Two" {
		t.Fatalf("runtime cluster identity = %+v", srv.config.Cluster)
	}
	contents, err := os.ReadFile(paths.ConfigFile())
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]any
	if err := yaml.Unmarshal(contents, &persisted); err != nil {
		t.Fatal(err)
	}
	cluster, ok := persisted["cluster"].(map[string]any)
	if !ok || cluster["node_id"] != "node-two" || cluster["display_name"] != "Node Two" {
		t.Fatalf("persisted cluster identity = %#v", persisted["cluster"])
	}

	srv.config.Cluster.Enabled = true
	locked := call(`{"id":"node-three","display_name":"Node Three"}`)
	if locked.Code != http.StatusConflict || srv.config.Cluster.NodeID != "node-two" {
		t.Fatalf("joined identity update status/runtime = %d/%+v", locked.Code, srv.config.Cluster)
	}
}

func TestClusterNodeSettingsRejectInvalidIdentityAndPublicURLs(t *testing.T) {
	for _, body := range []string{
		`{"id":"Invalid_ID","display_name":"Node"}`,
		`{"id":"valid-id","display_name":""}`,
		`{"id":"valid-id","display_name":"Node","public_url":"http://example.com"}`,
		`{"id":"valid-id","display_name":"Node","public_url":"https://127.0.0.1"}`,
		`{"id":"valid-id","display_name":"Node","public_url":"https://localhost.example.internal"}`,
		`{"id":"valid-id","display_name":"Node","unexpected":true}`,
	} {
		t.Run(body, func(t *testing.T) {
			t.Setenv("CONFIG_DIR", t.TempDir())
			srv := &Server{config: &config.Config{Server: config.ServerSettings{AdminPath: "administration"}}}
			request := httptest.NewRequest(http.MethodPatch, "/settings", strings.NewReader(body))
			response := httptest.NewRecorder()
			srv.handleClusterNodeSettingsAPI(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("invalid settings status/body = %d/%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestClusterPublicAddressRejectsReservedRanges(t *testing.T) {
	for _, address := range []string{"10.0.0.1", "127.0.0.1", "100.64.0.1", "192.0.2.1", "198.18.0.1", "203.0.113.1", "2001:db8::1", "::1", "fc00::1"} {
		if publicUnicastAddress(netip.MustParseAddr(address)) {
			t.Errorf("publicUnicastAddress(%q) = true, want false", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !publicUnicastAddress(netip.MustParseAddr(address)) {
			t.Errorf("publicUnicastAddress(%q) = false, want true", address)
		}
	}
}

func TestClusterNodeSettingsRouteRequiresServerAdmin(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/nodes/settings", nil)
	response := httptest.NewRecorder()
	srv.router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated node settings status/body = %d/%s", response.Code, response.Body.String())
	}
}

func TestClusterNodeIdentityAndRemovalPagesRenderForAdministrators(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "operator"}
	call := func(path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		if strings.HasSuffix(path, "/nodes/settings") {
			srv.handleAdminNodeSettingsPage(response, request)
		} else {
			srv.handleAdminNodeRemovePage(response, request)
		}
		return response
	}
	settings := call("/server/administration/nodes/settings")
	if settings.Code != http.StatusOK || !strings.Contains(settings.Body.String(), "Node identity") || settings.Result().Cookies() == nil {
		t.Fatalf("node identity page status/body = %d/%s", settings.Code, settings.Body.String())
	}
	remove := call("/server/administration/nodes/remove")
	if remove.Code != http.StatusOK || !strings.Contains(remove.Body.String(), "not connected to a cluster") {
		t.Fatalf("node removal page status/body = %d/%s", remove.Code, remove.Body.String())
	}
	srv.config.Cluster.Enabled = true
	remove = call("/server/administration/nodes/remove")
	if remove.Code != http.StatusOK || !strings.Contains(remove.Body.String(), `action="/server/administration/nodes/remove"`) || !strings.Contains(remove.Body.String(), `name="confirm"`) {
		t.Fatalf("joined node removal page status/body = %d/%s", remove.Code, remove.Body.String())
	}
}

func TestClusterNodeSettingsPageShowsClusterAPIKeyStateWithoutExposingSecret(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	state := newTestClusterStateStore()
	srv.clusterStateStore = state
	account := createAdminProfileTestAccount(t, srv, "cluster-key-page", "correct-horse-battery")
	key := strings.Repeat("k", 64)
	digest := sha256.Sum256([]byte(key))
	if err := state.SetClusterState(context.Background(), clusterAPIKeyState, hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/settings", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminNodeSettingsPage(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "CLUSTER_API_KEY is enabled") || !strings.Contains(body, "Remove cluster API key") || !strings.Contains(body, "Replace cluster API key") {
		t.Fatalf("configured cluster key settings page status/body = %d/%s", response.Code, body)
	}
	if strings.Contains(body, key) || strings.Contains(body, hex.EncodeToString(digest[:])) {
		t.Fatal("node settings page exposed the cluster API key or its stored hash")
	}
}

func TestLocalSQLiteDoesNotExposeClusterAPIKeyControls(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "standalone-cluster-key", "correct-horse-battery")
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/settings", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminNodeSettingsPage(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "cluster-api-key-title") {
		t.Fatalf("standalone node settings page status/body = %d/%s", response.Code, response.Body.String())
	}
	keyRequest := httptest.NewRequest(http.MethodPut, "/nodes/api-key", strings.NewReader(`{"key":"`+strings.Repeat("a", 64)+`"}`))
	keyResponse := httptest.NewRecorder()
	srv.handleClusterAPIKeyAPI(keyResponse, keyRequest)
	if keyResponse.Code != http.StatusConflict {
		t.Fatalf("standalone cluster API key PUT status/body = %d/%s, want 409", keyResponse.Code, keyResponse.Body.String())
	}
}

func TestClusterAPIKeyPageActionsRequireConfirmationAndUpdateHashOnly(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	state := newTestClusterStateStore()
	srv.clusterStateStore = state
	account := createAdminProfileTestAccount(t, srv, "cluster-key-actions", "correct-horse-battery")
	post := func(values url.Values) *httptest.ResponseRecorder {
		csrf, err := srv.csrfManager.GenerateToken("")
		if err != nil {
			t.Fatal(err)
		}
		values.Set("csrf_token", csrf)
		request := httptest.NewRequest(http.MethodPost, "/server/administration/nodes/settings", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminNodeSettingsPage(response, request)
		return response
	}
	key := strings.Repeat("q", 64)
	form := url.Values{
		"action":           {"set_cluster_api_key"},
		"key":              {key},
		"confirmation":     {"SET CLUSTER API KEY"},
		"reason":           {"Automated cluster bootstrap is configured."},
		"current_password": {"correct-horse-battery"},
	}
	form.Set("confirmation", "SET CLUSTER API")
	response := post(form)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "cluster_api_key_error") {
		t.Fatalf("invalid confirmation status/location = %d/%q", response.Code, response.Header().Get("Location"))
	}
	if _, found, err := state.GetClusterState(context.Background(), clusterAPIKeyState); err != nil || found {
		t.Fatalf("invalid confirmation stored a key: found=%v err=%v", found, err)
	}
	form.Set("confirmation", "SET CLUSTER API KEY")
	response = post(form)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "cluster_api_key_set") {
		t.Fatalf("set action status/location = %d/%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	digest := sha256.Sum256([]byte(key))
	stored, found, err := state.GetClusterState(context.Background(), clusterAPIKeyState)
	if err != nil || !found || stored != hex.EncodeToString(digest[:]) || strings.Contains(stored, key) {
		t.Fatalf("stored key hash = %q found=%v err=%v", stored, found, err)
	}

	remove := url.Values{
		"action":           {"remove_cluster_api_key"},
		"confirmation":     {"REMOVE CLUSTER API KEY"},
		"reason":           {"The automated cluster bootstrap is complete."},
		"current_password": {"incorrect-password"},
	}
	response = post(remove)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "cluster_api_key_error") {
		t.Fatalf("invalid password removal status/location = %d/%q", response.Code, response.Header().Get("Location"))
	}
	if _, found, err := state.GetClusterState(context.Background(), clusterAPIKeyState); err != nil || !found {
		t.Fatalf("invalid password removed the key: found=%v err=%v", found, err)
	}
	remove.Set("current_password", "correct-horse-battery")
	response = post(remove)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "cluster_api_key_removed") {
		t.Fatalf("remove action status/location = %d/%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, found, err := state.GetClusterState(context.Background(), clusterAPIKeyState); err != nil || found {
		t.Fatalf("successful removal left the key configured: found=%v err=%v", found, err)
	}
}

func TestClusterNodeAddPageRendersLocalizedIdentityAndStatus(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "operator"}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/add", nil)
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminNodeAddPage(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Add node") || !strings.Contains(body, "Cluster status") || !strings.Contains(body, "Node identity settings") {
		t.Fatalf("node addition page status/body = %d/%s", response.Code, body)
	}
	if strings.Contains(body, `action="/server/administration/nodes/add"`) {
		t.Fatal("node addition page renders an unregistered mutation action")
	}
}

func TestClusterNodePagesHandleStandaloneStorageSafely(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}
	listRequest := httptest.NewRequest(http.MethodGet, "/server/administration/nodes", nil)
	listResponse := httptest.NewRecorder()
	srv.handleAdminNodesPage(listResponse, listRequest, account)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), "This node is not connected to a cluster.") {
		t.Fatalf("node list status/body = %d/%s", listResponse.Code, listResponse.Body.String())
	}
	detailRequest := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/node-1", nil)
	detailRequest.SetPathValue("node", "node-1")
	detailResponse := httptest.NewRecorder()
	detailRequest = detailRequest.WithContext(admin.WithContext(detailRequest.Context(), &admin.Account{ID: 1, Username: "operator"}))
	srv.handleAdminNodeDetailPage(detailResponse, detailRequest)
	if detailResponse.Code != http.StatusNotFound {
		t.Fatalf("node detail status/body = %d/%s", detailResponse.Code, detailResponse.Body.String())
	}
}

func TestClusterLeaveReportRoundTripsAndRendersOnNodeList(t *testing.T) {
	want := clusterLeaveSuccess{
		NodeID: "builder-1",
		Mode:   "standalone",
		clusterLeaveReport: clusterLeaveReport{
			Exported: []clusterLeaveExportedTable{{Table: "users", Rows: 4}},
			Excluded: []clusterLeaveExcludedTable{{Table: "srv_nodes", Destination: "none"}},
		},
	}
	encoded, err := encodeClusterLeaveSuccess(want)
	if err != nil {
		t.Fatalf("encodeClusterLeaveSuccess() error = %v", err)
	}
	got, err := decodeClusterLeaveSuccess(encoded)
	if err != nil {
		t.Fatalf("decodeClusterLeaveSuccess() error = %v", err)
	}
	if got.NodeID != want.NodeID || got.Mode != want.Mode || len(got.Exported) != 1 || got.Exported[0] != want.Exported[0] || len(got.Excluded) != 1 || got.Excluded[0] != want.Excluded[0] {
		t.Fatalf("decoded report = %#v, want %#v", got, want)
	}
	if _, err := decodeClusterLeaveSuccess("not-a-report"); err == nil {
		t.Fatal("decodeClusterLeaveSuccess() accepted an invalid report")
	}
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes?leave_report="+url.QueryEscape(encoded), nil)
	response := httptest.NewRecorder()
	srv.handleAdminNodesPage(response, request, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	body := response.Body.String()
	for _, expected := range []string{"Cluster leave report", "builder-1", "Verified exported tables", "users", "4", "srv_nodes", "none"} {
		if !strings.Contains(body, expected) {
			t.Errorf("node list report does not contain %q: %s", expected, body)
		}
	}
}

func TestClusterNodeSettingsAPIGetAndMethodHandling(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	srv := &Server{config: &config.Config{Server: config.ServerSettings{Domain: "reference.example", URLDomains: []string{"node.example.com"}}}}
	get := httptest.NewRecorder()
	srv.handleClusterNodeSettingsAPI(get, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"public_url":"https://node.example.com"`) {
		t.Fatalf("settings GET status/body = %d/%s", get.Code, get.Body.String())
	}
	contents, err := os.ReadFile(paths.ConfigFile())
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]any
	if err := yaml.Unmarshal(contents, &persisted); err != nil {
		t.Fatal(err)
	}
	cluster, ok := persisted["cluster"].(map[string]any)
	if !ok || cluster["node_id"] == "" || cluster["display_name"] != "reference.example" || cluster["public_url"] != "https://node.example.com" {
		t.Fatalf("default cluster identity was not persisted: %#v", persisted["cluster"])
	}
	method := httptest.NewRecorder()
	srv.handleClusterNodeSettingsAPI(method, httptest.NewRequest(http.MethodPut, "/settings", nil))
	if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != "GET, PATCH" {
		t.Fatalf("settings unsupported method = %d Allow=%q", method.Code, method.Header().Get("Allow"))
	}
}

func TestClusterNodeSettingsGetFailsWhenDefaultIdentityCannotBePersisted(t *testing.T) {
	configPath := t.TempDir() + "/not-a-directory"
	if err := os.WriteFile(configPath, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configPath)
	srv := &Server{config: &config.Config{}}
	response := httptest.NewRecorder()
	srv.handleClusterNodeSettingsAPI(response, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("settings GET persistence failure status/body = %d/%s", response.Code, response.Body.String())
	}
}

func TestDefaultClusterNodeID(t *testing.T) {
	for _, tc := range []struct {
		hostname string
		want     string
	}{
		{hostname: "Node-1.example.com", want: "node-1"},
		{hostname: "invalid_hostname.example", want: "^node-[0-9a-f]{8}$"},
	} {
		got := defaultClusterNodeID(tc.hostname)
		if tc.want[0] == '^' {
			if !regexp.MustCompile(tc.want).MatchString(got) {
				t.Errorf("defaultClusterNodeID(%q) = %q, want match %q", tc.hostname, got, tc.want)
			}
		} else if got != tc.want {
			t.Errorf("defaultClusterNodeID(%q) = %q, want %q", tc.hostname, got, tc.want)
		}
	}
}
