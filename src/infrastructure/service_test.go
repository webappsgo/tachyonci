package infrastructure

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func newInfrastructureTest(t *testing.T) (context.Context, *database.Database, *Service, int, int) {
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
	userService := users.NewService(db)
	first, err := userService.Register(ctx, &users.CreateUserRequest{Username: "owner-one", Email: "one@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := userService.Register(ctx, &users.CreateUserRequest{Username: "owner-two", Email: "two@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, db, NewService(db, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", "sqlite"), first.ID, second.ID
}

func TestConnectionCredentialsAreEncryptedAndNeverReturned(t *testing.T) {
	ctx, db, service, ownerID, otherID := newInfrastructureTest(t)
	created, err := service.CreateConnection(ctx, ownerID, CreateConnectionRequest{
		Kind: KindCloud, Provider: "aws", Name: "production", Credentials: map[string]string{"access_key": "AKIA-private-value", "secret_key": "private-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !created.SecretConfigured {
		t.Fatal("created connection did not report configured credentials")
	}
	var stored string
	if err := db.QueryRow(ctx, "SELECT credentials_encrypted FROM cloud_accounts WHERE user_id = ?", ownerID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "AKIA-private-value") || strings.Contains(stored, "private-secret") {
		t.Fatal("cloud credentials were stored in plaintext")
	}
	listed, err := service.ListConnections(ctx, ownerID)
	if err != nil || len(listed) != 1 || !listed[0].SecretConfigured {
		t.Fatalf("ListConnections() = %+v, %v", listed, err)
	}
	serialized, err := json.Marshal(listed)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serialized), "private-secret") || strings.Contains(string(serialized), "AKIA-private-value") {
		t.Fatal("connection metadata exposed credential values")
	}
	if _, err := service.GetConnection(ctx, otherID, created.ID); err != ErrNotFound {
		t.Fatalf("cross-owner GetConnection() error = %v, want ErrNotFound", err)
	}
	if err := service.DeleteConnection(ctx, otherID, created.ID); err != ErrNotFound {
		t.Fatalf("cross-owner DeleteConnection() error = %v, want ErrNotFound", err)
	}
	if _, err := service.GetConnection(ctx, ownerID, created.ID); err != nil {
		t.Fatalf("owner lost connection after cross-owner delete attempt: %v", err)
	}
}

func TestPrivateServerConnectionEncryptsMetadataAndOwnerScopesMutation(t *testing.T) {
	ctx, db, service, ownerID, otherID := newInfrastructureTest(t)
	created, err := service.CreateConnection(ctx, ownerID, CreateConnectionRequest{
		Kind: KindPrivateServer, Provider: "ssh", Name: "build-host",
		Details:     map[string]string{"host": "build.example.test", "port": "22"},
		Credentials: map[string]string{"username": "builder", "private_key": "PRIVATE KEY DATA"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var encrypted string
	if err := db.QueryRow(ctx, "SELECT connection_details_encrypted FROM user_nodes WHERE user_id = ?", ownerID).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(encrypted, "build.example.test") || strings.Contains(encrypted, "PRIVATE KEY DATA") {
		t.Fatal("private-server connection details or credentials were stored in plaintext")
	}
	got, err := service.GetConnection(ctx, ownerID, created.ID)
	if err != nil || got.Details["host"] != "build.example.test" || !got.SecretConfigured {
		t.Fatalf("GetConnection() = %+v, %v", got, err)
	}
	if _, err := service.UpdateConnection(ctx, otherID, created.ID, UpdateConnectionRequest{Name: "hijacked"}); err != ErrNotFound {
		t.Fatalf("cross-owner UpdateConnection() error = %v, want ErrNotFound", err)
	}
	got, err = service.GetConnection(ctx, ownerID, created.ID)
	if err != nil || got.Name != "build-host" {
		t.Fatalf("cross-owner update changed connection: %+v, %v", got, err)
	}
}

func TestBudgetsAreValidatedAndScopedToOwner(t *testing.T) {
	ctx, _, service, ownerID, otherID := newInfrastructureTest(t)
	monthly := 750.0
	if err := service.SetBudgets(ctx, ownerID, &monthly, map[string]float64{"aws": 500, "gcp": 250}); err != nil {
		t.Fatal(err)
	}
	settings, err := service.GetBudgets(ctx, ownerID)
	if err != nil || settings.MonthlyBudget == nil || *settings.MonthlyBudget != monthly || settings.ProviderBudgets["aws"] != 500 {
		t.Fatalf("owner budget settings = %+v, %v", settings, err)
	}
	other, err := service.GetBudgets(ctx, otherID)
	if err != nil || other.MonthlyBudget != nil || len(other.ProviderBudgets) != 0 {
		t.Fatalf("other owner's budget settings = %+v, %v", other, err)
	}
	if err := service.SetBudgets(ctx, ownerID, nil, map[string]float64{"unknown": 10}); err != ErrInvalid {
		t.Fatalf("invalid provider budget error = %v, want ErrInvalid", err)
	}
	if err := service.SetBudgets(ctx, ownerID, nil, map[string]float64{"aws": -1}); err != ErrInvalid {
		t.Fatalf("negative provider budget error = %v, want ErrInvalid", err)
	}
}

func TestBudgetWritesUseUsersStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	owner, err := users.NewService(db).Register(ctx, &users.CreateUserRequest{
		Username: "budget-owner", Email: "budget-owner@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	monthly := 750.0
	service := NewService(db, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", "sqlite")
	if err := service.SetBudgets(ctx, owner.ID, &monthly, map[string]float64{"aws": 500}); err != nil {
		t.Fatalf("write budget through users.db: %v", err)
	}
	settings, err := service.GetBudgets(ctx, owner.ID)
	if err != nil || settings.MonthlyBudget == nil || *settings.MonthlyBudget != monthly || settings.ProviderBudgets["aws"] != 500 {
		t.Fatalf("read stored budget = %+v, %v", settings, err)
	}
}

func TestConnectionServiceUsesSplitUsersStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	owner, err := users.NewService(db).Register(ctx, &users.CreateUserRequest{
		Username: "connection-owner", Email: "connection-owner@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(db, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", "sqlite")
	connection, err := service.CreateConnection(ctx, owner.ID, CreateConnectionRequest{
		Kind: KindCloud, Provider: "aws", Name: "deployment", Credentials: map[string]string{"access_key": "private"},
	})
	if err != nil {
		t.Fatalf("create cloud connection through users.db: %v", err)
	}
	listed, err := service.ListConnections(ctx, owner.ID)
	if err != nil || len(listed) != 1 || listed[0].ID != connection.ID {
		t.Fatalf("list split-store connections = %+v, %v", listed, err)
	}
	loaded, err := service.GetConnection(ctx, owner.ID, connection.ID)
	if err != nil || loaded.Name != "deployment" {
		t.Fatalf("read split-store connection = %+v, %v", loaded, err)
	}
	updated, err := service.UpdateConnection(ctx, owner.ID, connection.ID, UpdateConnectionRequest{Name: "production"})
	if err != nil || updated.Name != "production" {
		t.Fatalf("update split-store connection = %+v, %v", updated, err)
	}
	if err := service.DeleteConnection(ctx, owner.ID, connection.ID); err != nil {
		t.Fatalf("delete split-store connection: %v", err)
	}
	if err := db.ReadSQLiteFile(ctx, database.UsersDatabase, func(reader database.ReadQuerier) error {
		var count int
		if err := reader.QueryRow("SELECT COUNT(*) FROM cloud_accounts WHERE user_id = ?", owner.ID).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return fmt.Errorf("users.db retained %d deleted cloud accounts", count)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify users.db after connection lifecycle: %v", err)
	}
}

func TestCloudAndStorageConnectionLifecycle(t *testing.T) {
	ctx, db, service, ownerID, _ := newInfrastructureTest(t)
	cloud, err := service.CreateConnection(ctx, ownerID, CreateConnectionRequest{
		Kind: KindCloud, Provider: "gcp", Name: "staging", Credentials: map[string]string{"service_account": "secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := service.UpdateConnection(ctx, ownerID, cloud.ID, UpdateConnectionRequest{Name: "staging-west", Credentials: map[string]string{}})
	if err != nil || updated.Name != "staging-west" || updated.SecretConfigured {
		t.Fatalf("updated cloud connection = %+v, %v", updated, err)
	}
	if _, err := service.UpdateConnection(ctx, ownerID, cloud.ID, UpdateConnectionRequest{Details: map[string]string{"region": "west"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cloud details update error = %v, want ErrInvalid", err)
	}
	if _, err := db.Exec(ctx, "UPDATE cloud_accounts SET current_spend = ? WHERE user_id = ? AND provider = ?", 12.5, ownerID, "gcp"); err != nil {
		t.Fatal(err)
	}

	storage, err := service.CreateConnection(ctx, ownerID, CreateConnectionRequest{
		Kind: KindStorage, Provider: "s3_compatible", Name: "artifacts",
		Details:     map[string]string{"bucket": "build-output", "region": "us-east-1", "endpoint": "https://storage.example.test", "path_style": "true", "private": "must-not-be-returned"},
		Credentials: map[string]string{"access_key": "private-access", "secret_key": "private-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	updated, err = service.UpdateConnection(ctx, ownerID, storage.ID, UpdateConnectionRequest{
		Details: map[string]string{"region": "us-east-1"}, Credentials: map[string]string{"access_key": "private", "secret_key": "private-secret"},
	})
	if err != nil || !updated.SecretConfigured || updated.Details["region"] != "us-east-1" || updated.Details["private"] != "" {
		t.Fatalf("updated storage connection = %+v, %v", updated, err)
	}
	settings, err := service.GetBudgets(ctx, ownerID)
	if err != nil || !settings.SpendAvailable["gcp"] || settings.ProviderSpend["gcp"] != 12.5 || settings.SpendAvailable["s3_compatible"] {
		t.Fatalf("spend availability = %+v, %v", settings, err)
	}
	if err := service.DeleteConnection(ctx, ownerID, storage.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.GetConnection(ctx, ownerID, storage.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted storage connection error = %v, want ErrNotFound", err)
	}
	if err := service.DeleteConnection(ctx, ownerID, cloud.ID); err != nil {
		t.Fatal(err)
	}
}

func TestInfrastructureValidationAndIdentifiers(t *testing.T) {
	valid := CreateConnectionRequest{Kind: KindCloud, Provider: "aws", Name: "build", Credentials: map[string]string{"key": "value"}}
	if err := validateConnection(valid.Kind, valid.Provider, valid.Name, valid.Details, valid.Credentials); err != nil {
		t.Fatalf("valid cloud connection rejected: %v", err)
	}
	invalid := []CreateConnectionRequest{
		{Kind: KindCloud, Provider: "unknown", Name: "build"},
		{Kind: KindCloud, Provider: "aws", Name: " "},
		{Kind: KindCloud, Provider: "aws", Name: "build", Details: map[string]string{"region": "west"}},
		{Kind: KindPrivateServer, Provider: "ssh", Name: "host", Details: map[string]string{"host": "build.example.test", "port": "65536"}},
		{Kind: KindPrivateServer, Provider: "ssh", Name: "host", Details: map[string]string{"host": "build.example.test", "port": "22", "": "invalid"}},
		{Kind: KindStorage, Provider: "s3", Name: "bucket"},
		{Kind: Kind("unknown"), Provider: "x", Name: "x"},
	}
	for index, request := range invalid {
		if err := validateConnection(request.Kind, request.Provider, request.Name, request.Details, request.Credentials); !errors.Is(err, ErrInvalid) {
			t.Errorf("invalid connection %d error = %v, want ErrInvalid", index, err)
		}
	}
	for _, id := range []string{"unknown_1", "cloud_0", "cloud_nope", "storage_-1"} {
		if _, _, err := parseConnectionID(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("parseConnectionID(%q) error = %v, want ErrNotFound", id, err)
		}
	}
	for _, test := range []struct {
		id   int
		kind Kind
		want string
	}{{id: 12, kind: KindCloud, want: "cloud_12"}, {id: 5, kind: KindStorage, want: "storage_5"}} {
		if test.kind == KindCloud {
			if got := cloudConnectionID(test.id); got != test.want {
				t.Errorf("cloudConnectionID() = %q, want %q", got, test.want)
			}
		} else if got := nodeConnectionID(test.kind, test.id); got != test.want {
			t.Errorf("nodeConnectionID() = %q, want %q", got, test.want)
		}
	}
	if value := publicDetails(map[string]string{"host": "server", "private": "secret", "region": "west"}); value["private"] != "" || value["host"] != "server" {
		t.Fatalf("publicDetails() exposed private values: %#v", value)
	}
	if got := decodeStoredCiphertext(`"ciphertext"`); got != "ciphertext" {
		t.Fatalf("decodeStoredCiphertext() = %q", got)
	}
	if got := decodeStoredCiphertext("legacy-ciphertext"); got != "legacy-ciphertext" {
		t.Fatalf("decodeStoredCiphertext() legacy = %q", got)
	}
	if got := CloudProviders(); len(got) != 8 || !validCloudProvider(got[0]) || validCloudProvider("unknown") {
		t.Fatalf("CloudProviders() = %#v", got)
	}
	if !validBudget(0) || validBudget(-1) || validBudget(1e12) || !validPort("22") || validPort("0") {
		t.Fatal("budget or port validators accepted invalid input")
	}
}

func TestStorageConnectionCannotChangeOrRevokeWhileProjectReferencesIt(t *testing.T) {
	ctx, db, service, ownerID, _ := newInfrastructureTest(t)
	connection, err := service.CreateConnection(ctx, ownerID, CreateConnectionRequest{
		Kind: KindStorage, Provider: "s3", Name: "project-artifacts",
		Details:     map[string]string{"bucket": "build-output", "region": "us-east-1"},
		Credentials: map[string]string{"access_key": "owner-access", "secret_key": "owner-secret"},
	})
	if err != nil {
		t.Fatalf("CreateConnection() error = %v", err)
	}
	if _, err := db.Exec(ctx, "INSERT INTO projects(user_id, name, repository_url, storage_connection_id) VALUES (?, ?, ?, ?)", ownerID, "bound-project", "https://example.test/owner/repo", connection.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpdateConnection(ctx, ownerID, connection.ID, UpdateConnectionRequest{Credentials: map[string]string{"access_key": "replacement", "secret_key": "replacement"}}); !errors.Is(err, ErrConnectionInUse) {
		t.Fatalf("UpdateConnection() error = %v, want ErrConnectionInUse", err)
	}
	if err := service.DeleteConnection(ctx, ownerID, connection.ID); !errors.Is(err, ErrConnectionInUse) {
		t.Fatalf("DeleteConnection() error = %v, want ErrConnectionInUse", err)
	}
	if _, err := db.Exec(ctx, "UPDATE projects SET storage_connection_id = '' WHERE user_id = ?", ownerID); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteConnection(ctx, ownerID, connection.ID); err != nil {
		t.Fatalf("DeleteConnection() after unbinding = %v", err)
	}
}

func TestStorageCredentialsCanBeCapturedInsideOwnerDeletionTransaction(t *testing.T) {
	ctx, db, service, ownerID, otherID := newInfrastructureTest(t)
	connection, err := service.CreateConnection(ctx, ownerID, CreateConnectionRequest{
		Kind: KindStorage, Provider: "s3", Name: "deletion-artifacts",
		Details:     map[string]string{"bucket": "build-output", "region": "us-east-1"},
		Credentials: map[string]string{"access_key": "owner-access", "secret_key": "owner-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var captured *StorageCredentials
	if err := db.WriteForTable(ctx, "user_nodes", func(tx *sql.Tx) error {
		var err error
		captured, err = service.GetStorageCredentialsInTx(ctx, tx, ownerID, connection.ID)
		return err
	}); err != nil {
		t.Fatalf("capture owner storage credentials in deletion transaction: %v", err)
	}
	if captured == nil || captured.Provider != "s3" || captured.Details["bucket"] != "build-output" || captured.Credentials["secret_key"] != "owner-secret" {
		t.Fatalf("captured storage credentials = %+v, want decrypted owner connection", captured)
	}
	if err := db.WriteForTable(ctx, "user_nodes", func(tx *sql.Tx) error {
		_, err := service.GetStorageCredentialsInTx(ctx, tx, otherID, connection.ID)
		return err
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner transaction credential lookup error = %v, want ErrNotFound", err)
	}
}

func TestPostgresConnectionTableAndPlaceholderMapping(t *testing.T) {
	query, err := database.ResolveSQLTableNames("postgresql", "SELECT id FROM cloud_accounts WHERE id = ?")
	if err != nil {
		t.Fatal(err)
	}
	if got := database.BindSQLPlaceholders("postgresql", query); got != "SELECT id FROM usr_cloud_accounts WHERE id = $1" {
		t.Fatalf("PostgreSQL query mapping = %q", got)
	}
	service := &Service{}
	if !errors.Is(service.connectionWriteError(errors.New("duplicate key value violates unique constraint")), ErrConflict) {
		t.Fatal("duplicate connection error was not mapped to ErrConflict")
	}
	original := errors.New("connection unavailable")
	if got := service.connectionWriteError(original); got != original {
		t.Fatalf("unrelated connection error changed: %v", got)
	}
}
