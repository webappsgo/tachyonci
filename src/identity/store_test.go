package identity

import (
	"context"
	"database/sql"
	"strconv"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	credentials "github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestProviderRegistryCRUDAndSecretProjections(t *testing.T) {
	provider := Provider{
		Type: ProviderOIDC, Name: "work", DisplayName: "Work SSO", Enabled: true,
		OIDC: &OIDCConfig{Issuer: "https://idp.example", ClientID: "tachyonci", ClientSecret: "provider-secret"},
	}
	registry, err := NewProviderRegistry([]Provider{provider})
	if err != nil {
		t.Fatal(err)
	}
	public, err := registry.GetPublic(ProviderOIDC, "work")
	if err != nil {
		t.Fatal(err)
	}
	if public.OIDC.ClientSecret != "" {
		t.Fatal("public provider projection exposed its client secret")
	}
	if provider.OIDC.ClientSecret != "provider-secret" {
		t.Fatal("public projection mutated the registry input")
	}
	if err := registry.Create(Provider{Type: ProviderLDAP, Name: "directory", DisplayName: "Directory", LDAP: &LDAPConfig{Server: "ldap://127.0.0.1", BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})", TLSMode: "none"}}); err != nil {
		t.Fatal(err)
	}
	updated := provider
	updated = cloneProvider(updated)
	updated.DisplayName = "Updated Work SSO"
	if err := registry.Update(updated); err != nil {
		t.Fatal(err)
	}
	listed := registry.List(ProviderOIDC)
	if len(listed) != 1 || listed[0].DisplayName != "Updated Work SSO" {
		t.Fatalf("registry update/list returned %#v", listed)
	}
	if err := registry.Delete(ProviderOIDC, "work"); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Get(ProviderOIDC, "work"); err != ErrProviderNotFound {
		t.Fatalf("deleted provider remained available: %v", err)
	}
	if _, err := NewProviderRegistry([]Provider{provider, provider}); err == nil {
		t.Fatal("duplicate provider definitions were accepted")
	}
	samlProvider := Provider{Type: ProviderSAML, Name: "saml", DisplayName: "SAML", Enabled: true, SAML: &SAMLConfig{IDPMetadataXML: "<EntityDescriptor/>", SPEntityID: "https://sp.example/entity", ACSURL: "https://sp.example/acs"}}
	samlRegistry, err := NewProviderRegistry([]Provider{samlProvider})
	if err != nil {
		t.Fatal(err)
	}
	generated, err := samlRegistry.Get(ProviderSAML, "saml")
	if err != nil {
		t.Fatal(err)
	}
	if generated.SAML.SPCertificatePEM == "" || generated.SAML.SPPrivateKeyPEM == "" || samlProvider.SAML.SPPrivateKeyPEM != "" {
		t.Fatal("SAML registry did not generate and isolate its SP keypair")
	}
}

func TestProviderSecretsEncryptAndDecryptWithoutMutatingInput(t *testing.T) {
	encryptor := credentials.NewEncryptor("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	provider := Provider{Type: ProviderOIDC, Name: "work", DisplayName: "Work SSO", OIDC: &OIDCConfig{Issuer: "https://idp.example", ClientID: "tachyonci", ClientSecret: "provider-secret"}}
	encrypted, err := EncryptProviderSecrets(provider, encryptor)
	if err != nil {
		t.Fatal(err)
	}
	if encrypted.OIDC.ClientSecret == "provider-secret" || provider.OIDC.ClientSecret != "provider-secret" {
		t.Fatal("secret encryption failed or mutated the caller's configuration")
	}
	decrypted, err := DecryptProviderSecrets(encrypted, encryptor)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted.OIDC.ClientSecret != "provider-secret" {
		t.Fatal("secret decryption did not restore the original value")
	}
	samlProvider := Provider{Type: ProviderSAML, Name: "work", SAML: &SAMLConfig{SPPrivateKeyPEM: "active-key", SPPrivateKeyPEMNext: "staged-key"}}
	encryptedSAML, err := EncryptProviderSecrets(samlProvider, encryptor)
	if err != nil {
		t.Fatal(err)
	}
	if encryptedSAML.SAML.SPPrivateKeyPEM == "active-key" || encryptedSAML.SAML.SPPrivateKeyPEMNext == "staged-key" {
		t.Fatal("SAML active and staged private keys were not encrypted")
	}
	publicSAML := PublicProvider(samlProvider)
	if publicSAML.SAML.SPPrivateKeyPEM != "" || publicSAML.SAML.SPPrivateKeyPEMNext != "" {
		t.Fatal("SAML private keys were exposed by PublicProvider")
	}
	decryptedSAML, err := DecryptProviderSecrets(encryptedSAML, encryptor)
	if err != nil || decryptedSAML.SAML.SPPrivateKeyPEM != "active-key" || decryptedSAML.SAML.SPPrivateKeyPEMNext != "staged-key" {
		t.Fatalf("SAML private-key round trip = (%v, %v)", decryptedSAML.SAML, err)
	}
}

func TestAccountLinkStorePersistsDistinctAccountsAndMappings(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: t.TempDir() + "/identity.db", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewAccountLinkStore(db)
	if err != nil {
		t.Fatal(err)
	}
	userResult, err := db.Exec(ctx, "INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "external-user", "external-user@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := userResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	adminResult, err := db.Exec(ctx, "INSERT INTO admins (username, password) VALUES (?, ?)", "external-admin", "hash")
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := adminResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	link := ExternalAccountLink{ProviderType: ProviderOIDC, ProviderName: "work", Subject: "subject-1", AccountKind: "user", AccountID: strconv.FormatInt(userID, 10), Groups: []string{"engineering"}, Role: "user"}
	if err := store.Upsert(ctx, link); err != nil {
		t.Fatal(err)
	}
	link.Groups = []string{"admins", "engineering"}
	link.Role = "admin"
	if err := store.Upsert(ctx, link); err != nil {
		t.Fatal(err)
	}
	adminLink := link
	adminLink.AccountKind = "admin"
	adminLink.AccountID = strconv.FormatInt(adminID, 10)
	if err := store.Upsert(ctx, adminLink); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, ProviderOIDC, "work", "subject-1", "user")
	if err != nil {
		t.Fatal(err)
	}
	if got.AccountKind != "user" || got.AccountID != strconv.FormatInt(userID, 10) || got.Role != "user" || len(got.Groups) != 2 {
		t.Fatalf("upserted account link was not refreshed: %#v", got)
	}
	duplicateResult, err := db.Exec(ctx, "INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", "duplicate-external-user", "duplicate-external-user@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	duplicateID, err := duplicateResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	duplicateLink := link
	duplicateLink.AccountID = strconv.FormatInt(duplicateID, 10)
	if err := store.Upsert(ctx, duplicateLink); err == nil {
		t.Fatal("a second user account claimed the same provider identity")
	}
	adminGot, err := store.Get(ctx, ProviderOIDC, "work", "subject-1", "admin")
	if err != nil || adminGot.AccountID != strconv.FormatInt(adminID, 10) {
		t.Fatalf("external subject did not resolve its distinct admin account: %#v (%v)", adminGot, err)
	}
	var identityTableCount int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'external_account_links'").Scan(&identityTableCount); err != nil {
		t.Fatal(err)
	}
	if identityTableCount != 0 {
		t.Fatal("external identity data was stored in an unregistered linking table")
	}
	if err := store.DeleteProvider(ctx, ProviderOIDC, "work"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, ProviderOIDC, "work", "subject-1", "user"); err != ErrAccountLinkNotFound {
		t.Fatalf("deleted provider link remained available: %v", err)
	}
	var source string
	if err := db.QueryRow(ctx, "SELECT source FROM users WHERE id = ?", userID).Scan(&source); err != nil || source != "local" {
		t.Fatalf("provider removal did not reset account identity: source=%q err=%v", source, err)
	}
}

func TestAccountLinkStoreRefusesAmbiguousLegacyIdentity(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: t.TempDir() + "/identity.db", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.WriteForTable(ctx, "users", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DROP INDEX "idx_users_source_external"`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `CREATE INDEX "idx_users_source_external" ON "users" (source, external_id) WHERE external_id IS NOT NULL`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"legacy-identity-a", "legacy-identity-b"} {
		if _, err := db.Exec(ctx, "INSERT INTO users (username, email, password_hash, source, external_id, role_id) VALUES (?, ?, ?, ?, ?, 3)", username, username+"@example.test", "hash", "oidc:work", "shared-subject"); err != nil {
			t.Fatal(err)
		}
	}
	store, err := NewAccountLinkStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, ProviderOIDC, "work", "shared-subject", "user"); err == nil {
		t.Fatal("ambiguous legacy identity selected an arbitrary account")
	}
}
