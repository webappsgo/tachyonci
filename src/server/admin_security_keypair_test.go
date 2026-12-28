package server

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/securitykey"
)

func TestAdminSecurityKeypairGeneratesOnceAndServesPublicKey(t *testing.T) {
	server := newRouterIntegrationServer(t)
	server.config.Server.ApplicationName = "TachyonCI Test"
	server.config.Server.Contact.Security.Email = "security@example.test"
	manager, err := securitykey.NewManager(paths.ConfigDir(), []byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	server.securityKeyManager = manager
	if err := server.initializeSecurityKeyMetadata(context.Background()); err != nil {
		t.Fatal(err)
	}
	account := &admin.Account{ID: 1, Username: "keypair-admin"}

	get := httptest.NewRequest(http.MethodGet, "/server/administration/security/keypair", nil)
	get = get.WithContext(admin.WithContext(get.Context(), account))
	page := httptest.NewRecorder()
	server.handleAdminSection(page, get)
	pageHasGenerate := strings.Contains(page.Body.String(), `action="/server/administration/security/keypair/generate"`)
	pageHasCSRF := strings.Contains(page.Body.String(), `name="csrf_token"`)
	if page.Code != http.StatusOK || !pageHasGenerate || !pageHasCSRF {
		t.Fatalf("keypair page = %d %s", page.Code, page.Body.String())
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/keypair?lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(frenchRequest.Context(), account))
	frenchPage := httptest.NewRecorder()
	server.handleAdminSection(frenchPage, frenchRequest)
	for _, fragment := range []string{"Paire de clés de sécurité", "État de la paire de clés", "Générer la paire de clés"} {
		if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), fragment) {
			t.Fatalf("French keypair page missing %q: status=%d body=%s", fragment, frenchPage.Code, frenchPage.Body.String())
		}
	}

	token, err := server.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {token}}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/security/keypair/generate", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(post.Context(), account))
	generated := httptest.NewRecorder()
	server.handleAdminSection(generated, post)
	if generated.Code != http.StatusSeeOther || generated.Header().Get("Location") != "/server/administration/security/keypair?saved=1" {
		t.Fatalf("generate keypair = %d Location=%q body=%s", generated.Code, generated.Header().Get("Location"), generated.Body.String())
	}
	localizedKeypairRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/keypair?lang=fr", nil)
	localizedKeypairRequest = localizedKeypairRequest.WithContext(admin.WithContext(localizedKeypairRequest.Context(), account))
	localizedKeypairPage := httptest.NewRecorder()
	server.handleAdminSection(localizedKeypairPage, localizedKeypairRequest)
	for _, fragment := range []string{"<time datetime=", "Créée", "Expire"} {
		if localizedKeypairPage.Code != http.StatusOK || !strings.Contains(localizedKeypairPage.Body.String(), fragment) {
			t.Fatalf("localized keypair date output missing %q: %d %s", fragment, localizedKeypairPage.Code, localizedKeypairPage.Body.String())
		}
	}
	createdTimeStart := strings.Index(localizedKeypairPage.Body.String(), "<time datetime=")
	if createdTimeStart < 0 {
		t.Fatal("localized keypair page did not render a time element")
	}
	createdTimeStart = strings.Index(localizedKeypairPage.Body.String()[createdTimeStart:], ">") + createdTimeStart + 1
	createdTimeEnd := strings.Index(localizedKeypairPage.Body.String()[createdTimeStart:], "</time>") + createdTimeStart
	var rawCreatedAt string
	if err := server.db.QueryRow(context.Background(), `SELECT created_at FROM security_pgp_key_metadata WHERE id = 1`).Scan(&rawCreatedAt); err != nil {
		t.Fatal(err)
	}
	if createdTimeEnd < createdTimeStart || localizedKeypairPage.Body.String()[createdTimeStart:createdTimeEnd] == rawCreatedAt {
		t.Fatal("keypair timestamp was not rendered as localized date and time text")
	}
	if _, err := os.Stat(filepath.Join(paths.ConfigDir(), "security", "pgp.priv.asc.enc")); err != nil {
		t.Fatalf("encrypted private key not written: %v", err)
	}
	var storedFingerprint string
	if err := server.db.QueryRow(context.Background(), `SELECT fingerprint FROM security_pgp_key_metadata WHERE id = 1`).Scan(&storedFingerprint); err != nil {
		t.Fatalf("key metadata not persisted: %v", err)
	}
	managerFingerprint, err := manager.Fingerprint()
	if err != nil || storedFingerprint != managerFingerprint {
		t.Fatalf("stored fingerprint = %q, manager fingerprint = %q, error = %v", storedFingerprint, managerFingerprint, err)
	}

	publicResponse := httptest.NewRecorder()
	server.handlePGPPublicKey(publicResponse, httptest.NewRequest(http.MethodGet, "/.well-known/pgp-key.asc", nil))
	contentType := publicResponse.Header().Get("Content-Type")
	hasPublicKey := strings.Contains(publicResponse.Body.String(), "BEGIN PGP PUBLIC KEY BLOCK")
	if publicResponse.Code != http.StatusOK || contentType != "application/pgp-keys" || !hasPublicKey {
		t.Fatalf("public key GET = %d headers=%v body=%s", publicResponse.Code, publicResponse.Header(), publicResponse.Body.String())
	}

	secondToken, err := server.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form.Set("csrf_token", secondToken)
	post = httptest.NewRequest(http.MethodPost, "/server/administration/security/keypair/generate", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(post.Context(), account))
	duplicate := httptest.NewRecorder()
	server.handleAdminSection(duplicate, post)
	if duplicate.Code != http.StatusSeeOther || !strings.Contains(duplicate.Header().Get("Location"), "failed=1") {
		t.Fatalf("duplicate generation response = %d location=%q body=%s", duplicate.Code, duplicate.Header().Get("Location"), duplicate.Body.String())
	}
}

func TestAdminSecurityKeypairImportShowsIdentityReviewBeforeReplacement(t *testing.T) {
	server := newRouterIntegrationServer(t)
	server.config.Server.ApplicationName = "TachyonCI Test"
	server.config.Server.Contact.Security.Email = "security@example.test"
	server.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(server.db), &audit.Config{Enabled: true})
	manager, err := securitykey.NewManager(paths.ConfigDir(), []byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	server.securityKeyManager = manager
	if err := server.initializeSecurityKeyMetadata(context.Background()); err != nil {
		t.Fatal(err)
	}
	const password = "Keypair-Import-Password-123!"
	account, err := server.adminService.CreateExternalIdentityAccount(context.Background(), "keypair-import-admin", "keypair-import@example.test", password, "admin")
	if err != nil {
		t.Fatal(err)
	}
	actor := &UserContext{ID: int64(account.ID), Username: account.Username, IsAdmin: true}
	if err := server.generateSecurityKeypair(context.Background(), actor); err != nil {
		t.Fatal(err)
	}
	incoming, err := securitykey.NewManager(filepath.Join(t.TempDir(), "incoming"), []byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := incoming.Generate("Different Identity <other@example.test>"); err != nil {
		t.Fatal(err)
	}
	privateKey, err := incoming.DecryptPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	token, err := server.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for key, value := range map[string]string{
		"csrf_token": token, "confirm": "IMPORT PGP KEY",
		"reason": "review incoming key identity", "password": password,
	} {
		if err := writer.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	file, err := writer.CreateFormFile("private_key", "incoming.asc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(privateKey); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/keypair/import", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	server.handleAdminSecurityKeypairAction(response, request, actor)
	bodyText := response.Body.String()
	showsFoundIdentity := strings.Contains(bodyText, "Different Identity &lt;other@example.test&gt;")
	showsExpectedIdentity := strings.Contains(bodyText, "TachyonCI Test Security &lt;security@example.test&gt;")
	if response.Code != http.StatusOK || !showsFoundIdentity || !showsExpectedIdentity {
		t.Fatalf("identity review = %d body=%s", response.Code, response.Body.String())
	}
	var storedFingerprint string
	if err := server.db.QueryRow(context.Background(), "SELECT fingerprint FROM security_pgp_key_metadata WHERE id = 1").Scan(&storedFingerprint); err != nil {
		t.Fatal(err)
	}
	currentFingerprint, err := manager.Fingerprint()
	if err != nil || storedFingerprint != currentFingerprint {
		t.Fatalf("identity review changed active key: stored=%q current=%q err=%v", storedFingerprint, currentFingerprint, err)
	}
}

func TestPGPPublicKeyReturnsNotFoundBeforeGeneration(t *testing.T) {
	server := newRouterIntegrationServer(t)
	manager, err := securitykey.NewManager(paths.ConfigDir(), []byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	server.securityKeyManager = manager
	response := httptest.NewRecorder()
	server.handlePGPPublicKey(response, httptest.NewRequest(http.MethodGet, "/.well-known/pgp-key.asc", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing public key GET = %d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminSecurityKeypairExportsAndDeletesWithConfirmedActions(t *testing.T) {
	server := newRouterIntegrationServer(t)
	server.config.Server.ApplicationName = "TachyonCI Test"
	server.config.Server.Contact.Security.Email = "security@example.test"
	server.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(server.db), &audit.Config{Enabled: true})
	manager, err := securitykey.NewManager(paths.ConfigDir(), []byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	server.securityKeyManager = manager
	if err := server.initializeSecurityKeyMetadata(context.Background()); err != nil {
		t.Fatal(err)
	}
	const password = "Keypair-Action-Password-123!"
	account, err := server.adminService.CreateExternalIdentityAccount(context.Background(), "keypair-action-admin", "keypair-action@example.test", password, "admin")
	if err != nil {
		t.Fatal(err)
	}
	actor := &UserContext{ID: int64(account.ID), Username: account.Username, IsAdmin: true}
	if err := server.generateSecurityKeypair(context.Background(), actor); err != nil {
		t.Fatal(err)
	}
	post := func(action string) *httptest.ResponseRecorder {
		token, err := server.csrfManager.GenerateToken("")
		if err != nil {
			t.Fatal(err)
		}
		confirmation := "EXPORT PGP KEY"
		if action == "delete" {
			confirmation = "DELETE PGP KEY"
		}
		form := url.Values{
			"csrf_token": {token}, "confirm": {confirmation},
			"reason": {"scheduled security key maintenance"}, "password": {password},
		}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/keypair/"+action, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		server.handleAdminSecurityKeypairAction(response, request, actor)
		return response
	}
	exported := post("export")
	if exported.Code != http.StatusOK || exported.Header().Get("Content-Type") != "application/pgp-keys" || !strings.Contains(exported.Body.String(), "BEGIN PGP PRIVATE KEY BLOCK") {
		t.Fatalf("private key export = %d headers=%v body=%s", exported.Code, exported.Header(), exported.Body.String())
	}
	deleted := post("delete")
	if deleted.Code != http.StatusSeeOther || deleted.Header().Get("Location") != "/server/administration/security/keypair?saved=1" {
		t.Fatalf("keypair deletion = %d Location=%q body=%s", deleted.Code, deleted.Header().Get("Location"), deleted.Body.String())
	}
	var revoked bool
	if err := server.db.QueryRow(context.Background(), "SELECT revoked FROM security_pgp_key_metadata WHERE id = 1").Scan(&revoked); err != nil || !revoked {
		t.Fatalf("keypair metadata revoked=%t err=%v; want revoked", revoked, err)
	}
	for _, action := range []string{"security.private_key_exported", "security.keypair_deleted"} {
		var count int
		query := "SELECT COUNT(*) FROM audit_log WHERE action = ? AND username = ? AND success = ?"
		if err := server.db.QueryRow(context.Background(), query, action, account.Username, true).Scan(&count); err != nil || count != 1 {
			t.Errorf("audit event %q count=%d err=%v; want 1", action, count, err)
		}
	}
}
