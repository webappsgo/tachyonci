package server

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestFirstRunSetupPageAndPrimaryAdminFlow(t *testing.T) {
	ctx := context.Background()
	t.Setenv("CONFIG_DIR", t.TempDir())
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	userService := users.NewService(db)
	tokenStore := admin.NewSetupTokenStore(serverTempDir(t))
	setupToken, created, err := tokenStore.Ensure(0)
	if err != nil || !created {
		t.Fatalf("Ensure() = (%t, %v), want a new setup token", created, err)
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	secrets, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	adminService := admin.NewService(db, userService, tokenStore)
	adminService.SetEncryptionKey("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	adminSessions, err := admin.NewSessionManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	adminSessions.SetDatabase(db)
	adminSessions.SetCookieSigningKey(secrets["cookie_signing_key"])
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.APIVersion = "v1"
	cfg.Server.ApplicationName = "TachyonCI"
	server := &Server{config: cfg, adminService: adminService, adminSessions: adminSessions, adminMiddleware: admin.NewMiddleware(adminService, adminSessions), templateRenderer: renderer, csrfManager: NewCSRFManager()}

	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/setup", nil)
	pageRequest.Header.Set("Accept", "text/html")
	server.handleAdminSetup(page, pageRequest)
	if page.Code != http.StatusOK {
		t.Fatalf("setup page status = %d body = %s", page.Code, page.Body.String())
	}
	frenchPage := httptest.NewRecorder()
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/setup?lang=fr", nil)
	frenchRequest.Header.Set("Accept", "text/html")
	server.handleAdminSetup(frenchPage, frenchRequest)
	for _, translated := range []string{"Configuration initiale", "Progression de la configuration", "Vérifier le jeton de configuration à usage unique", "Jeton de configuration à usage unique", "Continuer la configuration"} {
		if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), translated) {
			t.Fatalf("French setup page missing %q: status=%d body=%s", translated, frenchPage.Code, frenchPage.Body.String())
		}
	}
	for _, route := range []string{"/server/administration/setup"} {
		if !strings.Contains(page.Body.String(), route) {
			t.Errorf("setup token form does not target registered web route %q", route)
		}
	}
	tokenFormStart := strings.Index(page.Body.String(), `<form id="setup-token-form"`)
	if tokenFormStart < 0 {
		t.Fatal("setup page omitted its token-entry form")
	}
	tokenFormEnd := strings.Index(page.Body.String()[tokenFormStart:], "</form>")
	if tokenFormEnd < 0 {
		t.Fatal("setup page omitted its token-entry form")
	}
	tokenForm := page.Body.String()[tokenFormStart : tokenFormStart+tokenFormEnd]
	if !strings.Contains(tokenForm, `method="post"`) || !strings.Contains(tokenForm, `name="setup_token"`) || strings.Contains(tokenForm, `name="csrf_token"`) || strings.Contains(page.Body.String(), "setup-token-status") || strings.Contains(page.Body.String(), "/setup/verify") {
		t.Fatal("setup page must submit through a no-JavaScript form")
	}
	verifyWebRequest := httptest.NewRequest(http.MethodPost, "/server/administration/setup", strings.NewReader("setup_token="+setupToken))
	verifyWebRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verifyWeb := httptest.NewRecorder()
	server.handleSetupVerifyWeb(verifyWeb, verifyWebRequest)
	if verifyWeb.Code != http.StatusOK || !strings.Contains(verifyWeb.Body.String(), `action="/server/administration/setup/account"`) || !strings.Contains(verifyWeb.Body.String(), `name="setup_token" value="`+setupToken+`"`) {
		t.Fatalf("valid setup token form = %d, account form present=%t, hidden token present=%t", verifyWeb.Code, strings.Contains(verifyWeb.Body.String(), `action="/server/administration/setup/account"`), strings.Contains(verifyWeb.Body.String(), `name="setup_token" value="`+setupToken+`"`))
	}

	verify := httptest.NewRecorder()
	verifyRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", nil)
	verifyRequest.Header.Set("Authorization", "Bearer invalid")
	verifyRequest.Header.Set("Accept-Language", "fr")
	server.requireSetupBearer(server.handleSetupVerifyAPI)(verify, verifyRequest)
	if verify.Code != http.StatusUnauthorized || !strings.Contains(verify.Body.String(), "Le jeton de configuration est invalide ou expiré.") {
		t.Fatalf("localized invalid setup token response = %d %s", verify.Code, verify.Body.String())
	}
	status := httptest.NewRecorder()
	server.requireSetupBearer(server.handleSetupStatusAPI)(status, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/setup", nil))
	if status.Code != http.StatusUnauthorized {
		t.Fatalf("setup status without Bearer token = %d, want %d", status.Code, http.StatusUnauthorized)
	}
	statusRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/setup", nil)
	statusRequest.Header.Set("Authorization", "Bearer "+setupToken)
	status = httptest.NewRecorder()
	server.requireSetupBearer(server.handleSetupStatusAPI)(status, statusRequest)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"required":true`) {
		t.Fatalf("setup status with Bearer token = %d %s", status.Code, status.Body.String())
	}
	validVerifyRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", nil)
	validVerifyRequest.Header.Set("Authorization", "Bearer "+setupToken)
	validVerify := httptest.NewRecorder()
	server.requireSetupBearer(server.handleSetupVerifyAPI)(validVerify, validVerifyRequest)
	if validVerify.Code != http.StatusOK || !strings.Contains(validVerify.Body.String(), `"valid":true`) {
		t.Fatalf("setup verification with Bearer token = %d %s", validVerify.Code, validVerify.Body.String())
	}
	bodyToken, _ := json.Marshal(setupRequest{Token: setupToken, Username: "steward", Password: "correct-horse-battery", PasswordConfirm: "correct-horse-battery"})
	bodyTokenRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/account", strings.NewReader(string(bodyToken)))
	bodyTokenRequest.Header.Set("Content-Type", "application/json")
	bodyTokenResponse := httptest.NewRecorder()
	server.handleSetupAccountAPI(bodyTokenResponse, bodyTokenRequest)
	if bodyTokenResponse.Code != http.StatusBadRequest || !strings.Contains(bodyTokenResponse.Body.String(), "Authorization header") {
		t.Fatalf("setup request-body token = %d %s, want rejection", bodyTokenResponse.Code, bodyTokenResponse.Body.String())
	}

	accountBody, _ := json.Marshal(setupRequest{Username: "steward", Password: "correct-horse-battery", PasswordConfirm: "correct-horse-battery"})
	accountRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/account", strings.NewReader(string(accountBody)))
	accountRequest.Header.Set("Content-Type", "application/json")
	accountRequest.Header.Set("Authorization", "Bearer "+setupToken)
	account := httptest.NewRecorder()
	server.requireSetupBearer(server.handleSetupAccountAPI)(account, accountRequest)
	if account.Code != http.StatusCreated || !strings.Contains(account.Body.String(), `"authenticated":true`) || strings.Contains(account.Body.String(), `"api_token"`) {
		t.Fatalf("setup account status = %d body = %s", account.Code, account.Body.String())
	}
	setupTokensRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/token", nil)
	setupTokensRequest.Header.Set("Authorization", "Bearer "+setupToken)
	setupTokens := httptest.NewRecorder()
	server.requireSetupBearer(server.handleSetupTokenAPI)(setupTokens, setupTokensRequest)
	var firstTokenResponse struct {
		Data struct {
			APIToken string `json:"api_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(setupTokens.Body.Bytes(), &firstTokenResponse); err != nil || setupTokens.Code != http.StatusOK || !strings.HasPrefix(firstTokenResponse.Data.APIToken, "adm_") {
		t.Fatalf("setup API token generation = %d %s", setupTokens.Code, setupTokens.Body.String())
	}
	firstSetupAPIToken := firstTokenResponse.Data.APIToken
	retrySetupTokens := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/token", nil)
	retrySetupTokens.Header.Set("Authorization", "Bearer "+setupToken)
	retrySetupTokensResponse := httptest.NewRecorder()
	server.requireSetupBearer(server.handleSetupTokenAPI)(retrySetupTokensResponse, retrySetupTokens)
	var replacementTokenResponse struct {
		Data struct {
			APIToken string `json:"api_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(retrySetupTokensResponse.Body.Bytes(), &replacementTokenResponse); err != nil || retrySetupTokensResponse.Code != http.StatusOK || replacementTokenResponse.Data.APIToken == "" || replacementTokenResponse.Data.APIToken == firstSetupAPIToken {
		t.Fatalf("setup API token replacement = %d %s", retrySetupTokensResponse.Code, retrySetupTokensResponse.Body.String())
	}
	if _, err := adminService.AuthenticateAPIToken(ctx, firstSetupAPIToken); err == nil {
		t.Fatal("replaced setup API token remained valid")
	}
	if _, err := adminService.AuthenticateAPIToken(ctx, replacementTokenResponse.Data.APIToken); err != nil {
		t.Fatalf("replacement setup API token is invalid: %v", err)
	}
	var hasAdminCookie bool
	for _, cookie := range account.Result().Cookies() {
		if cookie.Name == admin.AdminCookieName && cookie.Value != "" && cookie.MaxAge == admin.AdminSessionMaxAge && cookie.HttpOnly && !cookie.Secure && cookie.SameSite == http.SameSiteStrictMode {
			hasAdminCookie = true
		}
	}
	if !hasAdminCookie {
		t.Fatal("setup did not issue the administrator session cookie")
	}
	if !tokenStore.Verify(setupToken) {
		t.Fatal("setup token was invalidated before wizard completion")
	}
	if err := config.SaveSetupProgress(3); err != nil {
		t.Fatal(err)
	}
	totpSetupRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/totp/setup", nil)
	totpSetupRequest.Header.Set("Authorization", "Bearer "+setupToken)
	totpSetup := httptest.NewRecorder()
	server.handleSetupTOTPSetup(totpSetup, totpSetupRequest)
	var totpSetupResponse struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(totpSetup.Body.Bytes(), &totpSetupResponse); err != nil || totpSetup.Code != http.StatusOK || totpSetupResponse.Data.Secret == "" {
		t.Fatalf("setup-scoped TOTP start = %d %s", totpSetup.Code, totpSetup.Body.String())
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(totpSetupResponse.Data.Secret)
	if err != nil {
		t.Fatal(err)
	}
	verifyTOTPBody, _ := json.Marshal(map[string]string{"code": testTOTPCode(secret, time.Now().Unix()/30)})
	verifyTOTPRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/totp/verify", strings.NewReader(string(verifyTOTPBody)))
	verifyTOTPRequest.Header.Set("Authorization", "Bearer "+setupToken)
	verifyTOTPRequest.Header.Set("Content-Type", "application/json")
	verifyTOTP := httptest.NewRecorder()
	server.handleSetupTOTPVerify(verifyTOTP, verifyTOTPRequest)
	var verifyTOTPResponse struct {
		Data struct {
			AcknowledgementID string `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(verifyTOTP.Body.Bytes(), &verifyTOTPResponse); err != nil || verifyTOTP.Code != http.StatusOK || verifyTOTPResponse.Data.AcknowledgementID == "" {
		t.Fatalf("setup-scoped TOTP verify = %d %s", verifyTOTP.Code, verifyTOTP.Body.String())
	}
	ackTOTPBody, _ := json.Marshal(map[string]any{"acknowledgement_id": verifyTOTPResponse.Data.AcknowledgementID, "acknowledged": true})
	ackTOTPRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/totp/recovery-keys/ack", strings.NewReader(string(ackTOTPBody)))
	ackTOTPRequest.Header.Set("Authorization", "Bearer "+setupToken)
	ackTOTPRequest.Header.Set("Content-Type", "application/json")
	ackTOTP := httptest.NewRecorder()
	server.handleSetupTOTPRecoveryAck(ackTOTP, ackTOTPRequest)
	if ackTOTP.Code != http.StatusOK || !strings.Contains(ackTOTP.Body.String(), `"enabled":true`) {
		t.Fatalf("setup-scoped recovery-key acknowledgment = %d %s", ackTOTP.Code, ackTOTP.Body.String())
	}
	completeRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/complete", nil)
	completeRequest.Header.Set("Authorization", "Bearer "+setupToken)
	complete := httptest.NewRecorder()
	server.requireSetupBearer(server.handleSetupCompleteAPI)(complete, completeRequest)
	if complete.Code != http.StatusConflict {
		t.Fatalf("premature setup completion status = %d body = %s, want %d", complete.Code, complete.Body.String(), http.StatusConflict)
	}
	if err := config.SaveSetupProgress(5); err != nil {
		t.Fatal(err)
	}
	complete = httptest.NewRecorder()
	server.requireSetupBearer(server.handleSetupCompleteAPI)(complete, completeRequest)
	if complete.Code != http.StatusOK || !strings.Contains(complete.Body.String(), `"complete":true`) {
		t.Fatalf("setup completion status = %d body = %s", complete.Code, complete.Body.String())
	}
	closedPage := httptest.NewRecorder()
	server.handleAdminSetup(closedPage, httptest.NewRequest(http.MethodGet, "/server/administration/setup", nil))
	if closedPage.Code != http.StatusNotFound {
		t.Fatalf("completed setup page status = %d, want %d", closedPage.Code, http.StatusNotFound)
	}
}

func TestSetupTokenConsoleValueCanOnlyBeTakenOnce(t *testing.T) {
	server := &Server{setupTokenForConsole: "0123456789abcdef0123456789abcdef"}
	if got := server.TakeSetupTokenForConsole(); got != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("first token read = %q", got)
	}
	if got := server.TakeSetupTokenForConsole(); got != "" {
		t.Fatalf("second token read = %q, want empty", got)
	}
}
