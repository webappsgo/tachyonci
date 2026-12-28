package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/identity"
)

func TestExternalIdentityNativePollRequiresRequestIDAndConsumesMismatchedCode(t *testing.T) {
	server := &Server{}
	const requestID = "native-identity-code-mismatch"
	transaction := &oidcAPITransaction{
		provider: "corp", protocol: "oidc", expires: time.Now().Add(time.Minute),
		session: &externalSession{Kind: "user", Username: "native-user", Token: "session-token"}, code: "expected-code",
	}
	if _, loaded := oidcAPITransactions.LoadOrStore(requestID, transaction); loaded {
		t.Fatal("test request ID is already in use")
	}
	t.Cleanup(func() { oidcAPITransactions.Delete(requestID) })

	poll := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(body))
		request.SetPathValue("provider", "corp")
		response := httptest.NewRecorder()
		server.handleOIDCAPIPoll(response, request)
		return response
	}
	if response := poll(`{}`); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("poll without request ID = %d %s", response.Code, response.Body.String())
	}
	if response := poll(`{"request_id":"native-identity-code-mismatch","code":"wrong-code"}`); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("poll with mismatched code = %d %s", response.Code, response.Body.String())
	}
	if _, exists := oidcAPITransactions.Load(requestID); exists {
		t.Fatal("mismatched code did not consume the login transaction")
	}
}

func TestOIDCBackchannelLogoutEnforcesTransportLimits(t *testing.T) {
	registry, err := identity.NewProviderRegistry([]identity.Provider{{
		Type: identity.ProviderOIDC, Name: "corp", DisplayName: "Corporate", Enabled: true,
		OIDC: &identity.OIDCConfig{Issuer: "https://idp.example", ClientID: "client", ClientSecret: "secret", BackchannelLogout: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{identityProviders: registry}
	request := func(path, contentType string, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		parts := strings.Split(strings.Trim(path, "/"), "/")
		r.SetPathValue("provider", parts[3])
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		response := httptest.NewRecorder()
		server.handleOIDCBackchannelLogout(response, r)
		return response
	}
	if response := request("/server/auth/oidc/corp/backchannel-logout", "application/json", `{}`); response.Code != http.StatusUnsupportedMediaType || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), `"error":"invalid_request"`) {
		t.Fatalf("wrong content type response = %d, %s", response.Code, response.Body.String())
	}
	if response := request("/server/auth/oidc/corp/backchannel-logout", "application/x-www-form-urlencoded", "logout_token="+strings.Repeat("a", 8193)); response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body response = %d, %s", response.Code, response.Body.String())
	}
	if response := request("/server/auth/oidc/corp/backchannel-logout", "application/x-www-form-urlencoded", "logout_token=token&extra=value"); response.Code != http.StatusBadRequest {
		t.Fatalf("extra form field response = %d, %s", response.Code, response.Body.String())
	}
	if response := request("/server/auth/oidc/missing/backchannel-logout", "application/x-www-form-urlencoded", ""); response.Code != http.StatusNotFound {
		t.Fatalf("unknown provider response = %d, %s", response.Code, response.Body.String())
	}
}

func TestExternalIdentityNativePollAcceptsOptionalCodeOnce(t *testing.T) {
	server := &Server{}
	const requestID = "native-identity-code-valid"
	transaction := &oidcAPITransaction{
		provider: "corp", protocol: "oidc", expires: time.Now().Add(time.Minute),
		session: &externalSession{Kind: "user", Username: "native-user", Token: "session-token"}, code: "expected-code",
	}
	if _, loaded := oidcAPITransactions.LoadOrStore(requestID, transaction); loaded {
		t.Fatal("test request ID is already in use")
	}
	t.Cleanup(func() { oidcAPITransactions.Delete(requestID) })

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(`{"request_id":"native-identity-code-valid","code":"expected-code"}`))
	request.SetPathValue("provider", "corp")
	response := httptest.NewRecorder()
	server.handleOIDCAPIPoll(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "session-token") {
		t.Fatalf("poll with valid code = %d %s", response.Code, response.Body.String())
	}

	replay := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(`{"request_id":"native-identity-code-valid"}`))
	replay.SetPathValue("provider", "corp")
	replayResponse := httptest.NewRecorder()
	server.handleOIDCAPIPoll(replayResponse, replay)
	if replayResponse.Code != http.StatusBadRequest || !strings.Contains(replayResponse.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("replayed request = %d %s", replayResponse.Code, replayResponse.Body.String())
	}
}

func TestExternalIdentityNativeTransactionsAreBoundAndExpiredByProtocol(t *testing.T) {
	server := &Server{}
	for _, test := range []struct {
		name     string
		protocol string
		path     string
		status   int
	}{
		{name: "wrong protocol", protocol: "saml", path: "/api/v1/server/auth/oidc/corp/callback", status: http.StatusBadRequest},
		{name: "wrong LDAP protocol", protocol: "oidc", path: "/api/v1/server/auth/ldap/corp/exchange", status: http.StatusBadRequest},
		{name: "expired OIDC", protocol: "oidc", path: "/api/v1/server/auth/oidc/corp/callback", status: http.StatusBadRequest},
		{name: "expired SAML", protocol: "saml", path: "/api/v1/server/auth/saml/corp/exchange", status: http.StatusGone},
	} {
		t.Run(test.name, func(t *testing.T) {
			requestID := "native-identity-expiry-" + strings.ReplaceAll(test.name, " ", "-")
			transaction := &oidcAPITransaction{provider: "corp", protocol: test.protocol, expires: time.Now().Add(-time.Second)}
			if test.name == "wrong protocol" {
				transaction.expires = time.Now().Add(time.Minute)
			}
			if _, loaded := oidcAPITransactions.LoadOrStore(requestID, transaction); loaded {
				t.Fatal("test request ID is already in use")
			}
			t.Cleanup(func() { oidcAPITransactions.Delete(requestID) })

			request := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(`{"request_id":"`+requestID+`"}`))
			request.SetPathValue("provider", "corp")
			response := httptest.NewRecorder()
			server.handleOIDCAPIPoll(response, request)
			if response.Code != test.status {
				t.Fatalf("poll status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if _, exists := oidcAPITransactions.Load(requestID); exists {
				t.Fatal("invalid or expired request did not consume the transaction")
			}
		})
	}
}

func TestLDAPNativeExchangeWaitsForBrowserThenConsumesSession(t *testing.T) {
	server := &Server{}
	const requestID = "ldap-native-exchange"
	transaction := &oidcAPITransaction{
		provider: "corp", protocol: "ldap", expires: time.Now().Add(time.Minute),
	}
	if _, loaded := oidcAPITransactions.LoadOrStore(requestID, transaction); loaded {
		t.Fatal("test request ID is already in use")
	}
	t.Cleanup(func() { oidcAPITransactions.Delete(requestID) })

	poll := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp/exchange", strings.NewReader(body))
		request.SetPathValue("provider", "corp")
		response := httptest.NewRecorder()
		server.handleOIDCAPIPoll(response, request)
		return response
	}
	if response := poll(`{"request_id":"ldap-native-exchange"}`); response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"status":"pending"`) {
		t.Fatalf("LDAP pending exchange = %d %s", response.Code, response.Body.String())
	}
	transaction.session = &externalSession{Kind: "user", Type: "user", Username: "ldap-user", Token: "ldap-session"}
	transaction.code = "ldap-code"
	if response := poll(`{"request_id":"ldap-native-exchange"}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "ldap-session") {
		t.Fatalf("LDAP exchange = %d %s", response.Code, response.Body.String())
	}
	if response := poll(`{"request_id":"ldap-native-exchange"}`); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("replayed LDAP exchange = %d %s", response.Code, response.Body.String())
	}
}

func TestLDAPNativeUsernameLinkBindsBrowserAndRemovesRequestID(t *testing.T) {
	const requestID = "ldap-native-browser-handoff"
	const pendingToken = "ldap-native-pending-account"
	transaction := &oidcAPITransaction{provider: "corp", protocol: "ldap", expires: time.Now().Add(time.Minute)}
	if _, loaded := oidcAPITransactions.LoadOrStore(requestID, transaction); loaded {
		t.Fatal("test request ID is already in use")
	}
	pending := &pendingExternalAccount{
		provider:  identity.Provider{Type: identity.ProviderLDAP, Name: "corp"},
		requestID: requestID, expires: time.Now().Add(time.Minute),
	}
	if _, loaded := pendingExternalAccounts.LoadOrStore(pendingToken, pending); loaded {
		t.Fatal("test pending token is already in use")
	}
	t.Cleanup(func() {
		oidcAPITransactions.Delete(requestID)
		pendingExternalAccounts.Delete(pendingToken)
	})

	request := httptest.NewRequest(http.MethodGet, "/server/auth/external/username?request_id="+requestID, nil)
	response := httptest.NewRecorder()
	(&Server{}).handleExternalUsername(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/external/username" {
		t.Fatalf("browser handoff = %d location %q, body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	cookie := response.Result().Cookies()
	if len(cookie) != 1 || cookie[0].Name != "external_pending" || cookie[0].Value != pendingToken || !cookie[0].HttpOnly || cookie[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("browser pending cookie = %+v", cookie)
	}
}

func TestExternalIdentityNativeCallbackCodeIsSingleUse(t *testing.T) {
	transaction := &oidcAPITransaction{expires: time.Now().Add(time.Minute)}
	if !claimExternalIdentityCallback(transaction) {
		t.Fatal("first callback claim was rejected")
	}
	if claimExternalIdentityCallback(transaction) {
		t.Fatal("replayed callback claim was accepted")
	}
	if err := setExternalIdentitySession(transaction, &externalSession{Kind: "user", Token: "token"}); err != nil {
		t.Fatalf("set native session: %v", err)
	}
	if transaction.code == "" {
		t.Fatal("native session did not mint a code")
	}
	if err := setExternalIdentitySession(transaction, &externalSession{Kind: "user", Token: "replay"}); err == nil {
		t.Fatal("second native session was accepted")
	}
}

func TestExternalIdentityNativeSuccessPageUsesNoStoreAndEscapesCode(t *testing.T) {
	response := httptest.NewRecorder()
	(&Server{}).renderExternalIdentitySuccess(response, `<script>alert(1)</script>`)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("success page = %d, cache-control %q", response.Code, response.Header().Get("Cache-Control"))
	}
	if strings.Contains(response.Body.String(), `<script>alert(1)</script>`) || !strings.Contains(response.Body.String(), "&lt;script&gt;") {
		t.Fatalf("success page did not escape its code: %s", response.Body.String())
	}
}

func TestExternalIdentityNativeSessionMatchesLoginResponseShape(t *testing.T) {
	for _, test := range []struct {
		name    string
		session externalSession
		want    []string
		omit    []string
	}{
		{
			name:    "authenticated user",
			session: externalSession{Kind: "user", Type: "user", Username: "native-user", Token: "session-token"},
			want:    []string{`"type":"user"`, `"token":"session-token"`}, omit: []string{`"kind"`, `"username"`, `"requires_2fa"`},
		},
		{
			name:    "second factor required",
			session: externalSession{Kind: "admin", Type: "admin", Username: "native-admin", Requires2FA: true, PartialToken: "partial-token"},
			want:    []string{`"type":"admin"`, `"requires_2fa":true`, `"partial_token":"partial-token"`}, omit: []string{`"token"`, `"kind"`, `"username"`},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := json.Marshal(test.session)
			if err != nil {
				t.Fatalf("encode session: %v", err)
			}
			for _, expected := range test.want {
				if !strings.Contains(string(encoded), expected) {
					t.Errorf("session %s does not contain %s", encoded, expected)
				}
			}
			for _, unexpected := range test.omit {
				if strings.Contains(string(encoded), unexpected) {
					t.Errorf("session %s unexpectedly contains %s", encoded, unexpected)
				}
			}
		})
	}
}
