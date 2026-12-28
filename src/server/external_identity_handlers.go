package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"log"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/identity"
	users "github.com/webappsgo/tachyonci/src/user"
)

func externalIdentityHTTPError(w http.ResponseWriter, r *http.Request, status int, key string) {
	http.Error(w, i18n.T(requestPageLanguage(r), "external_identity."+key), status)
}

type oidcAPITransaction struct {
	mu                                  sync.Mutex
	provider, nonce, verifier, protocol string
	expires                             time.Time
	session                             *externalSession
	code                                string
	callbackConsumed                    bool
}
type externalSession struct {
	Kind         string `json:"-"`
	Type         string `json:"type"`
	Username     string `json:"-"`
	Token        string `json:"token,omitempty"`
	Requires2FA  bool   `json:"requires_2fa,omitempty"`
	PartialToken string `json:"partial_token,omitempty"`
}

func oidcSessionIdentity(provider identity.Provider, external *identity.ExternalIdentity) (string, string) {
	if provider.Type != identity.ProviderOIDC || external == nil {
		return "", ""
	}
	sid, _ := external.Claims["sid"].(string)
	return sid, external.Subject
}

type pendingExternalAccount struct {
	mu                     sync.Mutex
	provider               identity.Provider
	external               *identity.ExternalIdentity
	accountKind, requestID string
	expires                time.Time
}
type externalUsernamePageData struct {
	PageData
	Username string
	Email    string
	IsAdmin  bool
	Error    string
}

var oidcAPITransactions sync.Map
var pendingExternalAccounts sync.Map
var pendingExternalStoreMu sync.Mutex

func storePendingExternalAccount(id string, pending *pendingExternalAccount) bool {
	pendingExternalStoreMu.Lock()
	defer pendingExternalStoreMu.Unlock()
	count := 0
	pendingExternalAccounts.Range(func(key, value any) bool {
		item := value.(*pendingExternalAccount)
		if !time.Now().Before(item.expires) {
			pendingExternalAccounts.Delete(key)
			return true
		}
		count++
		return true
	})
	if count >= 10000 {
		return false
	}
	pendingExternalAccounts.Store(id, pending)
	return true
}

var oidcAPIStoreMu sync.Mutex

func storeOIDCAPITransaction(id string, transaction *oidcAPITransaction) bool {
	oidcAPIStoreMu.Lock()
	defer oidcAPIStoreMu.Unlock()
	count := 0
	oidcAPITransactions.Range(func(key, value any) bool {
		existing := value.(*oidcAPITransaction)
		if !time.Now().Before(existing.expires) {
			oidcAPITransactions.Delete(key)
			return true
		}
		count++
		return true
	})
	if count >= 10000 {
		return false
	}
	oidcAPITransactions.Store(id, transaction)
	return true
}

func (s *Server) registerExternalIdentityRoutes(api string) {
	add := func(method, kind, path, summary, auth, mountedWhen string, listed bool, handler http.HandlerFunc) {
		s.addRegisteredRoute(Route{
			Method: method, Kind: kind, Path: path,
			OperationID: routeOperationID(method, path), Summary: summary,
			Auth: auth, Listed: listed, MountedWhen: mountedWhen, Handler: handler,
		})
	}
	page := string(RouteClassPage)
	apiClass := string(RouteClassAPI)
	add(http.MethodGet, page, "/server/auth/oidc/{provider}", "Start OIDC login for an enabled provider", "none", "auth.oidc.enabled", false, s.handleOIDCStart)
	add(http.MethodGet, page, "/server/auth/oidc/{provider}/callback", "Complete OIDC browser login", "none", "auth.oidc.enabled", false, s.handleOIDCCallback)
	add(http.MethodPost, page, "/server/auth/oidc/{provider}/backchannel-logout", "Receive an OIDC back-channel logout", "none", "auth.oidc.backchannel.enabled", true, s.handleOIDCBackchannelLogout)
	add(http.MethodGet, apiClass, api+"/server/auth/oidc/{provider}", "Begin OIDC login for a native client", "none", "auth.oidc.enabled", true, s.handleOIDCStart)
	add(http.MethodPost, apiClass, api+"/server/auth/oidc/{provider}/callback", "Exchange a completed OIDC login", "none", "auth.oidc.enabled", true, s.handleOIDCAPIPoll)
	add(http.MethodGet, page, "/server/auth/ldap", "Choose an enabled LDAP provider", "none", "auth.ldap.enabled", false, s.handleExternalProviderChooser)
	add(http.MethodGet, page, "/server/auth/saml", "Choose an enabled SAML provider", "none", "auth.saml.enabled", false, s.handleExternalProviderChooser)
	add(http.MethodGet, page, "/server/auth/ldap/{provider}", "Start LDAP login for an enabled provider", "none", "auth.ldap.enabled", false, s.handleLDAPLogin)
	add(http.MethodPost, page, "/server/auth/ldap/{provider}", "Authenticate with an enabled LDAP provider", "none", "auth.ldap.enabled", false, s.handleLDAPLogin)
	add(http.MethodGet, apiClass, api+"/server/auth/ldap", "List enabled LDAP providers", "none", "auth.ldap.enabled", true, s.handleExternalProviderChooser)
	add(http.MethodPost, apiClass, api+"/server/auth/ldap/{provider}", "Authenticate with an LDAP provider", "none", "auth.ldap.enabled", true, s.handleLDAPLogin)
	add(http.MethodPost, apiClass, api+"/server/auth/ldap/{provider}/exchange", "Exchange a completed LDAP login", "none", "auth.ldap.enabled", true, s.handleOIDCAPIPoll)
	add(http.MethodGet, page, "/server/auth/saml/{provider}", "Start SAML login for an enabled provider", "none", "auth.saml.enabled", false, s.handleSAMLStart)
	add(http.MethodPost, page, "/server/auth/saml/{provider}/acs", "Receive a SAML assertion", "none", "auth.saml.enabled", false, s.handleSAMLACS)
	add(http.MethodGet, page, "/server/auth/saml/{provider}/metadata", "Serve SAML service-provider metadata", "none", "auth.saml.enabled", false, s.handleSAMLMetadata)
	add(http.MethodGet, page, "/server/auth/saml/{provider}/slo", "Start SAML single logout", "owner", "auth.saml.enabled", false, s.handleSAMLSLO)
	add(http.MethodGet, page, "/server/auth/saml/{provider}/slo/callback", "Complete SAML single logout", "none", "auth.saml.enabled", false, s.handleSAMLSLOCallback)
	add(http.MethodPost, page, "/server/auth/saml/{provider}/slo/callback", "Receive a SAML single-logout response", "none", "auth.saml.enabled", false, s.handleSAMLSLOCallback)
	add(http.MethodGet, apiClass, api+"/server/auth/saml", "List enabled SAML providers", "none", "auth.saml.enabled", true, s.handleExternalProviderChooser)
	add(http.MethodGet, apiClass, api+"/server/auth/saml/{provider}", "Begin SAML login for a native client", "none", "auth.saml.enabled", true, s.handleSAMLStart)
	add(http.MethodGet, apiClass, api+"/server/auth/saml/{provider}/metadata", "Serve SAML service-provider metadata", "none", "auth.saml.enabled", true, s.handleSAMLMetadata)
	add(http.MethodPost, apiClass, api+"/server/auth/saml/{provider}/exchange", "Exchange a completed SAML login", "none", "auth.saml.enabled", true, s.handleSAMLAPIPoll)
	add(http.MethodPost, apiClass, api+"/server/auth/saml/{provider}/slo", "Start SAML single logout for an authenticated account", "token", "auth.saml.enabled", true, s.handleSAMLSLO)
	add(http.MethodGet, page, "/server/auth/external/username", "Confirm an external account username", "none", "auth.external.enabled", false, s.handleExternalUsername)
	add(http.MethodPost, page, "/server/auth/external/username", "Submit external account username confirmation", "none", "auth.external.enabled", false, s.handleExternalUsername)
}

func (s *Server) handleOIDCBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeError := func(status int, description string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": description})
	}
	name := r.PathValue("provider")
	provider, err := s.identityProviders.Get(identity.ProviderOIDC, name)
	if err != nil || !provider.Enabled || provider.OIDC == nil || !provider.OIDC.BackchannelLogout {
		http.NotFound(w, r)
		return
	}
	if allowed, retry := s.allowAuthAbuseRequest(r, "oidc_backchannel:"+name, 30, time.Minute); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(retry.Seconds()))))
		writeError(http.StatusTooManyRequests, "request rate limit exceeded")
		return
	}
	mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/x-www-form-urlencoded" {
		writeError(http.StatusUnsupportedMediaType, "content type must be application/x-www-form-urlencoded")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	if err := r.ParseForm(); err != nil {
		var maxBytes *http.MaxBytesError
		if errors.As(err, &maxBytes) {
			writeError(http.StatusRequestEntityTooLarge, "request body exceeds 8 KiB")
			return
		}
		writeError(http.StatusBadRequest, "form body is invalid")
		return
	}
	values := r.PostForm["logout_token"]
	if len(r.PostForm) != 1 || len(values) != 1 || len(values[0]) > 4096 || values[0] == "" {
		writeError(http.StatusBadRequest, "exactly one logout_token of at most 4 KiB is required")
		return
	}
	client, err := s.oidcClient(r.Context(), provider, r)
	if err != nil {
		log.Printf("WARN: OIDC back-channel logout rejected provider=%s reason=provider_unavailable", name)
		writeError(http.StatusBadRequest, "logout token validation failed")
		return
	}
	claims, err := client.VerifyBackchannelLogout(r.Context(), values[0])
	if err != nil {
		log.Printf("WARN: OIDC back-channel logout rejected provider=%s reason=logout_token_validation_failed", name)
		writeError(http.StatusBadRequest, "logout token validation failed")
		return
	}
	if s.cacheRuntime == nil || s.cacheRuntime.client == nil {
		writeError(http.StatusBadRequest, "logout replay protection is unavailable")
		return
	}
	replayKey := fmt.Sprintf("oidc:bcl:%s:%x", name, sha256.Sum256([]byte(claims.TokenID)))
	stored, err := s.cacheRuntime.client.SetNX(r.Context(), replayKey, "1", 10*time.Minute)
	if err != nil || !stored {
		log.Printf("WARN: OIDC back-channel logout rejected provider=%s reason=replay_or_cache_error", name)
		writeError(http.StatusBadRequest, "logout token has already been used or replay protection is unavailable")
		return
	}
	condition, value := "idp_sub = ?", claims.Subject
	if claims.Session != "" {
		condition, value = "idp_sid = ?", claims.Session
	}
	if s.db == nil {
		writeError(http.StatusBadRequest, "logout could not be completed")
		return
	}
	removed := int64(0)
	tables := []string{"admin_sessions", "user_sessions"}
	deleteSessions := func(tx *sql.Tx, table string) (int64, error) {
		query, err := resolveServerSQL(`DELETE FROM `+table+` WHERE source = ? AND `+condition, s.db.GetType())
		if err != nil {
			return 0, err
		}
		result, err := tx.ExecContext(r.Context(), query, "oidc:"+name, value)
		if err != nil {
			return 0, err
		}
		return result.RowsAffected()
	}
	var revokeErr error
	if s.db.GetType() == "sqlite" && s.db.SQLiteStoresAvailable() {
		for _, table := range tables {
			var count int64
			if revokeErr = s.db.WriteForTable(r.Context(), table, func(tx *sql.Tx) error {
				var err error
				count, err = deleteSessions(tx, table)
				return err
			}); revokeErr != nil {
				break
			}
			removed += count
		}
	} else {
		var count int64
		revokeErr = s.db.WriteForTable(r.Context(), "admin_sessions", func(tx *sql.Tx) error {
			var total int64
			for _, table := range tables {
				updated, err := deleteSessions(tx, table)
				if err != nil {
					return err
				}
				total += updated
			}
			count = total
			return nil
		})
		if revokeErr == nil {
			removed = count
		}
	}
	if revokeErr != nil {
		writeError(http.StatusBadRequest, "logout could not be completed")
		return
	}
	maskedSubject := ""
	if claims.Subject != "" {
		maskedSubject = "***"
	}
	if s.auditService != nil {
		_ = s.auditService.LogAction(r.Context(), 0, "", "oidc.backchannel_logout", "oidc_provider", 0,
			fmt.Sprintf("provider=%s sessions_revoked=%d sub=%s", name, removed, maskedSubject), true, nil)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleOIDCAPIPoll(w http.ResponseWriter, r *http.Request) {
	var request struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
	}
	if !decodeLifecycleJSON(w, r, &request) {
		return
	}
	if request.RequestID == "" {
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "INVALID_REQUEST", "request_id is required")
		return
	}
	value, ok := oidcAPITransactions.Load(request.RequestID)
	if !ok {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "INVALID_REQUEST", "errors.identity_login_request_invalid")
		return
	}
	tx := value.(*oidcAPITransaction)
	tx.mu.Lock()
	defer tx.mu.Unlock()
	expectedProtocol := "oidc"
	if strings.Contains(r.URL.Path, "/saml/") {
		expectedProtocol = "saml"
	} else if strings.Contains(r.URL.Path, "/ldap/") {
		expectedProtocol = "ldap"
	}
	actualProtocol := tx.protocol
	if actualProtocol == "" {
		actualProtocol = "oidc"
	}
	if tx.provider != r.PathValue("provider") || actualProtocol != expectedProtocol {
		deleteExternalIdentityTransaction(request.RequestID, value)
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "INVALID_REQUEST", "identity login request does not match this provider")
		return
	}
	if time.Now().After(tx.expires) {
		deleteExternalIdentityTransaction(request.RequestID, value)
		if tx.protocol == "saml" {
			apiresponse.ErrorForStatus(w, http.StatusGone, "identity login request is unavailable or expired")
		} else {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "INVALID_REQUEST", "errors.identity_login_request_invalid")
		}
		return
	}
	if tx.session == nil {
		if request.Code != "" {
			deleteExternalIdentityTransaction(request.RequestID, value)
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "INVALID_REQUEST", "identity login code is not available yet")
			return
		}
		apiresponse.Write(w, http.StatusAccepted, map[string]string{"status": "pending"})
		return
	}
	if request.Code != "" && subtle.ConstantTimeCompare([]byte(request.Code), []byte(tx.code)) != 1 {
		deleteExternalIdentityTransaction(request.RequestID, value)
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "INVALID_REQUEST", "identity login code does not match this request")
		return
	}
	if !oidcAPITransactions.CompareAndDelete(request.RequestID, value) {
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "INVALID_REQUEST", "identity login request was already used")
		return
	}
	apiresponse.Success(w, tx.session)
}

func deleteExternalIdentityTransaction(id string, value any) {
	oidcAPITransactions.CompareAndDelete(id, value)
}

func setExternalIdentitySession(tx *oidcAPITransaction, session *externalSession) error {
	code, err := externalRandomToken(32)
	if err != nil {
		return err
	}
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.session != nil || time.Now().After(tx.expires) {
		return errors.New("identity login transaction is no longer available")
	}
	tx.session = session
	tx.code = code
	return nil
}

func claimExternalIdentityCallback(tx *oidcAPITransaction) bool {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.callbackConsumed || time.Now().After(tx.expires) {
		return false
	}
	tx.callbackConsumed = true
	return true
}

func (s *Server) renderExternalIdentitySuccess(w http.ResponseWriter, code string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	document := "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" " +
		"content=\"width=device-width,initial-scale=1\"><title>Sign-in complete</title><main><h1>Sign-in complete</h1>" +
		"<p>You may return to the app. If it asks for a sign-in code, enter this one-time code:</p><code>%s</code></main></html>"
	_, _ = fmt.Fprintf(w, document, html.EscapeString(code))
}

func externalRandomToken(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func (s *Server) oidcClient(ctx context.Context, provider identity.Provider, r *http.Request) (*identity.OIDCClient, error) {
	base := s.authLifecycleBaseURL(r)
	if base == "" || provider.OIDC == nil {
		return nil, errors.New("OIDC provider is unavailable")
	}
	return identity.NewOIDCClient(ctx, provider.Name, *provider.OIDC, base+"/server/auth/oidc/"+provider.Name+"/callback", nil)
}

func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, err := s.identityProviders.Get(identity.ProviderOIDC, name)
	if err != nil || !provider.Enabled {
		http.NotFound(w, r)
		return
	}
	client, err := s.oidcClient(r.Context(), provider, r)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "provider_unavailable")
		return
	}
	state, err := externalRandomToken(32)
	if err != nil {
		externalIdentityHTTPError(w, r, 500, "signin_start_failed")
		return
	}
	nonce, err := externalRandomToken(32)
	if err != nil {
		externalIdentityHTTPError(w, r, 500, "signin_start_failed")
		return
	}
	verifier, err := externalRandomToken(48)
	if err != nil {
		externalIdentityHTTPError(w, r, 500, "signin_start_failed")
		return
	}
	url, err := client.AuthorizationURL(state, nonce, verifier)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "signin_start_failed")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if !storeOIDCAPITransaction(state, &oidcAPITransaction{provider: name, nonce: nonce, verifier: verifier, expires: time.Now().Add(5 * time.Minute)}) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.identity_login_capacity_full")
			return
		}
		apiresponse.Success(w, map[string]string{"redirect_url": url, "request_id": state})
		return
	}
	secure := s.requestCookieSecure(r)
	for key, value := range map[string]string{"state": state, "nonce": nonce, "verifier": verifier} {
		http.SetCookie(w, &http.Cookie{
			Name: "oidc_" + key + "_" + name, Value: value,
			Path: "/server/auth/oidc/" + name + "/callback", MaxAge: 300,
			HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
		})
	}
	http.Redirect(w, r, url, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	clear := func(key string) {
		http.SetCookie(w, &http.Cookie{
			Name: "oidc_" + key + "_" + name, Value: "",
			Path: "/server/auth/oidc/" + name + "/callback", MaxAge: -1,
			HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode,
		})
	}
	state := r.URL.Query().Get("state")
	nonce, verifier := "", ""
	apiValue, apiMode := oidcAPITransactions.Load(state)
	if apiMode {
		tx := apiValue.(*oidcAPITransaction)
		nonce, verifier = tx.nonce, tx.verifier
	} else {
		stateCookie, cookieErr := r.Cookie("oidc_state_" + name)
		if cookieErr != nil {
			externalIdentityHTTPError(w, r, 400, "response_invalid")
			return
		}
		state = stateCookie.Value
		for key, target := range map[string]*string{"nonce": &nonce, "verifier": &verifier} {
			cookie, cookieErr := r.Cookie("oidc_" + key + "_" + name)
			if cookieErr != nil {
				externalIdentityHTTPError(w, r, 400, "response_invalid")
				return
			}
			*target = cookie.Value
		}
		defer clear("state")
		defer clear("nonce")
		defer clear("verifier")
	}
	if subtle.ConstantTimeCompare([]byte(state), []byte(r.URL.Query().Get("state"))) != 1 || r.URL.Query().Get("error") != "" {
		if apiMode {
			deleteExternalIdentityTransaction(state, apiValue)
		}
		externalIdentityHTTPError(w, r, http.StatusUnauthorized, "signin_failed")
		return
	}
	if apiMode && !claimExternalIdentityCallback(apiValue.(*oidcAPITransaction)) {
		deleteExternalIdentityTransaction(state, apiValue)
		externalIdentityHTTPError(w, r, http.StatusBadRequest, "response_replayed")
		return
	}
	provider, err := s.identityProviders.Get(identity.ProviderOIDC, name)
	if err != nil || !provider.Enabled {
		if apiMode {
			deleteExternalIdentityTransaction(state, apiValue)
		}
		http.NotFound(w, r)
		return
	}
	client, err := s.oidcClient(r.Context(), provider, r)
	if err != nil {
		if apiMode {
			deleteExternalIdentityTransaction(state, apiValue)
		}
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "signin_failed")
		return
	}
	external, err := client.Exchange(r.Context(), r.URL.Query().Get("code"), verifier, nonce)
	if err != nil {
		if apiMode {
			deleteExternalIdentityTransaction(state, apiValue)
		}
		externalIdentityHTTPError(w, r, http.StatusUnauthorized, "signin_failed")
		return
	}
	if apiMode {
		session, sessionErr := s.issueExternalSession(r.Context(), provider, external, loginClientAddress(r), r.UserAgent())
		if sessionErr != nil {
			if !canBeginExternalOnboarding(sessionErr) {
				externalIdentityHTTPError(w, r, http.StatusInternalServerError, "signin_failed")
				return
			}
			if !s.beginExternalOnboarding(w, r, provider, external, state) {
				oidcAPITransactions.Delete(state)
				externalIdentityHTTPError(w, r, http.StatusForbidden, "signin_failed")
				return
			}
			http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
			return
		}
		apiTx := apiValue.(*oidcAPITransaction)
		if err := setExternalIdentitySession(apiTx, session); err != nil {
			deleteExternalIdentityTransaction(state, apiValue)
			externalIdentityHTTPError(w, r, http.StatusServiceUnavailable, "signin_failed")
			return
		}
		s.renderExternalIdentitySuccess(w, apiTx.code)
		return
	}
	if err := s.loginLinkedExternalIdentity(w, r, provider, external); err != nil {
		if canBeginExternalOnboarding(err) && s.beginExternalOnboarding(w, r, provider, external, "") {
			http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
			return
		}
		status, message := externalIdentityFailureStatus(err)
		externalIdentityHTTPError(w, r, status, message)
		return
	}
}

func (s *Server) loginLinkedExternalIdentity(w http.ResponseWriter, r *http.Request, provider identity.Provider, external *identity.ExternalIdentity) error {
	session, err := s.issueExternalSession(r.Context(), provider, external, loginClientAddress(r), r.UserAgent())
	if err != nil {
		return err
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		apiresponse.Success(w, session)
		return nil
	}
	secure := s.requestCookieSecure(r)
	maxAge := s.sessionCookieMaxAge(false)
	cookieName := users.AuthCookieName
	sameSite := http.SameSiteLaxMode
	if session.Kind == "admin" {
		maxAge = s.sessionCookieMaxAge(true)
		cookieName = admin.AdminCookieName
		sameSite = http.SameSiteStrictMode
	}
	cookieValue := session.Token
	if session.Requires2FA {
		cookieValue = session.PartialToken
		maxAge = 300
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: cookieValue, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: secure, SameSite: sameSite})
	if provider.Type == identity.ProviderSAML {
		s.setSAMLIdentityCookie(w, r, provider.Name, external.Subject)
	}
	if session.Requires2FA {
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
		return nil
	}
	if session.Kind == "admin" {
		http.Redirect(w, r, "/server/"+s.config.Server.AdminPath, http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	}
	return nil
}

func (s *Server) issueExternalSession(ctx context.Context, provider identity.Provider, external *identity.ExternalIdentity, sessionMetadata ...string) (*externalSession, error) {
	if external == nil || external.Subject == "" {
		return nil, errors.New("external subject is missing")
	}
	adminAllowed, _ := identity.ResolveGroupMapping(external.Groups, provider.AdminGroups, provider.RoleMapping)
	if adminAllowed {
		link, err := s.identityLinks.Get(ctx, provider.Type, provider.Name, external.Subject, "admin")
		if err == nil {
			accountID, parseErr := strconv.Atoi(link.AccountID)
			if parseErr != nil {
				return nil, errors.New("external account link is invalid")
			}
			account, err := s.adminService.GetByID(ctx, accountID)
			if err != nil {
				return nil, err
			}
			if !account.Enabled {
				if err := s.setExternalAdminEnabled(ctx, account, provider, external.Subject, true); err != nil {
					return nil, err
				}
				account.Enabled = true
			}
			_, role := identity.ResolveGroupMapping(external.Groups, provider.AdminGroups, provider.RoleMapping)
			if err := s.identityLinks.Upsert(ctx, identity.ExternalAccountLink{
				ProviderType: provider.Type, ProviderName: provider.Name, Subject: external.Subject,
				AccountKind: "admin", AccountID: strconv.Itoa(account.ID), Groups: external.Groups, Role: role,
			}); err != nil {
				return nil, err
			}
			enabled, err := s.adminService.TOTPEnabled(ctx, account.ID)
			if err != nil {
				return nil, err
			}
			if enabled {
				source := string(provider.Type) + ":" + provider.Name
				idpSID, idpSub := oidcSessionIdentity(provider, external)
				partial, err := s.createAdminPartialSessionSource(ctx, account, source, idpSID, idpSub)
				if err != nil {
					return nil, err
				}
				return &externalSession{Kind: "admin", Type: "admin", Username: account.Username, Requires2FA: true, PartialToken: partial}, nil
			}
			ipAddress, userAgent := "", ""
			if len(sessionMetadata) > 0 {
				ipAddress = sessionMetadata[0]
			}
			if len(sessionMetadata) > 1 {
				userAgent = sessionMetadata[1]
			}
			token, err := s.adminSessions.GenerateWithMetadataSource(account, string(provider.Type)+":"+provider.Name, "password", ipAddress, userAgent)
			if err != nil {
				return nil, err
			}
			if provider.Type == identity.ProviderOIDC {
				sid, subject := oidcSessionIdentity(provider, external)
				if err := s.adminSessions.SetOIDCSessionIdentity(token, sid, subject); err != nil {
					return nil, err
				}
			}
			return &externalSession{Kind: "admin", Type: "admin", Username: account.Username, Token: token}, nil
		}
		if !errors.Is(err, identity.ErrAccountLinkNotFound) {
			return nil, err
		}
	}
	if !adminAllowed {
		link, err := s.identityLinks.Get(ctx, provider.Type, provider.Name, external.Subject, "admin")
		if err == nil {
			accountID, parseErr := strconv.Atoi(link.AccountID)
			if parseErr != nil {
				return nil, errors.New("external account link is invalid")
			}
			account, err := s.adminService.GetByID(ctx, accountID)
			if err != nil {
				return nil, err
			}
			if account.Enabled {
				if s.auditService == nil {
					return nil, errors.New("audit service is unavailable for external administrator demotion")
				}
				if err := s.auditService.LogAction(ctx, 0, account.Username, "admin.demoted", "admin", int64(account.ID), "provider="+provider.Name, true, nil); err != nil {
					return nil, fmt.Errorf("audit external administrator demotion: %w", err)
				}
				if err := s.setExternalAdminEnabled(ctx, account, provider, external.Subject, false); err != nil {
					return nil, err
				}
				account.Enabled = false
			}
			if err := s.revokeExternalAdminSessions(ctx, account, provider); err != nil {
				return nil, err
			}
			external.Username = account.Username
		} else if !errors.Is(err, identity.ErrAccountLinkNotFound) {
			return nil, err
		}
	}
	if !s.config.Server.UsersEnabled {
		if adminAllowed {
			return nil, identity.ErrAccountLinkNotFound
		}
		return nil, errors.New("regular users are disabled")
	}
	link, err := s.identityLinks.Get(ctx, provider.Type, provider.Name, external.Subject, "user")
	if err != nil {
		return nil, err
	}
	accountID, err := strconv.Atoi(link.AccountID)
	if err != nil {
		return nil, errors.New("external account link is invalid")
	}
	user, err := s.userService.GetByID(ctx, accountID)
	if err != nil {
		return nil, err
	}
	_, role := identity.ResolveGroupMapping(external.Groups, provider.AdminGroups, provider.RoleMapping)
	if err := s.identityLinks.Upsert(ctx, identity.ExternalAccountLink{
		ProviderType: provider.Type, ProviderName: provider.Name, Subject: external.Subject,
		AccountKind: "user", AccountID: strconv.Itoa(user.ID), Groups: external.Groups, Role: role,
	}); err != nil {
		return nil, err
	}
	if s.userTOTPService != nil {
		enabled, err := s.userTOTPService.MFAEnabled(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		if enabled {
			idpSID, idpSub := oidcSessionIdentity(provider, external)
			partial, err := s.newUserLoginChallengeSource(ctx, user, string(provider.Type)+":"+provider.Name, idpSID, idpSub)
			if err != nil {
				return nil, err
			}
			return &externalSession{Kind: "user", Type: "user", Username: user.Username, Requires2FA: true, PartialToken: partial}, nil
		}
	}
	clientIP, userAgent := "", ""
	if len(sessionMetadata) > 0 {
		clientIP = sessionMetadata[0]
	}
	if len(sessionMetadata) > 1 {
		userAgent = sessionMetadata[1]
	}
	token, err := s.authManager.GenerateLoginTokenWithMetadata(ctx, user, clientIP, userAgent, string(provider.Type)+":"+provider.Name)
	if err != nil {
		return nil, err
	}
	if provider.Type == identity.ProviderOIDC {
		sid, subject := oidcSessionIdentity(provider, external)
		if err := s.authManager.SetOIDCSessionIdentity(token, sid, subject); err != nil {
			return nil, err
		}
	}
	return &externalSession{Kind: "user", Type: "user", Username: user.Username, Token: token}, nil
}

func (s *Server) setExternalAdminEnabled(ctx context.Context, account *admin.Account, provider identity.Provider, subject string, enabled bool) error {
	if s.db == nil || account == nil || account.ID < 1 {
		return errors.New("external administrator update is unavailable")
	}
	value := 0
	event := ""
	if enabled {
		value, event = 1, "admin.enabled"
	}
	groupsColumn := `"groups"`
	switch strings.ToLower(s.db.GetType()) {
	case "mysql", "mariadb":
		groupsColumn = "`groups`"
	case "mssql", "sqlserver":
		groupsColumn = "[groups]"
	}
	query := database.BindSQLPlaceholders(s.db.GetType(), `UPDATE admins SET enabled = ?, `+groupsColumn+` = ? WHERE id = ? AND source = ? AND external_id = ?`)
	groups := "[]"
	if err := s.db.WriteForTable(ctx, "admins", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, value, groups, account.ID, string(provider.Type)+":"+provider.Name, subject)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return errors.New("external administrator identity changed during access update")
		}
		if enabled {
			return nil
		}
		tokenQuery := database.BindSQLPlaceholders(s.db.GetType(), `DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`)
		_, err = tx.ExecContext(ctx, tokenQuery, account.ID)
		return err
	}); err != nil {
		return fmt.Errorf("update external administrator access: %w", err)
	}
	if enabled && s.auditService != nil {
		if err := s.auditService.LogAction(ctx, 0, "system", event, "admin", int64(account.ID), "provider="+provider.Name, true, nil); err != nil {
			return fmt.Errorf("audit external administrator reactivation: %w", err)
		}
	}
	return nil
}

func (s *Server) revokeExternalAdminSessions(ctx context.Context, account *admin.Account, provider identity.Provider) error {
	if account == nil || account.ID < 1 || s.db == nil {
		return errors.New("external admin session revocation is unavailable")
	}
	query, err := resolveServerSQL("DELETE FROM admin_sessions WHERE admin_id = ?", s.db.GetType())
	if err != nil {
		return err
	}
	var revoked int64
	if err := s.db.WriteForTable(ctx, "admin_sessions", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, account.ID)
		if err != nil {
			return err
		}
		revoked, err = result.RowsAffected()
		return err
	}); err != nil {
		return fmt.Errorf("revoke external administrator sessions: %w", err)
	}
	if revoked == 0 {
		return nil
	}
	if s.auditService == nil {
		return errors.New("audit service is unavailable for external administrator session revocation")
	}
	details := fmt.Sprintf("revoked_by=external_group_sync provider=%s sessions=%d", provider.Name, revoked)
	if err := s.auditService.LogAction(ctx, 0, "system", "admin.session_revoked", "admin_session", int64(account.ID), details, true, nil); err != nil {
		return fmt.Errorf("audit external administrator session revocation: %w", err)
	}
	return nil
}

func (s *Server) handleExternalProviderChooser(w http.ResponseWriter, r *http.Request) {
	kind := identity.ProviderType("ldap")
	if strings.Contains(r.URL.Path, "/saml") {
		kind = identity.ProviderSAML
	}
	providers := s.identityProviders.ListPublic(kind)
	enabled := make([]identity.Provider, 0, len(providers))
	for _, p := range providers {
		if p.Enabled {
			enabled = append(enabled, p)
		}
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		apiresponse.Success(w, enabled)
		return
	}
	if len(enabled) == 1 {
		http.Redirect(w, r, "/server/auth/"+string(kind)+"/"+enabled[0].Name, http.StatusSeeOther)
		return
	}
	data := identityProviderPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "external_provider.title")}, Kind: string(kind), Providers: enabled}
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/external_provider_chooser.tmpl", data); err != nil {
		http.Error(w, i18n.T(data.Lang, "external_provider.error_unavailable"), 500)
	}
}

func (s *Server) handleLDAPLogin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, err := s.identityProviders.Get(identity.ProviderLDAP, name)
	if err != nil || !provider.Enabled || provider.LDAP == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		data := identityProviderPageData{
			PageData: PageData{Title: i18n.TranslateFormat(
				requestPageLanguage(r), "external_ldap.title", map[string]string{"provider": provider.DisplayName},
			)},
			Kind: "ldap", Provider: name,
		}
		s.populatePageData(&data.PageData, r)
		data.NoIndex = true
		token := s.GetCSRFToken(r)
		s.SetCSRFCookie(w, token, r)
		data.CSRFToken = token
		if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/external_ldap_login.tmpl", data); err != nil {
			http.Error(w, i18n.T(data.Lang, "external_ldap.error_unavailable"), 500)
		}
		return
	}
	username, password := "", ""
	if strings.HasPrefix(r.URL.Path, "/api/") {
		var request struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		username, password = request.Username, request.Password
	} else if err := r.ParseForm(); err != nil {
		externalIdentityHTTPError(w, r, 400, "signin_request_invalid")
		return
	} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	} else {
		username, password = r.FormValue("username"), r.FormValue("password")
	}
	authenticator, err := identity.NewLDAPAuthenticator(name, *provider.LDAP)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusUnauthorized, "signin_failed")
		return
	}
	external, err := authenticator.Authenticate(username, password)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusUnauthorized, "signin_failed")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		linked, err := s.externalIdentityLinked(r.Context(), provider, external)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.identity_signin_failed")
			return
		}
		if linked {
			if err := s.loginLinkedExternalIdentity(w, r, provider, external); err != nil {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "errors.credentials_invalid")
			}
			return
		}
		baseURL := s.authLifecycleBaseURL(r)
		if baseURL == "" {
			apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "identity login is unavailable")
			return
		}
		requestID, err := externalRandomToken(32)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.identity_signin_failed")
			return
		}
		transaction := &oidcAPITransaction{provider: name, protocol: "ldap", expires: time.Now().Add(5 * time.Minute)}
		if !storeOIDCAPITransaction(requestID, transaction) {
			apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "identity login capacity is unavailable")
			return
		}
		if !s.beginExternalOnboarding(w, r, provider, external, requestID) {
			deleteExternalIdentityTransaction(requestID, transaction)
			apiresponse.ErrorWithStatusKey(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "errors.credentials_invalid")
			return
		}
		apiresponse.Write(w, http.StatusAccepted, map[string]string{
			"status":       "username_required",
			"request_id":   requestID,
			"redirect_url": baseURL + "/server/auth/external/username?request_id=" + url.QueryEscape(requestID),
		})
		return
	}
	if err := s.loginLinkedExternalIdentity(w, r, provider, external); err != nil {
		if canBeginExternalOnboarding(err) && s.beginExternalOnboarding(w, r, provider, external, "") {
			http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
			return
		}
		status, message := externalIdentityFailureStatus(err)
		externalIdentityHTTPError(w, r, status, message)
	}
}

func externalIdentityFailureStatus(err error) (int, string) {
	if canBeginExternalOnboarding(err) {
		return http.StatusForbidden, "account_unlinked"
	}
	return http.StatusInternalServerError, "signin_failed"
}

func canBeginExternalOnboarding(err error) bool {
	return errors.Is(err, identity.ErrAccountLinkNotFound)
}

func (s *Server) externalIdentityLinked(ctx context.Context, provider identity.Provider, external *identity.ExternalIdentity) (bool, error) {
	for _, accountKind := range []string{"admin", "user"} {
		if accountKind == "user" && !s.config.Server.UsersEnabled {
			continue
		}
		if _, err := s.identityLinks.Get(ctx, provider.Type, provider.Name, external.Subject, accountKind); err == nil {
			return true, nil
		} else if !errors.Is(err, identity.ErrAccountLinkNotFound) {
			return false, err
		}
	}
	return false, nil
}

func (s *Server) handleSAMLStart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, err := s.identityProviders.Get(identity.ProviderSAML, name)
	if err != nil || !provider.Enabled || provider.SAML == nil {
		http.NotFound(w, r)
		return
	}
	metadata, err := s.loadSAMLMetadata(r.Context(), *provider.SAML)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "provider_unavailable")
		return
	}
	service, err := identity.NewSAMLServiceProvider(name, *provider.SAML, metadata, nil)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "provider_unavailable")
		return
	}
	state, err := externalRandomToken(32)
	if err != nil {
		externalIdentityHTTPError(w, r, 500, "signin_start_failed")
		return
	}
	url, requestID, err := service.Begin(state)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "signin_start_failed")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if !storeOIDCAPITransaction(state, &oidcAPITransaction{provider: name, protocol: "saml", verifier: requestID, expires: time.Now().Add(5 * time.Minute)}) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.identity_login_capacity_full")
			return
		}
		apiresponse.Success(w, map[string]string{"redirect_url": url, "request_id": state})
		return
	}
	for name, value := range map[string]string{"saml_request_" + name: requestID, "saml_state_" + name: state} {
		http.SetCookie(w, &http.Cookie{
			Name: name, Value: value, Path: "/server/auth/saml/" + r.PathValue("provider") + "/acs",
			MaxAge: 300, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode,
		})
	}
	http.Redirect(w, r, url, http.StatusFound)
}
func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, err := s.identityProviders.Get(identity.ProviderSAML, name)
	if err != nil || !provider.Enabled || provider.SAML == nil {
		http.NotFound(w, r)
		return
	}
	metadata, err := s.loadSAMLMetadata(r.Context(), *provider.SAML)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "provider_unavailable")
		return
	}
	service, err := identity.NewSAMLServiceProvider(name, *provider.SAML, metadata, nil)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "provider_unavailable")
		return
	}
	requestIDs := []string{}
	relayState := r.FormValue("RelayState")
	var apiTransaction any
	if transaction, ok := oidcAPITransactions.Load(relayState); ok {
		tx := transaction.(*oidcAPITransaction)
		if tx.protocol != "saml" || tx.provider != name || time.Now().After(tx.expires) {
			deleteExternalIdentityTransaction(relayState, transaction)
			externalIdentityHTTPError(w, r, 400, "saml_response_invalid")
			return
		}
		if !claimExternalIdentityCallback(tx) {
			deleteExternalIdentityTransaction(relayState, transaction)
			externalIdentityHTTPError(w, r, http.StatusBadRequest, "saml_response_replayed")
			return
		}
		apiTransaction = transaction
		requestIDs = append(requestIDs, tx.verifier)
	} else {
		if cookie, cookieErr := r.Cookie("saml_request_" + name); cookieErr == nil {
			requestIDs = append(requestIDs, cookie.Value)
		}
		cookie, cookieErr := r.Cookie("saml_state_" + name)
		idPInitiated := provider.SAML.AllowIDPInitiated && relayState == "" && cookieErr != nil && len(requestIDs) == 0
		if !idPInitiated && (cookieErr != nil || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(relayState)) != 1) {
			externalIdentityHTTPError(w, r, 400, "saml_response_invalid")
			return
		}
	}
	external, err := service.ParseResponse(r, requestIDs)
	if err != nil {
		if errors.Is(err, identity.ErrSAMLExternalIDUnavailable) && s.auditService != nil {
			_ = s.auditService.LogAction(r.Context(), 0, name, "saml.login_failed", "identity_provider", 0, "reason=external_id_unavailable", false, nil)
		}
		if transaction, ok := oidcAPITransactions.Load(relayState); ok {
			deleteExternalIdentityTransaction(relayState, transaction)
		}
		externalIdentityHTTPError(w, r, http.StatusUnauthorized, "saml_assertion_invalid")
		return
	}
	if transaction, ok := oidcAPITransactions.Load(relayState); ok && transaction == apiTransaction {
		session, sessionErr := s.issueExternalSession(r.Context(), provider, external, loginClientAddress(r), r.UserAgent())
		if sessionErr != nil {
			if !canBeginExternalOnboarding(sessionErr) {
				externalIdentityHTTPError(w, r, http.StatusInternalServerError, "signin_failed")
				return
			}
			if !s.beginExternalOnboarding(w, r, provider, external, relayState) {
				oidcAPITransactions.Delete(relayState)
				externalIdentityHTTPError(w, r, http.StatusForbidden, "signin_failed")
				return
			}
			http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
			return
		}
		tx := transaction.(*oidcAPITransaction)
		if err := setExternalIdentitySession(tx, session); err != nil {
			deleteExternalIdentityTransaction(relayState, transaction)
			externalIdentityHTTPError(w, r, http.StatusServiceUnavailable, "signin_failed")
			return
		}
		s.renderExternalIdentitySuccess(w, tx.code)
		return
	}
	for _, key := range []string{"saml_request_", "saml_state_"} {
		http.SetCookie(w, &http.Cookie{
			Name: key + name, Value: "", Path: "/server/auth/saml/" + name + "/acs", MaxAge: -1,
			HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode,
		})
	}
	if err := s.loginLinkedExternalIdentity(w, r, provider, external); err != nil {
		if canBeginExternalOnboarding(err) && s.beginExternalOnboarding(w, r, provider, external, "") {
			http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
			return
		}
		status, message := externalIdentityFailureStatus(err)
		externalIdentityHTTPError(w, r, status, message)
	}
}

func (s *Server) handleSAMLAPIPoll(w http.ResponseWriter, r *http.Request) { s.handleOIDCAPIPoll(w, r) }
func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	provider, err := s.identityProviders.Get(identity.ProviderSAML, r.PathValue("provider"))
	if err != nil || !provider.Enabled || provider.SAML == nil {
		http.NotFound(w, r)
		return
	}
	metadata, err := s.loadSAMLMetadata(r.Context(), *provider.SAML)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "metadata_unavailable")
		return
	}
	service, err := identity.NewSAMLServiceProvider(provider.Name, *provider.SAML, metadata, nil)
	if err != nil {
		externalIdentityHTTPError(w, r, 500, "metadata_unavailable")
		return
	}
	document, err := service.Metadata()
	if err != nil {
		externalIdentityHTTPError(w, r, 500, "metadata_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	encoded, err := xml.Marshal(document)
	if err != nil {
		externalIdentityHTTPError(w, r, 500, "metadata_unavailable")
		return
	}
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(encoded)
}
func (s *Server) setSAMLIdentityCookie(w http.ResponseWriter, r *http.Request, provider, subject string) {
	payload := provider + "\x00" + subject
	signature := hmac.New(sha256.New, []byte(s.config.EncryptionKey))
	_, _ = signature.Write([]byte(payload))
	value := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(signature.Sum(nil))
	http.SetCookie(w, &http.Cookie{
		Name: "saml_identity", Value: value, Path: "/server/auth/saml", MaxAge: users.SessionMaxAge,
		HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) readSAMLIdentityCookie(r *http.Request) (string, string, error) {
	cookie, err := r.Cookie("saml_identity")
	if err != nil {
		return "", "", err
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 2 {
		return "", "", errors.New("invalid SAML identity cookie")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", err
	}
	supplied, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", err
	}
	signature := hmac.New(sha256.New, []byte(s.config.EncryptionKey))
	_, _ = signature.Write(payload)
	if !hmac.Equal(supplied, signature.Sum(nil)) {
		return "", "", errors.New("invalid SAML identity signature")
	}
	fields := strings.SplitN(string(payload), "\x00", 2)
	if len(fields) != 2 || fields[0] == "" || fields[1] == "" {
		return "", "", errors.New("invalid SAML identity data")
	}
	return fields[0], fields[1], nil
}

func (s *Server) handleSAMLSLO(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, err := s.identityProviders.Get(identity.ProviderSAML, name)
	if err != nil || !provider.Enabled || provider.SAML == nil {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if _, err := s.adminMiddleware.AccountFromRequest(r); err != nil {
			token := ""
			if header := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(header, "Bearer ") {
				token = strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
			}
			if token == "" {
				if cookie, cookieErr := r.Cookie(users.AuthCookieName); cookieErr == nil {
					token = cookie.Value
				}
			}
			if _, _, userErr := s.userMiddleware.ResolveBearer(r.Context(), token); userErr != nil {
				apiresponse.ErrorForStatusKey(w, r, 401, "errors.authentication_required")
				return
			}
		}
	}
	metadata, err := s.loadSAMLMetadata(r.Context(), *provider.SAML)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "metadata_unavailable")
		return
	}
	service, err := identity.NewSAMLServiceProvider(name, *provider.SAML, metadata, nil)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "metadata_unavailable")
		return
	}
	cookieProvider, subject, err := s.readSAMLIdentityCookie(r)
	if err != nil || cookieProvider != name {
		externalIdentityHTTPError(w, r, http.StatusForbidden, "saml_logout_session_unavailable")
		return
	}
	redirect, err := service.LogoutURL(subject)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusServiceUnavailable, "saml_logout_unavailable")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		apiresponse.Success(w, map[string]string{"redirect_url": redirect})
		return
	}
	http.Redirect(w, r, redirect, http.StatusFound)
}
func (s *Server) handleSAMLSLOCallback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, err := s.identityProviders.Get(identity.ProviderSAML, name)
	if err != nil || provider.SAML == nil {
		http.NotFound(w, r)
		return
	}
	metadata, err := s.loadSAMLMetadata(r.Context(), *provider.SAML)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "metadata_unavailable")
		return
	}
	service, err := identity.NewSAMLServiceProvider(name, *provider.SAML, metadata, nil)
	if err != nil {
		externalIdentityHTTPError(w, r, http.StatusBadGateway, "metadata_unavailable")
		return
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("SAMLRequest") != "" || r.Method == http.MethodPost && r.FormValue("SAMLRequest") != "" {
		logout, err := service.ParseLogoutRequest(r)
		if err != nil {
			externalIdentityHTTPError(w, r, 400, "saml_logout_request_invalid")
			return
		}
		if r.Method == http.MethodGet {
			redirect, err := service.RedirectLogoutResponse(logout.RequestID)
			if err != nil {
				externalIdentityHTTPError(w, r, 500, "saml_logout_response_create_failed")
				return
			}
			http.Redirect(w, r, redirect, http.StatusFound)
			return
		}
		response, err := service.PostLogoutResponse(logout.RequestID)
		if err != nil {
			externalIdentityHTTPError(w, r, 500, "saml_logout_response_create_failed")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page := "<!doctype html><html><body><form method=\"post\" action=\"%s\"><input type=\"hidden\" " +
			"name=\"SAMLResponse\" value=\"%s\"></form><script>document.forms[0].submit()</script></body></html>"
		_, _ = fmt.Fprintf(w, page, html.EscapeString(provider.SAML.SLOURL), base64.StdEncoding.EncodeToString(response))
		return
	}
	if err := service.ValidateLogoutResponse(r); err != nil {
		externalIdentityHTTPError(w, r, 400, "saml_logout_response_invalid")
		return
	}
	for _, cookieName := range []string{admin.AdminCookieName, users.AuthCookieName, "saml_identity"} {
		path := "/"
		if cookieName == "saml_identity" {
			path = "/server/auth/saml"
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
	}
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}
func (s *Server) beginExternalOnboarding(w http.ResponseWriter, r *http.Request, provider identity.Provider, external *identity.ExternalIdentity, requestID string) bool {
	if external == nil || external.Subject == "" {
		return false
	}
	adminAllowed, _ := identity.ResolveGroupMapping(external.Groups, provider.AdminGroups, provider.RoleMapping)
	kind := "user"
	if adminAllowed {
		kind = "admin"
	} else if !s.config.Server.UsersEnabled || !provider.AutoRegister {
		return false
	}
	if requestID != "" {
		value, ok := oidcAPITransactions.Load(requestID)
		if !ok || value.(*oidcAPITransaction).provider != provider.Name {
			return false
		}
	}
	token, err := externalRandomToken(32)
	if err != nil {
		return false
	}
	pending := &pendingExternalAccount{
		provider: provider, external: external, accountKind: kind,
		requestID: requestID, expires: time.Now().Add(10 * time.Minute),
	}
	if !storePendingExternalAccount(token, pending) {
		return false
	}
	if requestID == "" {
		http.SetCookie(w, &http.Cookie{
			Name: "external_pending", Value: token, Path: "/server/auth/external/username", MaxAge: 600,
			HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode,
		})
	}
	return true
}

func (s *Server) handleExternalUsername(w http.ResponseWriter, r *http.Request) {
	token := ""
	if cookie, err := r.Cookie("external_pending"); err == nil {
		token = cookie.Value
	}
	if token == "" && r.Method == http.MethodGet {
		requestID := strings.TrimSpace(r.URL.Query().Get("request_id"))
		if requestID != "" {
			value, ok := oidcAPITransactions.Load(requestID)
			transaction, validTransaction := value.(*oidcAPITransaction)
			if !ok || !validTransaction || time.Now().After(transaction.expires) ||
				(transaction.protocol != "oidc" && transaction.protocol != "ldap" && transaction.protocol != "saml") {
				externalIdentityHTTPError(w, r, http.StatusUnauthorized, "username_confirmation_pending")
				return
			}
			pendingExternalAccounts.Range(func(key, value any) bool {
				pending := value.(*pendingExternalAccount)
				matchesRequest := pending.requestID == requestID && pending.provider.Name == transaction.provider
				matchesProtocol := string(pending.provider.Type) == transaction.protocol
				if matchesRequest && matchesProtocol && time.Now().Before(pending.expires) {
					token = key.(string)
					return false
				}
				return true
			})
			if token == "" {
				externalIdentityHTTPError(w, r, http.StatusUnauthorized, "username_confirmation_pending")
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name: "external_pending", Value: token, Path: "/server/auth/external/username", MaxAge: 600,
				HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
			return
		}
	}
	var request struct {
		Username        string
		Email           string
		Password        string
		ConfirmPassword string
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			externalIdentityHTTPError(w, r, 400, "username_selection_invalid")
			return
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		} else {
			request.Username = r.FormValue("username")
			request.Email = r.FormValue("email")
			request.Password = r.FormValue("password")
			request.ConfirmPassword = r.FormValue("confirm_password")
		}
	}
	value, ok := pendingExternalAccounts.Load(token)
	if !ok {
		externalIdentityHTTPError(w, r, http.StatusUnauthorized, "username_confirmation_pending")
		return
	}
	pending := value.(*pendingExternalAccount)
	if r.Method == http.MethodPost {
		pending.mu.Lock()
		defer pending.mu.Unlock()
		current, exists := pendingExternalAccounts.Load(token)
		if !exists || current != value {
			externalIdentityHTTPError(w, r, http.StatusGone, "username_confirmation_used")
			return
		}
	}
	if time.Now().After(pending.expires) {
		pendingExternalAccounts.Delete(token)
		externalIdentityHTTPError(w, r, http.StatusGone, "username_confirmation_expired")
		return
	}
	candidate := identity.NormalizeUsernameCandidate(pending.external.Username)
	if candidate == "" {
		candidate = identity.NormalizeUsernameCandidate(pending.external.Email)
	}
	if candidate == "" {
		candidate = "user"
	}
	available := func(name string) bool {
		_, adminErr := s.adminService.GetByUsername(r.Context(), name)
		_, userErr := s.userService.GetByUsername(r.Context(), name)
		return adminErr != nil && errors.Is(userErr, users.ErrUserNotFound)
	}
	if !available(candidate) {
		suggestion, err := identity.SuggestUsername(candidate, available)
		if err == nil {
			candidate = suggestion
		}
	}
	if r.Method == http.MethodGet {
		data := externalUsernamePageData{
			PageData: PageData{Title: i18n.T(requestPageLanguage(r), "external_username.title")},
			Username: candidate, Email: pending.external.Email, IsAdmin: pending.accountKind == "admin",
		}
		s.populatePageData(&data.PageData, r)
		data.NoIndex = true
		csrf := s.GetCSRFToken(r)
		s.SetCSRFCookie(w, csrf, r)
		data.CSRFToken = csrf
		if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/external_username.tmpl", data); err != nil {
			http.Error(w, i18n.T(data.Lang, "external_username.error_unavailable"), 500)
		}
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		externalIdentityHTTPError(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	username := identity.NormalizeUsernameCandidate(request.Username)
	email := strings.TrimSpace(request.Email)
	if email == "" {
		email = pending.external.Email
	}
	if username == "" || len(username) < 3 {
		s.renderExternalUsernameError(w, r, candidate, email, pending.accountKind == "admin", i18n.T(requestPageLanguage(r), "external_username.error_invalid"))
		return
	}
	password := request.Password
	if pending.accountKind == "admin" {
		if password != request.ConfirmPassword {
			s.renderExternalUsernameError(w, r, candidate, email, true, i18n.T(requestPageLanguage(r), "external_username.error_password_mismatch"))
			return
		}
		if strings.TrimSpace(password) != password || s.userService.ValidatePassword(password) != nil {
			s.renderExternalUsernameError(w, r, candidate, email, true, i18n.T(requestPageLanguage(r), "external_username.error_password_policy"))
			return
		}
	} else {
		generatedPassword, err := externalRandomToken(40)
		if err != nil {
			externalIdentityHTTPError(w, r, 500, "account_create_failed")
			return
		}
		password = generatedPassword
	}
	var accountKind, accountID string
	if pending.accountKind == "admin" {
		account, err := s.adminService.CreateExternalIdentityAccount(r.Context(), username, email, password, "superadmin")
		if err != nil {
			s.renderExternalUsernameError(w, r, candidate, email, true, i18n.T(requestPageLanguage(r), "external_username.error_username_taken"))
			return
		}
		accountKind = "admin"
		accountID = strconv.Itoa(account.ID)
	} else {
		user, err := s.userService.Register(r.Context(), &users.CreateUserRequest{Username: username, Email: email, Password: password})
		if err != nil {
			s.renderExternalUsernameError(w, r, candidate, email, false, i18n.T(requestPageLanguage(r), "external_username.error_username_email_taken"))
			return
		}
		accountKind = "user"
		accountID = strconv.Itoa(user.ID)
	}
	_, role := identity.ResolveGroupMapping(pending.external.Groups, pending.provider.AdminGroups, pending.provider.RoleMapping)
	if err := s.identityLinks.Upsert(r.Context(), identity.ExternalAccountLink{
		ProviderType: pending.provider.Type, ProviderName: pending.provider.Name, Subject: pending.external.Subject,
		AccountKind: accountKind, AccountID: accountID, Groups: pending.external.Groups, Role: role,
	}); err != nil {
		externalIdentityHTTPError(w, r, 500, "account_link_failed")
		return
	}
	session, err := s.issueExternalSession(r.Context(), pending.provider, pending.external, loginClientAddress(r), r.UserAgent())
	if err != nil {
		externalIdentityHTTPError(w, r, 500, "account_created_signin_failed")
		return
	}
	pendingExternalAccounts.Delete(token)
	http.SetCookie(w, &http.Cookie{
		Name: "external_pending", Value: "", Path: "/server/auth/external/username", MaxAge: -1,
		HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode,
	})
	if pending.requestID != "" {
		if value, ok := oidcAPITransactions.Load(pending.requestID); ok {
			tx := value.(*oidcAPITransaction)
			if err := setExternalIdentitySession(tx, session); err != nil {
				deleteExternalIdentityTransaction(pending.requestID, value)
				externalIdentityHTTPError(w, r, http.StatusServiceUnavailable, "signin_failed")
				return
			}
			s.renderExternalIdentitySuccess(w, tx.code)
			return
		}
	}
	cookieName, maxAge := users.AuthCookieName, s.sessionCookieMaxAge(false)
	sameSite := http.SameSiteLaxMode
	if session.Kind == "admin" {
		cookieName, maxAge, sameSite = admin.AdminCookieName, s.sessionCookieMaxAge(true), http.SameSiteStrictMode
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: session.Token, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: sameSite})
	if session.Kind == "admin" {
		http.Redirect(w, r, "/server/"+s.config.Server.AdminPath, http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	}
}

func (s *Server) renderExternalUsernameError(w http.ResponseWriter, r *http.Request, username, email string, isAdmin bool, message string) {
	data := externalUsernamePageData{
		PageData: PageData{Title: i18n.T(requestPageLanguage(r), "external_username.title")},
		Username: username, Email: email, IsAdmin: isAdmin, Error: message,
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	csrf := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, csrf, r)
	data.CSRFToken = csrf
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/external_username.tmpl", data); err != nil {
		http.Error(w, message, 400)
	}
}
