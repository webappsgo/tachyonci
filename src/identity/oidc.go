package identity

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type OIDCClient struct {
	name            string
	provider        *oidc.Provider
	oauth           oauth2.Config
	verifier        *oidc.IDTokenVerifier
	userInfo        string
	config          OIDCConfig
	httpClient      *http.Client
	cacheKey        string
	discoveryExpiry time.Time
	refreshMu       sync.RWMutex
}

type cachedOIDCProvider struct {
	provider *oidc.Provider
	expires  time.Time
}

type OIDCLogoutClaims struct {
	Issuer   string
	Subject  string
	Session  string
	TokenID  string
	IssuedAt time.Time
}

var oidcDiscoveryCache = struct {
	sync.RWMutex
	providers map[string]cachedOIDCProvider
}{providers: make(map[string]cachedOIDCProvider)}

var defaultOIDCHTTPClient = &http.Client{Timeout: 10 * time.Second}

func NewOIDCClient(ctx context.Context, name string, cfg OIDCConfig, redirectURL string, client *http.Client) (*OIDCClient, error) {
	if !validProviderName(name) || strings.TrimSpace(cfg.Issuer) == "" || strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" || !validHTTPSURL(cfg.Issuer) || !validHTTPSURL(redirectURL) {
		return nil, fmt.Errorf("%w: OIDC issuer, client credentials and HTTPS callback are required", ErrInvalidProvider)
	}
	if client == nil {
		client = defaultOIDCHTTPClient
	}
	cfg.PKCE = true
	ctx = oidc.ClientContext(ctx, client)
	cacheTTL := cfg.DiscoveryCacheTTL
	if cacheTTL <= 0 {
		cacheTTL = time.Hour
	}
	now := time.Now()
	cacheKey := fmt.Sprintf("%s:%p:%d", cfg.Issuer, client, cacheTTL)
	var err error
	oidcDiscoveryCache.RLock()
	cached, found := oidcDiscoveryCache.providers[cacheKey]
	oidcDiscoveryCache.RUnlock()
	provider := cached.provider
	discoveryExpiry := cached.expires
	if !found || !now.Before(cached.expires) {
		provider, err = oidc.NewProvider(ctx, cfg.Issuer)
		if err == nil {
			discoveryExpiry = now.Add(cacheTTL)
			oidcDiscoveryCache.Lock()
			for key, value := range oidcDiscoveryCache.providers {
				if !now.Before(value.expires) {
					delete(oidcDiscoveryCache.providers, key)
				}
			}
			if len(oidcDiscoveryCache.providers) < 2048 {
				oidcDiscoveryCache.providers[cacheKey] = cachedOIDCProvider{provider: provider, expires: now.Add(cacheTTL)}
			}
			oidcDiscoveryCache.Unlock()
		}
	}
	if err != nil {
		return nil, fmt.Errorf("discover OIDC provider: %w", err)
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	verifierConfig := &oidc.Config{ClientID: cfg.ClientID, SkipExpiryCheck: true}
	endpoint := provider.Endpoint()
	if !validHTTPSURL(endpoint.AuthURL) || !validHTTPSURL(endpoint.TokenURL) || (provider.UserInfoEndpoint() != "" && !validHTTPSURL(provider.UserInfoEndpoint())) {
		return nil, errors.New("OIDC discovery returned an endpoint that is not HTTPS")
	}
	return &OIDCClient{
		name:            name,
		provider:        provider,
		oauth:           oauth2.Config{ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, Endpoint: provider.Endpoint(), RedirectURL: redirectURL, Scopes: cfg.Scopes},
		verifier:        provider.Verifier(verifierConfig),
		userInfo:        provider.UserInfoEndpoint(),
		config:          cfg,
		httpClient:      client,
		cacheKey:        cacheKey,
		discoveryExpiry: discoveryExpiry,
	}, nil
}

func (c *OIDCClient) AuthorizationURL(state, nonce, verifier string) (string, error) {
	if err := c.refreshDiscovery(context.Background()); err != nil {
		return "", err
	}
	c.refreshMu.RLock()
	defer c.refreshMu.RUnlock()
	if len(state) < 16 || len(nonce) < 16 || (c.config.PKCE && (len(verifier) < 43 || len(verifier) > 128)) {
		return "", errors.New("OIDC state, nonce and PKCE verifier are invalid")
	}
	options := []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("nonce", nonce), oauth2.SetAuthURLParam("response_mode", "query")}
	if c.config.PKCE {
		options = append(options, oauth2.S256ChallengeOption(verifier))
	}
	return c.oauth.AuthCodeURL(state, options...), nil
}

func (c *OIDCClient) Exchange(ctx context.Context, code, verifier, expectedNonce string) (*ExternalIdentity, error) {
	if err := c.refreshDiscovery(ctx); err != nil {
		return nil, err
	}
	c.refreshMu.RLock()
	defer c.refreshMu.RUnlock()
	if code == "" || len(expectedNonce) < 16 || (c.config.PKCE && (len(verifier) < 43 || len(verifier) > 128)) {
		return nil, errors.New("OIDC code, nonce and PKCE verifier are invalid")
	}
	options := []oauth2.AuthCodeOption{}
	if c.config.PKCE {
		options = append(options, oauth2.VerifierOption(verifier))
	}
	token, err := c.oauth.Exchange(ctx, code, options...)
	if err != nil {
		return nil, fmt.Errorf("exchange OIDC authorization code: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, errors.New("OIDC response did not include an ID token")
	}
	idToken, err := c.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("verify OIDC ID token: %w", err)
	}
	if err := validateOIDCTokenTime(idToken, c.config.ClockSkew); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(expectedNonce)) != 1 {
		return nil, errors.New("OIDC nonce mismatch")
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("read OIDC ID token claims: %w", err)
	}
	if token.AccessToken != "" && c.userInfo != "" {
		userInfo, err := c.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err == nil {
			var userClaims map[string]any
			if userInfo.Claims(&userClaims) == nil {
				for key, value := range userClaims {
					if _, exists := claims[key]; !exists {
						claims[key] = value
					}
				}
			}
		}
	}
	return identityFromClaims(ProviderOIDC, c.name, claims, c.config.ClaimsMapping), nil
}

// VerifyBackchannelLogout validates a signed OIDC Back-Channel Logout token.
func (c *OIDCClient) VerifyBackchannelLogout(ctx context.Context, raw string) (OIDCLogoutClaims, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return OIDCLogoutClaims{}, errors.New("logout token size is invalid")
	}
	if err := c.refreshDiscovery(ctx); err != nil {
		return OIDCLogoutClaims{}, err
	}
	c.refreshMu.RLock()
	defer c.refreshMu.RUnlock()
	token, err := c.verifier.Verify(ctx, raw)
	if err != nil {
		return OIDCLogoutClaims{}, fmt.Errorf("verify logout token: %w", err)
	}
	var claims map[string]json.RawMessage
	if err := token.Claims(&claims); err != nil {
		return OIDCLogoutClaims{}, fmt.Errorf("read logout token claims: %w", err)
	}
	if _, exists := claims["nonce"]; exists {
		return OIDCLogoutClaims{}, errors.New("logout token must not contain nonce")
	}
	var events map[string]json.RawMessage
	if err := json.Unmarshal(claims["events"], &events); err != nil {
		return OIDCLogoutClaims{}, errors.New("logout token events claim is invalid")
	}
	if _, exists := events["http://schemas.openid.net/event/backchannel-logout"]; !exists {
		return OIDCLogoutClaims{}, errors.New("logout token event is missing")
	}
	readString := func(name string) (string, error) {
		var value string
		if raw, ok := claims[name]; !ok || json.Unmarshal(raw, &value) != nil {
			return "", fmt.Errorf("logout token %s claim is invalid", name)
		}
		return value, nil
	}
	issuedAtValue, ok := claims["iat"]
	if !ok {
		return OIDCLogoutClaims{}, errors.New("logout token issued-at claim is missing")
	}
	var issuedAtSeconds float64
	if err := json.Unmarshal(issuedAtValue, &issuedAtSeconds); err != nil || math.IsNaN(issuedAtSeconds) || math.IsInf(issuedAtSeconds, 0) || issuedAtSeconds >= float64(1<<63) || issuedAtSeconds < -float64(1<<63) {
		return OIDCLogoutClaims{}, errors.New("logout token issued-at claim is invalid")
	}
	issuedAt := time.Unix(int64(issuedAtSeconds), 0)
	skew := c.config.ClockSkew
	if skew <= 0 {
		skew = 2 * time.Minute
	}
	now := time.Now()
	if issuedAt.Before(now.Add(-skew)) || issuedAt.After(now) {
		return OIDCLogoutClaims{}, errors.New("logout token issued-at claim is outside clock skew")
	}
	if expiration, present := claims["exp"]; present {
		var seconds float64
		if err := json.Unmarshal(expiration, &seconds); err != nil || math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds >= float64(1<<63) || seconds < -float64(1<<63) || now.After(time.Unix(int64(seconds), 0)) {
			return OIDCLogoutClaims{}, errors.New("logout token expiration claim is invalid")
		}
	}
	issuer, err := readString("iss")
	if err != nil || issuer != c.config.Issuer {
		return OIDCLogoutClaims{}, errors.New("logout token issuer is invalid")
	}
	var subject, session string
	if _, ok := claims["sub"]; ok {
		subject, err = readString("sub")
		if err != nil || subject == "" {
			return OIDCLogoutClaims{}, errors.New("logout token subject is invalid")
		}
	}
	if _, ok := claims["sid"]; ok {
		session, err = readString("sid")
		if err != nil || session == "" {
			return OIDCLogoutClaims{}, errors.New("logout token session id is invalid")
		}
	}
	if subject == "" && session == "" {
		return OIDCLogoutClaims{}, errors.New("logout token must contain sid or sub")
	}
	tokenID, err := readString("jti")
	if err != nil || tokenID == "" {
		return OIDCLogoutClaims{}, errors.New("logout token id is invalid")
	}
	return OIDCLogoutClaims{Issuer: issuer, Subject: subject, Session: session, TokenID: tokenID, IssuedAt: issuedAt}, nil
}

func validateOIDCTokenTime(token *oidc.IDToken, skew time.Duration) error {
	if token == nil {
		return errors.New("OIDC ID token is unavailable")
	}
	var claims struct {
		NotBefore *json.Number `json:"nbf"`
	}
	if err := token.Claims(&claims); err != nil {
		return fmt.Errorf("read OIDC ID token time claims: %w", err)
	}
	return validateOIDCTime(token.Expiry, token.IssuedAt, claims.NotBefore, skew)
}

func validateOIDCTime(expiry, issuedAt time.Time, notBeforeClaim *json.Number, skew time.Duration) error {
	if skew <= 0 {
		skew = 2 * time.Minute
	}
	now := time.Now()
	if expiry.IsZero() || now.After(expiry.Add(skew)) {
		return errors.New("OIDC ID token is expired")
	}
	if issuedAt.IsZero() || issuedAt.After(now.Add(skew)) {
		return errors.New("OIDC ID token issued-at time is invalid")
	}
	if notBeforeClaim != nil {
		seconds, err := strconv.ParseFloat(notBeforeClaim.String(), 64)
		if err != nil || math.IsInf(seconds, 0) || math.IsNaN(seconds) || seconds >= float64(1<<63) || seconds < -float64(1<<63) {
			return errors.New("OIDC ID token not-before claim is invalid")
		}
		notBefore := time.Unix(int64(seconds), 0)
		if notBefore.After(now.Add(skew)) {
			return errors.New("OIDC ID token is not valid yet")
		}
	}
	return nil
}

func (c *OIDCClient) refreshDiscovery(ctx context.Context) error {
	if c == nil {
		return errors.New("OIDC client is unavailable")
	}
	c.refreshMu.RLock()
	valid := time.Now().Before(c.discoveryExpiry)
	c.refreshMu.RUnlock()
	if valid {
		return nil
	}
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if time.Now().Before(c.discoveryExpiry) {
		return nil
	}
	oidcDiscoveryCache.Lock()
	delete(oidcDiscoveryCache.providers, c.cacheKey)
	oidcDiscoveryCache.Unlock()
	refreshed, err := NewOIDCClient(ctx, c.name, c.config, c.oauth.RedirectURL, c.httpClient)
	if err != nil {
		return fmt.Errorf("refresh OIDC discovery and signing keys: %w", err)
	}
	c.provider = refreshed.provider
	c.oauth.Endpoint = refreshed.oauth.Endpoint
	c.verifier = refreshed.verifier
	c.userInfo = refreshed.userInfo
	c.discoveryExpiry = refreshed.discoveryExpiry
	return nil
}

func identityFromClaims(kind ProviderType, provider string, claims map[string]any, mapping map[string]string) *ExternalIdentity {
	claim := func(field, fallback string) string {
		key := mapping[field]
		if key == "" {
			key = fallback
		}
		value := claims[key]
		switch v := value.(type) {
		case string:
			return v
		case json.Number:
			return v.String()
		case []any:
			if len(v) > 0 {
				if first, ok := v[0].(string); ok {
					return first
				}
			}
		case []string:
			if len(v) > 0 {
				return v[0]
			}
		}
		return ""
	}
	groups := []string{}
	groupKey := mapping["groups"]
	if groupKey == "" {
		groupKey = "groups"
	}
	switch values := claims[groupKey].(type) {
	case []any:
		for _, value := range values {
			if group, ok := value.(string); ok && group != "" {
				groups = append(groups, group)
			}
		}
	case []string:
		groups = append(groups, values...)
	case string:
		if values != "" {
			groups = append(groups, values)
		}
	}
	return &ExternalIdentity{Provider: provider, Type: kind, Subject: claim("subject", "sub"), Username: claim("username", "preferred_username"), Email: claim("email", "email"), Name: claim("name", "name"), Groups: groups, Claims: claims}
}

func WithOIDCMaxAge(maxAge time.Duration) oauth2.AuthCodeOption {
	return oauth2.SetAuthURLParam("max_age", fmt.Sprint(int(maxAge.Seconds())))
}

func OIDCLogoutURL(endpoint, idTokenHint, postLogoutRedirect, state string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("OIDC logout endpoint must use HTTPS")
	}
	query := u.Query()
	if idTokenHint != "" {
		query.Set("id_token_hint", idTokenHint)
	}
	if postLogoutRedirect != "" {
		query.Set("post_logout_redirect_uri", postLogoutRedirect)
	}
	if state != "" {
		query.Set("state", state)
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}
