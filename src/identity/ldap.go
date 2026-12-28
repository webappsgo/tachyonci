package identity

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

var errLDAPInvalidCredentials = errors.New("LDAP credentials are invalid")
var errLDAPProviderBackoff = errors.New("LDAP service account is temporarily unavailable")
var errLDAPIdentityBackoff = errors.New("LDAP identity is temporarily rate limited")

type ldapFailureWindow struct {
	count        int
	start        time.Time
	blockedUntil time.Time
}

type LDAPAuthenticator struct {
	name             string
	config           LDAPConfig
	mu               sync.Mutex
	serviceBlocked   map[string]time.Time
	identityFailures map[string]ldapFailureWindow
}

type LDAPConnectivityResult struct {
	Server      string `json:"server"`
	TLSMode     string `json:"tls_mode"`
	Connected   bool   `json:"connected"`
	ServiceBind bool   `json:"service_bind"`
}

func NewLDAPAuthenticator(name string, cfg LDAPConfig) (*LDAPAuthenticator, error) {
	if cfg.TLSMode == "" {
		cfg.TLSMode = "starttls"
	}
	cfg.TLSVerify = true
	provider := Provider{Type: ProviderLDAP, Name: name, DisplayName: "LDAP", LDAP: &cfg}
	if err := provider.Validate(); err != nil {
		return nil, err
	}
	if cfg.TLSMode == "ldaps" && !strings.HasPrefix(strings.ToLower(cfg.Server), "ldaps://") {
		return nil, fmt.Errorf("%w: ldaps tls_mode requires an ldaps:// server URL", ErrInvalidProvider)
	}
	if cfg.TLSMode == "starttls" && !strings.HasPrefix(strings.ToLower(cfg.Server), "ldap://") {
		return nil, fmt.Errorf("%w: starttls tls_mode requires an ldap:// server URL", ErrInvalidProvider)
	}
	for _, failover := range cfg.FailoverServers {
		if err := validateLDAPTransportURL(failover, cfg.TLSMode); err != nil {
			return nil, err
		}
		if cfg.TLSMode == "none" && !ldapHostIsLocal(failover) {
			return nil, fmt.Errorf("%w: plaintext LDAP failover is allowed only on localhost", ErrInvalidProvider)
		}
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 5 * time.Second
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 10 * time.Second
	}
	if cfg.PageSize == 0 {
		cfg.PageSize = 500
	}
	if cfg.BindFailureBackoff <= 0 {
		cfg.BindFailureBackoff = 30 * time.Second
	}
	if cfg.GroupBaseDN == "" {
		cfg.GroupBaseDN = cfg.BaseDN
	}
	if cfg.GroupMemberAttribute == "" {
		cfg.GroupMemberAttribute = "member"
	}
	return &LDAPAuthenticator{name: name, config: cfg, serviceBlocked: make(map[string]time.Time), identityFailures: make(map[string]ldapFailureWindow)}, nil
}

// UpdateConfig applies provider edits without restarting the server and clears stale bind backoff.
func (a *LDAPAuthenticator) UpdateConfig(cfg LDAPConfig) error {
	if a == nil {
		return errors.New("LDAP authenticator is unavailable")
	}
	updated, err := NewLDAPAuthenticator(a.name, cfg)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.config = updated.config
	a.serviceBlocked = make(map[string]time.Time)
	a.identityFailures = make(map[string]ldapFailureWindow)
	a.mu.Unlock()
	return nil
}

func (a *LDAPAuthenticator) Authenticate(username, password string) (*ExternalIdentity, error) {
	if strings.TrimSpace(username) == "" || password == "" {
		return nil, errors.New("LDAP username and password are required")
	}
	identityKey := ldapIdentityKey(username)
	if a.identityBlocked(identityKey, time.Now()) {
		return nil, errLDAPIdentityBackoff
	}
	var lastErr error
	servers := append([]string{a.config.Server}, a.config.FailoverServers...)
	for _, server := range servers {
		identity, err := a.authenticateAt(server, username, password)
		if err == nil {
			a.clearIdentityFailures(identityKey)
			return identity, nil
		}
		lastErr = err
		if errors.Is(err, errLDAPInvalidCredentials) {
			a.recordIdentityFailure(identityKey, time.Now())
			return nil, errLDAPInvalidCredentials
		}
	}
	return nil, fmt.Errorf("LDAP authentication failed: %w", lastErr)
}

func (a *LDAPAuthenticator) authenticateAt(server, username, password string) (*ExternalIdentity, error) {
	filter := strings.ReplaceAll(a.config.UserFilter, "{username}", ldap.EscapeFilter(username))
	search := ldap.NewSearchRequest(a.config.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(a.config.RequestTimeout.Seconds()), false, filter, a.userAttributes(), nil)
	entries, foundAt, err := a.searchWithReferrals(server, search, make(map[string]struct{}), 0)
	if err != nil {
		return nil, fmt.Errorf("search LDAP user: %w", err)
	}
	if len(entries) != 1 {
		return nil, errors.New("LDAP username did not resolve to exactly one entry")
	}
	entry := entries[0]
	conn, err := a.dial(foundAt)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(a.config.RequestTimeout)
	if a.config.TLSMode == "starttls" {
		if err := conn.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: ldapHost(foundAt)}); err != nil {
			return nil, fmt.Errorf("upgrade LDAP connection to TLS: %w", err)
		}
	}
	if err := conn.Bind(entry.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, errLDAPInvalidCredentials
		}
		return nil, fmt.Errorf("LDAP user bind unavailable: %w", err)
	}
	attr := func(field, fallback string) string {
		name := a.config.Attributes[field]
		if name == "" {
			name = fallback
		}
		return entry.GetAttributeValue(name)
	}
	groupAttribute := a.config.Attributes["groups"]
	groups := entry.GetAttributeValues(groupAttribute)
	if len(groups) == 0 || a.config.NestedGroups {
		resolved, groupErr := a.lookupGroups(foundAt, entry.DN, username)
		if groupErr != nil {
			return nil, fmt.Errorf("resolve LDAP group membership: %w", groupErr)
		}
		groups = mergeLDAPGroups(groups, resolved)
	}
	return &ExternalIdentity{Provider: a.name, Type: ProviderLDAP, Subject: entry.DN, Username: attr("username", "uid"), Email: attr("email", "mail"), Name: attr("name", "cn"), Groups: groups}, nil
}

func (a *LDAPAuthenticator) TestConnection(sampleUsername string) ([]string, error) {
	if a == nil || strings.TrimSpace(sampleUsername) == "" {
		return nil, errors.New("LDAP test requires a sample username")
	}
	filter := strings.ReplaceAll(a.config.UserFilter, "{username}", ldap.EscapeFilter(sampleUsername))
	search := ldap.NewSearchRequest(a.config.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(a.config.RequestTimeout.Seconds()), false, filter, a.userAttributes(), nil)
	entries, foundAt, err := a.searchWithReferrals(a.config.Server, search, make(map[string]struct{}), 0)
	if err != nil {
		return nil, err
	}
	if len(entries) != 1 {
		return nil, errors.New("LDAP test user did not resolve to exactly one entry")
	}
	groups := entries[0].GetAttributeValues(a.config.Attributes["groups"])
	resolved, err := a.lookupGroups(foundAt, entries[0].DN, sampleUsername)
	if err != nil {
		return nil, err
	}
	return mergeLDAPGroups(groups, resolved), nil
}

// TestConnectivity performs a timed TLS connection and optional service-account bind without user credentials.
func (a *LDAPAuthenticator) TestConnectivity() (*LDAPConnectivityResult, error) {
	if a == nil {
		return nil, errors.New("LDAP authenticator is unavailable")
	}
	conn, err := a.serviceConnection(a.config.Server)
	if err != nil {
		return nil, err
	}
	if err := conn.Close(); err != nil {
		return nil, fmt.Errorf("close LDAP test connection: %w", err)
	}
	return &LDAPConnectivityResult{
		Server:      a.config.Server,
		TLSMode:     a.config.TLSMode,
		Connected:   true,
		ServiceBind: a.config.BindDN != "",
	}, nil
}

func (a *LDAPAuthenticator) userAttributes() []string {
	attributes := make([]string, 0, len(a.config.Attributes))
	for _, attribute := range a.config.Attributes {
		if attribute != "" {
			attributes = append(attributes, attribute)
		}
	}
	if len(attributes) == 0 {
		attributes = []string{"uid", "mail", "cn", "memberOf"}
	}
	return attributes
}

func (a *LDAPAuthenticator) searchWithReferrals(server string, request *ldap.SearchRequest, visited map[string]struct{}, depth int) ([]*ldap.Entry, string, error) {
	if depth > 5 {
		return nil, "", errors.New("LDAP referral hop limit exceeded")
	}
	if _, ok := visited[server]; ok {
		return nil, "", errors.New("LDAP referral loop detected")
	}
	visited[server] = struct{}{}
	conn, err := a.serviceConnection(server)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(a.config.RequestTimeout)
	result, err := conn.SearchWithPaging(request, a.config.PageSize)
	if err != nil {
		if !a.config.FollowReferrals {
			return nil, "", err
		}
		var ldapErr *ldap.Error
		if !errors.As(err, &ldapErr) {
			return nil, "", err
		}
		referrals := ldapReferralURIs(ldapErr.Packet)
		if len(referrals) == 0 {
			return nil, "", err
		}
		entries := make([]*ldap.Entry, 0)
		foundAt := ""
		for _, referral := range referrals {
			referralServer, baseDN, referralErr := a.validateReferral(referral)
			if referralErr != nil {
				return nil, "", referralErr
			}
			forward := *request
			if baseDN != "" {
				forward.BaseDN = baseDN
			}
			referralEntries, referralFoundAt, referralErr := a.searchWithReferrals(referralServer, &forward, visited, depth+1)
			if referralErr != nil {
				return nil, "", referralErr
			}
			if len(entries) == 0 && len(referralEntries) > 0 {
				foundAt = referralFoundAt
			}
			entries = appendUniqueLDAPEntries(entries, referralEntries)
		}
		return entries, foundAt, nil
	}
	entries := append([]*ldap.Entry(nil), result.Entries...)
	foundAt := server
	if !a.config.FollowReferrals {
		return entries, foundAt, nil
	}
	for _, referral := range result.Referrals {
		referralServer, baseDN, err := a.validateReferral(referral)
		if err != nil {
			return nil, "", err
		}
		forward := *request
		if baseDN != "" {
			forward.BaseDN = baseDN
		}
		referralEntries, referralFoundAt, err := a.searchWithReferrals(referralServer, &forward, visited, depth+1)
		if err != nil {
			return nil, "", err
		}
		if len(entries) == 0 && len(referralEntries) > 0 {
			foundAt = referralFoundAt
		}
		entries = appendUniqueLDAPEntries(entries, referralEntries)
	}
	return entries, foundAt, nil
}

func (a *LDAPAuthenticator) validateReferral(referral string) (string, string, error) {
	u, err := url.Parse(referral)
	if err != nil || u.Host == "" || u.User != nil {
		return "", "", errors.New("LDAP server returned an invalid referral URI")
	}
	if err := validateLDAPTransportURL(referral, a.config.TLSMode); err != nil {
		return "", "", err
	}
	if a.config.TLSMode == "none" && !ldapHostIsLocal(referral) {
		return "", "", errors.New("plaintext LDAP referral to a non-local host was rejected")
	}
	baseDN, err := url.PathUnescape(strings.TrimPrefix(u.EscapedPath(), "/"))
	if err != nil {
		return "", "", errors.New("LDAP server returned an invalid referral base DN")
	}
	return referral, baseDN, nil
}

func validateLDAPTransportURL(address, tlsMode string) error {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid LDAP URL", ErrInvalidProvider)
	}
	if tlsMode == "ldaps" && u.Scheme != "ldaps" {
		return fmt.Errorf("%w: referral must use LDAPS", ErrInvalidProvider)
	}
	if tlsMode == "starttls" && u.Scheme != "ldap" {
		return fmt.Errorf("%w: referral must use LDAP with StartTLS", ErrInvalidProvider)
	}
	if tlsMode == "none" && u.Scheme != "ldap" {
		return fmt.Errorf("%w: plaintext referral must use LDAP", ErrInvalidProvider)
	}
	return nil
}

func (a *LDAPAuthenticator) serviceConnection(server string) (*ldap.Conn, error) {
	now := time.Now()
	a.mu.Lock()
	blockedUntil := a.serviceBlocked[server]
	if !blockedUntil.IsZero() && !now.Before(blockedUntil) {
		delete(a.serviceBlocked, server)
		blockedUntil = time.Time{}
	}
	a.mu.Unlock()
	if now.Before(blockedUntil) {
		return nil, errLDAPProviderBackoff
	}
	conn, err := a.dial(server)
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(a.config.RequestTimeout)
	if a.config.TLSMode == "starttls" {
		if err := conn.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: ldapHost(server)}); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("upgrade LDAP connection to TLS: %w", err)
		}
	}
	if a.config.BindDN != "" {
		if err := conn.Bind(a.config.BindDN, a.config.BindPassword); err != nil {
			_ = conn.Close()
			a.mu.Lock()
			a.serviceBlocked[server] = time.Now().Add(a.config.BindFailureBackoff)
			a.mu.Unlock()
			return nil, fmt.Errorf("bind LDAP service account: %w", err)
		}
	}
	a.mu.Lock()
	delete(a.serviceBlocked, server)
	a.mu.Unlock()
	return conn, nil
}

func (a *LDAPAuthenticator) lookupGroups(server, userDN, username string) ([]string, error) {
	base := a.config.GroupBaseDN
	filter := a.config.GroupFilter
	if filter == "" {
		if a.config.NestedGroups {
			filter = "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={user_dn}))"
		} else {
			filter = fmt.Sprintf("(member=%s)", "{user_dn}")
		}
	}
	filter = strings.ReplaceAll(filter, "{user_dn}", ldap.EscapeFilter(userDN))
	filter = strings.ReplaceAll(filter, "{username}", ldap.EscapeFilter(username))
	search := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(a.config.RequestTimeout.Seconds()), false, filter, []string{a.config.GroupMemberAttribute}, nil)
	entries, _, err := a.searchWithReferrals(server, search, make(map[string]struct{}), 0)
	if err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(entries))
	for _, entry := range entries {
		groups = append(groups, entry.DN)
	}
	return groups, nil
}

func (a *LDAPAuthenticator) dial(address string) (*ldap.Conn, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
	conn, err := ldap.DialURL(address, ldap.DialWithDialer(&net.Dialer{Timeout: a.config.ConnectTimeout}), ldap.DialWithTLSConfig(config))
	if err != nil {
		return nil, fmt.Errorf("connect to LDAP server: %w", err)
	}
	return conn, nil
}

func (a *LDAPAuthenticator) identityBlocked(key string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	state := a.identityFailures[key]
	if now.Before(state.blockedUntil) {
		return true
	}
	if !state.start.IsZero() && now.Sub(state.start) >= 15*time.Minute {
		delete(a.identityFailures, key)
	}
	return false
}

func (a *LDAPAuthenticator) recordIdentityFailure(key string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.identityFailures[key]; !exists && len(a.identityFailures) >= 10000 {
		for id, value := range a.identityFailures {
			if now.Sub(value.start) >= 15*time.Minute && !now.Before(value.blockedUntil) {
				delete(a.identityFailures, id)
			}
		}
		if len(a.identityFailures) >= 10000 {
			return
		}
	}
	state := a.identityFailures[key]
	if state.start.IsZero() || now.Sub(state.start) >= 15*time.Minute {
		state = ldapFailureWindow{start: now}
	}
	state.count++
	if state.count >= 5 {
		state.blockedUntil = now.Add(time.Minute)
	}
	a.identityFailures[key] = state
}

func (a *LDAPAuthenticator) clearIdentityFailures(key string) {
	a.mu.Lock()
	delete(a.identityFailures, key)
	a.mu.Unlock()
}

func ldapIdentityKey(username string) string {
	digest := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
	return hex.EncodeToString(digest[:])
}

func appendUniqueLDAPEntries(existing, incoming []*ldap.Entry) []*ldap.Entry {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	for _, entry := range existing {
		seen[strings.ToLower(entry.DN)] = struct{}{}
	}
	for _, entry := range incoming {
		key := strings.ToLower(entry.DN)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		existing = append(existing, entry)
	}
	return existing
}

func mergeLDAPGroups(groups, added []string) []string {
	seen := make(map[string]struct{}, len(groups)+len(added))
	result := make([]string, 0, len(groups)+len(added))
	for _, group := range append(append([]string(nil), groups...), added...) {
		if _, ok := seen[group]; ok {
			continue
		}
		seen[group] = struct{}{}
		result = append(result, group)
	}
	return result
}

func ldapReferralURIs(packet *ber.Packet) []string {
	if packet == nil || len(packet.Children) < 2 {
		return nil
	}
	protocolOp := packet.Children[1]
	if protocolOp == nil || protocolOp.TagType != ber.TypeConstructed || protocolOp.ClassType != ber.ClassApplication {
		return nil
	}
	referrals := make([]string, 0)
	for _, child := range protocolOp.Children {
		if child == nil || child.Tag != 3 || child.TagType != ber.TypeConstructed || child.ClassType != ber.ClassContext {
			continue
		}
		for _, uri := range child.Children {
			if uri == nil {
				continue
			}
			if value, ok := uri.Value.(string); ok && value != "" {
				referrals = append(referrals, value)
			}
		}
	}
	return referrals
}

func ldapHost(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func ldapHostIsLocal(address string) bool {
	host := ldapHost(address)
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			return false
		}
	}
	return true
}
