package admin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/database"
)

const (
	adminSessionIssuer       = "tachyonci-admin"
	legacyAdminSessionIssuer = "casci-admin"
	adminPartialIssuer       = "tachyonci-admin-partial"
	legacyAdminPartialIssuer = "casci-admin-partial"
)

const (
	AdminCookieName    = "admin_session"
	AdminSessionMaxAge = 30 * 24 * 60 * 60
)

const AdminSessionIdleTimeout = 24 * time.Hour

type contextKey struct{}
type tokenScopeContextKey struct{}

type Claims struct {
	AdminID                  int    `json:"admin_id"`
	Role                     string `json:"role"`
	MustChangePassword       bool   `json:"must_change_password,omitempty"`
	CookieSignedWithPrevious bool   `json:"-"`
	jwt.RegisteredClaims
}

type PartialClaims struct {
	AdminID  int    `json:"admin_id"`
	Username string `json:"username"`
	Source   string `json:"source,omitempty"`
	IDPSID   string `json:"idp_sid,omitempty"`
	IDPSub   string `json:"idp_sub,omitempty"`
	Purpose  string `json:"purpose"`
	jwt.RegisteredClaims
}

type SessionManager struct {
	secret                     []byte
	previousSecret             []byte
	cookieKeyMu                sync.RWMutex
	cookieSigningKey           []byte
	previousCookieSigningKey   []byte
	previousCookieSigningUntil time.Time
	db                         *database.Database
	maxAge                     time.Duration
	idleTimeout                time.Duration
	extendOnActivity           bool
	activityMu                 sync.Mutex
	pendingActivity            map[string]adminSessionActivity
}

type adminSessionActivity struct {
	adminID    int
	lastActive int64
}

// SetSessionSigningKeys activates the new key and retains old sessions during grace.
func (m *SessionManager) SetSessionSigningKeys(current, previous string) error {
	if len(current) < 32 || len(previous) < 32 {
		return fmt.Errorf("administrator session signing keys are invalid")
	}
	m.cookieKeyMu.Lock()
	m.secret = []byte(current)
	m.previousSecret = []byte(previous)
	m.cookieKeyMu.Unlock()
	return nil
}

func (m *SessionManager) sessionSigningKeys() ([]byte, []byte) {
	m.cookieKeyMu.RLock()
	defer m.cookieKeyMu.RUnlock()
	return append([]byte(nil), m.secret...), append([]byte(nil), m.previousSecret...)
}

// SetDatabase enables persistent administrator-session validation and revocation.
func (m *SessionManager) SetDatabase(db *database.Database) { m.db = db }

// SetCookieSigningKey configures the persisted application key used to sign session cookies.
func (m *SessionManager) SetCookieSigningKey(key []byte) {
	m.cookieKeyMu.Lock()
	defer m.cookieKeyMu.Unlock()
	m.cookieSigningKey = append(m.cookieSigningKey[:0], key...)
}

func (m *SessionManager) cookieKeyRing() ([]byte, []byte, time.Time, error) {
	if m.db != nil {
		values, err := m.db.GetAppSecretValues(context.Background(), "cookie_signing_key", "cookie_signing_key_previous", "cookie_signing_key_previous_until")
		if err != nil {
			return nil, nil, time.Time{}, err
		}
		current, err := base64.StdEncoding.DecodeString(values["cookie_signing_key"])
		if err != nil || len(current) != 32 {
			return nil, nil, time.Time{}, fmt.Errorf("current cookie signing key is unavailable")
		}
		var previous []byte
		var until time.Time
		if encoded := values["cookie_signing_key_previous"]; encoded != "" {
			previous, _ = base64.StdEncoding.DecodeString(encoded)
			if len(previous) != 32 {
				previous = nil
			}
			if parsed, parseErr := time.Parse(time.RFC3339Nano, values["cookie_signing_key_previous_until"]); parseErr == nil {
				until = parsed.UTC()
			} else {
				previous = nil
			}
		}
		m.cookieKeyMu.Lock()
		m.cookieSigningKey = append(m.cookieSigningKey[:0], current...)
		m.previousCookieSigningKey = append(m.previousCookieSigningKey[:0], previous...)
		m.previousCookieSigningUntil = until
		m.cookieKeyMu.Unlock()
	}
	m.cookieKeyMu.RLock()
	defer m.cookieKeyMu.RUnlock()
	return append([]byte(nil), m.cookieSigningKey...), append([]byte(nil), m.previousCookieSigningKey...), m.previousCookieSigningUntil, nil
}

func (m *SessionManager) cookieKeyRingForTransaction(tx *sql.Tx) ([]byte, error) {
	if tx == nil {
		current, _, _, err := m.cookieKeyRing()
		return current, err
	}
	m.cookieKeyMu.RLock()
	defer m.cookieKeyMu.RUnlock()
	if len(m.cookieSigningKey) != 32 {
		return nil, fmt.Errorf("current cookie signing key is unavailable")
	}
	return append([]byte(nil), m.cookieSigningKey...), nil
}

func (m *SessionManager) SetPreviousCookieSigningKey(key []byte, until time.Time) {
	m.cookieKeyMu.Lock()
	defer m.cookieKeyMu.Unlock()
	m.previousCookieSigningKey = append(m.previousCookieSigningKey[:0], key...)
	m.previousCookieSigningUntil = until.UTC()
}

func (m *SessionManager) RefreshCookieSigningKeys() error {
	_, _, _, err := m.cookieKeyRing()
	return err
}

func (m *SessionManager) SetSessionLifetime(maxAge, idleTimeout time.Duration, extendOnActivity bool) {
	if maxAge > 0 {
		m.maxAge = maxAge
	}
	if idleTimeout > 0 {
		m.idleTimeout = idleTimeout
	}
	m.extendOnActivity = extendOnActivity
}

func (m *SessionManager) SessionCookieMaxAge() int {
	if m.maxAge <= 0 {
		return AdminSessionMaxAge
	}
	return int(m.maxAge.Seconds())
}

func (m *SessionManager) RemainingSessionCookieMaxAge(token string) int {
	claims, err := m.Validate(token)
	if err != nil || claims.ExpiresAt == nil {
		return 0
	}
	remaining := int(time.Until(claims.ExpiresAt.Time).Seconds())
	if remaining > m.SessionCookieMaxAge() {
		remaining = m.SessionCookieMaxAge()
	}
	return remaining
}

func NewSessionManager(secret string) (*SessionManager, error) {
	if len(secret) < 32 {
		return nil, fmt.Errorf("administrator session secret must be at least 32 bytes")
	}
	return &SessionManager{secret: []byte(secret), cookieSigningKey: []byte(secret), maxAge: time.Duration(AdminSessionMaxAge) * time.Second, idleTimeout: AdminSessionIdleTimeout, extendOnActivity: true}, nil
}

func (m *SessionManager) Generate(account *Account) (string, error) {
	return m.GenerateWithMetadata(account, "password", "", "")
}

func (m *SessionManager) GenerateWithMetadata(account *Account, authMethod, ipAddress, userAgent string) (string, error) {
	return m.generateWithMetadata(context.Background(), nil, account, "local", authMethod, ipAddress, userAgent)
}

func (m *SessionManager) GenerateWithMetadataSource(account *Account, source, authMethod, ipAddress, userAgent string) (string, error) {
	return m.generateWithMetadata(context.Background(), nil, account, source, authMethod, ipAddress, userAgent)
}

func (m *SessionManager) SetOIDCSessionIdentity(token, sid, subject string) error {
	if m.db == nil {
		return fmt.Errorf("administrator session database is unavailable")
	}
	hash := sha256.Sum256([]byte(token))
	query := database.BindSQLPlaceholders(m.db.GetType(), `UPDATE admin_sessions SET idp_sid = ?, idp_sub = ? WHERE token_hash = ?`)
	var changed int64
	err := m.db.WriteForTable(context.Background(), "admin_sessions", func(tx *sql.Tx) error {
		result, err := adminTxExec(context.Background(), tx, m.db.GetType(), query, nullableSessionValue(sid), nullableSessionValue(subject), fmt.Sprintf("%x", hash[:]))
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("administrator OIDC session was not found")
	}
	return nil
}

func nullableSessionValue(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func (m *SessionManager) GenerateWithMetadataTx(ctx context.Context, tx *sql.Tx, account *Account, authMethod, ipAddress, userAgent string) (string, error) {
	if tx == nil {
		return "", fmt.Errorf("administrator session transaction is required")
	}
	return m.generateWithMetadata(ctx, tx, account, "local", authMethod, ipAddress, userAgent)
}

func (m *SessionManager) generateWithMetadata(ctx context.Context, tx *sql.Tx, account *Account, source, authMethod, ipAddress, userAgent string) (string, error) {
	if authMethod != "password" && authMethod != "server_token" {
		return "", fmt.Errorf("unsupported administrator session authentication method")
	}
	if len(ipAddress) > 128 {
		ipAddress = ipAddress[:128]
	}
	if len(userAgent) > 512 {
		userAgent = userAgent[:512]
	}
	now := time.Now()
	identifier := make([]byte, 32)
	if _, err := rand.Read(identifier); err != nil {
		return "", fmt.Errorf("generate administrator session ID: %w", err)
	}
	sessionID := base64.RawURLEncoding.EncodeToString(identifier)
	claims := Claims{
		AdminID:            account.ID,
		Role:               account.Role,
		MustChangePassword: account.MustChangePassword,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        sessionID,
			Issuer:    adminSessionIssuer,
			Subject:   account.Username,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(m.maxAge)),
		},
	}
	currentSecret, _ := m.sessionSigningKeys()
	jwtString, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(currentSecret)
	if err != nil {
		return "", err
	}
	currentCookieKey, err := m.cookieKeyRingForTransaction(tx)
	if err != nil {
		return "", err
	}
	token, err := signAdminSessionCookie(jwtString, currentCookieKey)
	if err != nil {
		return "", err
	}
	if m.db != nil {
		tokenHash := sha256.Sum256([]byte(token))
		expires := now.Add(m.maxAge).Unix()
		query := `INSERT INTO admin_sessions (id, token_hash, admin_id, source, auth_method, ip_address, user_agent, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		if strings.EqualFold(m.db.GetType(), "postgres") || strings.EqualFold(m.db.GetType(), "postgresql") {
			query = `INSERT INTO admin_sessions (id, token_hash, admin_id, source, auth_method, ip_address, user_agent, created_at, expires_at, last_active) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
		}
		var err error
		if tx != nil {
			_, err = adminTxExec(ctx, tx, m.db.GetType(), query, sessionID, fmt.Sprintf("%x", tokenHash[:]), account.ID, source, authMethod, ipAddress, userAgent, now.Unix(), expires, now.Unix())
		} else {
			err = m.db.WriteForTable(ctx, "admin_sessions", func(writeTx *sql.Tx) error {
				_, err := adminTxExec(ctx, writeTx, m.db.GetType(), query, sessionID, fmt.Sprintf("%x", tokenHash[:]), account.ID, source, authMethod, ipAddress, userAgent, now.Unix(), expires, now.Unix())
				return err
			})
		}
		if err != nil {
			return "", fmt.Errorf("persist administrator session: %w", err)
		}
	}
	return token, nil
}

// GeneratePartial creates a short-lived credential that can only complete an
// administrator's second authentication factor.
func (m *SessionManager) GeneratePartial(account *Account) (string, error) {
	return m.GeneratePartialWithTTL(account, 5*time.Minute)
}

func (m *SessionManager) GeneratePartialWithTTL(account *Account, ttl time.Duration) (string, error) {
	return m.GeneratePartialWithSource(account, ttl, "local")
}

func (m *SessionManager) GeneratePartialWithSource(account *Account, ttl time.Duration, source string, idp ...string) (string, error) {
	if account == nil || ttl < time.Minute || ttl > 15*time.Minute {
		return "", fmt.Errorf("partial administrator session lifetime must be between 1m and 15m")
	}
	now := time.Now()
	identifier := make([]byte, 32)
	if _, err := rand.Read(identifier); err != nil {
		return "", fmt.Errorf("generate partial administrator session identifier: %w", err)
	}
	claims := PartialClaims{
		AdminID:  account.ID,
		Username: account.Username,
		Source:   source,
		Purpose:  "totp",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    adminPartialIssuer,
			ID:        base64.RawURLEncoding.EncodeToString(identifier),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	if len(idp) > 0 {
		claims.IDPSID = idp[0]
	}
	if len(idp) > 1 {
		claims.IDPSub = idp[1]
	}
	currentSecret, _ := m.sessionSigningKeys()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(currentSecret)
}

func (m *SessionManager) ValidatePartial(tokenString string) (*PartialClaims, error) {
	currentSecret, previousSecret := m.sessionSigningKeys()
	parse := func(secret []byte) (*jwt.Token, error) {
		return jwt.ParseWithClaims(tokenString, &PartialClaims{}, func(token *jwt.Token) (any, error) {
			if token.Method != jwt.SigningMethodHS256 {
				return nil, fmt.Errorf("unexpected partial administrator token signing method")
			}
			return secret, nil
		})
	}
	token, err := parse(currentSecret)
	if err != nil && len(previousSecret) > 0 {
		token, err = parse(previousSecret)
	}
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	claims, ok := token.Claims.(*PartialClaims)
	if !ok || !token.Valid || (claims.Issuer != adminPartialIssuer && claims.Issuer != legacyAdminPartialIssuer) || claims.AdminID < 1 || claims.Username == "" || claims.Purpose != "totp" || claims.ID == "" {
		return nil, ErrInvalidCredentials
	}
	return claims, nil
}

func (m *SessionManager) Validate(tokenString string) (*Claims, error) {
	return m.validate(tokenString, false)
}

func (m *SessionManager) ValidateForRequest(tokenString, method string) (*Claims, error) {
	return m.validate(tokenString, method == http.MethodGet && m.extendOnActivity)
}

func (m *SessionManager) AuthenticationMethod(ctx context.Context, tokenString string) (string, error) {
	claims, err := m.Validate(tokenString)
	if err != nil || m.db == nil || claims.ID == "" {
		return "", ErrInvalidCredentials
	}
	tokenHash := sha256.Sum256([]byte(tokenString))
	now := time.Now().UTC().Unix()
	query, err := adminTxSQL(m.db.GetType(), `SELECT auth_method FROM admin_sessions WHERE id = ? AND token_hash = ? AND admin_id = ? AND expires_at > ? AND last_active > ?`)
	if err != nil {
		return "", ErrInvalidCredentials
	}
	var method string
	if err := m.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, claims.ID, fmt.Sprintf("%x", tokenHash[:]), claims.AdminID, now, now-int64(m.idleTimeout.Seconds())).Scan(&method)
	}); err != nil {
		return "", ErrInvalidCredentials
	}
	if method != "password" && method != "server_token" && method != "passkey" {
		return "", ErrInvalidCredentials
	}
	return method, nil
}

func (m *SessionManager) RevokeServerTokenSessions(ctx context.Context) error {
	if m.db == nil {
		return ErrInvalidCredentials
	}
	now := time.Now().UTC().Unix()
	return m.db.WriteForTable(ctx, "admin_sessions", func(tx *sql.Tx) error {
		_, err := adminTxExec(ctx, tx, m.db.GetType(), `UPDATE admin_sessions SET expires_at = 0 WHERE auth_method = ? AND expires_at > ?`, "server_token", now)
		return err
	})
}

func (m *SessionManager) validate(tokenString string, extend bool) (*Claims, error) {
	currentCookieKey, previousCookieKey, previousUntil, keyErr := m.cookieKeyRing()
	if keyErr != nil {
		return nil, ErrInvalidCredentials
	}
	jwtString, signedWithPrevious, err := verifyAdminSessionCookie(tokenString, currentCookieKey, previousCookieKey, previousUntil, time.Now().UTC())
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	currentSecret, previousSecret := m.sessionSigningKeys()
	parse := func(secret []byte) (*jwt.Token, error) {
		return jwt.ParseWithClaims(jwtString, &Claims{}, func(token *jwt.Token) (any, error) {
			if token.Method != jwt.SigningMethodHS256 {
				return nil, fmt.Errorf("unexpected administrator session signing method")
			}
			return secret, nil
		})
	}
	token, err := parse(currentSecret)
	if err != nil && len(previousSecret) > 0 {
		token, err = parse(previousSecret)
	}
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid || (claims.Issuer != adminSessionIssuer && claims.Issuer != legacyAdminSessionIssuer) || claims.AdminID < 1 || claims.Subject == "" {
		return nil, ErrInvalidCredentials
	}
	claims.CookieSignedWithPrevious = signedWithPrevious
	if m.db != nil {
		tokenHash := sha256.Sum256([]byte(tokenString))
		query, err := adminTxSQL(m.db.GetType(), `SELECT id, created_at, last_active FROM admin_sessions WHERE id = ? AND token_hash = ? AND admin_id = ? AND expires_at > ? AND last_active > ?`)
		if err != nil {
			return nil, ErrInvalidCredentials
		}
		var active string
		var sessionCreatedAt, lastActive int64
		now := time.Now().UTC().Unix()
		if claims.ID == "" || m.db.Read(context.Background(), func(read database.ReadQuerier) error {
			return read.QueryRow(query, claims.ID, fmt.Sprintf("%x", tokenHash[:]), claims.AdminID, now, now-int64(m.idleTimeout.Seconds())).Scan(&active, &sessionCreatedAt, &lastActive)
		}) != nil {
			return nil, ErrInvalidCredentials
		}
		var passwordChangedAt int64
		adminQuery, err := adminTxSQL(m.db.GetType(), `SELECT password_changed_at FROM admins WHERE id = ?`)
		if err != nil || m.db.Read(context.Background(), func(read database.ReadQuerier) error {
			return read.QueryRow(adminQuery, claims.AdminID).Scan(&passwordChangedAt)
		}) != nil || sessionCreatedAt < passwordChangedAt {
			return nil, ErrInvalidCredentials
		}
		if !extend {
			return claims, nil
		}
		if lastActive <= now-60 {
			m.activityMu.Lock()
			if m.pendingActivity == nil {
				m.pendingActivity = make(map[string]adminSessionActivity)
			}
			if m.pendingActivity[claims.ID].lastActive < now {
				m.pendingActivity[claims.ID] = adminSessionActivity{adminID: claims.AdminID, lastActive: now}
			}
			m.activityMu.Unlock()
		}
	}
	return claims, nil
}

func (m *SessionManager) FlushSessionActivity(ctx context.Context) error {
	if m == nil || m.db == nil {
		return nil
	}
	var finalize func()
	if err := m.db.WriteForTable(ctx, "admin_sessions", func(tx *sql.Tx) error {
		var err error
		finalize, err = m.FlushSessionActivityTx(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	finalize()
	return nil
}

func (m *SessionManager) FlushSessionActivityTx(ctx context.Context, tx *sql.Tx) (func(), error) {
	m.activityMu.Lock()
	pending := make(map[string]adminSessionActivity, len(m.pendingActivity))
	for id, activity := range m.pendingActivity {
		pending[id] = activity
	}
	m.activityMu.Unlock()
	if len(pending) == 0 {
		return func() {}, nil
	}
	for id, activity := range pending {
		if _, err := adminTxExec(ctx, tx, m.db.GetType(), `UPDATE admin_sessions SET last_active=? WHERE id=? AND admin_id=? AND expires_at>? AND last_active<=?`, activity.lastActive, id, activity.adminID, activity.lastActive, activity.lastActive-60); err != nil {
			return nil, fmt.Errorf("flush administrator session activity: %w", err)
		}
	}
	return func() {
		m.activityMu.Lock()
		for id, activity := range pending {
			if m.pendingActivity[id] == activity {
				delete(m.pendingActivity, id)
			}
		}
		m.activityMu.Unlock()
	}, nil
}

// Rotate atomically replaces a persisted administrator session.
func (m *SessionManager) Rotate(ctx context.Context, tokenString, ipAddress, userAgent string) (string, time.Time, error) {
	claims, err := m.Validate(tokenString)
	if err != nil || m.db == nil || claims.ID == "" {
		return "", time.Time{}, ErrInvalidCredentials
	}
	now := time.Now().UTC()
	var token string
	var expiresAt time.Time
	err = m.db.WriteForTable(ctx, "admin_sessions", func(tx *sql.Tx) error {
		oldTokenHash := sha256.Sum256([]byte(tokenString))
		query := database.BindSQLPlaceholders(m.db.GetType(), `SELECT auth_method, created_at, expires_at, source, idp_sid, idp_sub FROM admin_sessions WHERE id = ? AND token_hash = ? AND admin_id = ? AND expires_at > ? AND last_active > ?`)
		var authMethod string
		var createdAt, absoluteExpiry int64
		var source string
		var idpSID, idpSub sql.NullString
		if err := adminTxQueryRow(ctx, tx, m.db.GetType(), query, claims.ID, fmt.Sprintf("%x", oldTokenHash[:]), claims.AdminID, now.Unix(), now.Add(-m.idleTimeout).Unix()).Scan(&authMethod, &createdAt, &absoluteExpiry, &source, &idpSID, &idpSub); err != nil {
			return ErrInvalidCredentials
		}
		expiresAt = time.Unix(absoluteExpiry, 0).UTC()
		identifier := make([]byte, 32)
		if _, err := rand.Read(identifier); err != nil {
			return err
		}
		newClaims := Claims{AdminID: claims.AdminID, Role: claims.Role, MustChangePassword: claims.MustChangePassword, RegisteredClaims: jwt.RegisteredClaims{ID: base64.RawURLEncoding.EncodeToString(identifier), Issuer: adminSessionIssuer, Subject: claims.Subject, IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(expiresAt)}}
		currentSecret, _ := m.sessionSigningKeys()
		jwtString, err := jwt.NewWithClaims(jwt.SigningMethodHS256, newClaims).SignedString(currentSecret)
		if err != nil {
			return err
		}
		currentCookieKey, err := m.cookieKeyRingForTransaction(tx)
		if err != nil {
			return err
		}
		token, err = signAdminSessionCookie(jwtString, currentCookieKey)
		if err != nil {
			return err
		}
		newTokenHash := sha256.Sum256([]byte(token))
		if len(ipAddress) > 128 {
			ipAddress = ipAddress[:128]
		}
		if len(userAgent) > 512 {
			userAgent = userAgent[:512]
		}
		insert := database.BindSQLPlaceholders(m.db.GetType(), `INSERT INTO admin_sessions (id, token_hash, admin_id, source, auth_method, ip_address, user_agent, created_at, expires_at, last_active, idp_sid, idp_sub) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if _, err := adminTxExec(ctx, tx, m.db.GetType(), insert, newClaims.ID, fmt.Sprintf("%x", newTokenHash[:]), claims.AdminID, source, authMethod, ipAddress, userAgent, createdAt, expiresAt.Unix(), now.Unix(), idpSID, idpSub); err != nil {
			return err
		}
		update := database.BindSQLPlaceholders(m.db.GetType(), `UPDATE admin_sessions SET expires_at = 0 WHERE id = ? AND token_hash = ? AND admin_id = ? AND expires_at > ?`)
		result, err := adminTxExec(ctx, tx, m.db.GetType(), update, claims.ID, fmt.Sprintf("%x", oldTokenHash[:]), claims.AdminID, now.Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrInvalidCredentials
		}
		return nil
	})
	if err != nil {
		return "", time.Time{}, err
	}
	idleExpiresAt := now.Add(m.idleTimeout)
	if expiresAt.Before(idleExpiresAt) {
		idleExpiresAt = expiresAt
	}
	return token, idleExpiresAt, nil
}

func signAdminSessionCookie(payload string, key []byte) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("cookie signing key must be 32 bytes")
	}
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("v1." + payload))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func verifyAdminSessionCookie(value string, key, previousKey []byte, previousUntil, now time.Time) (string, bool, error) {
	if len(key) != 32 {
		return "", false, ErrInvalidCredentials
	}
	separator := strings.LastIndexByte(value, '.')
	if separator < 1 || separator == len(value)-1 {
		return "", false, ErrInvalidCredentials
	}
	payload, err := base64.RawURLEncoding.DecodeString(value[:separator])
	if err != nil {
		return "", false, ErrInvalidCredentials
	}
	supplied, err := base64.RawURLEncoding.DecodeString(value[separator+1:])
	if err != nil {
		return "", false, ErrInvalidCredentials
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("v1." + string(payload)))
	if subtle.ConstantTimeCompare(supplied, mac.Sum(nil)) == 1 {
		return string(payload), false, nil
	}
	if len(previousKey) == 32 && now.Before(previousUntil) {
		mac = hmac.New(sha256.New, previousKey)
		_, _ = mac.Write([]byte("v1." + string(payload)))
		if subtle.ConstantTimeCompare(supplied, mac.Sum(nil)) == 1 {
			return string(payload), true, nil
		}
	}
	return "", false, ErrInvalidCredentials
}

func (m *SessionManager) ResignCookie(value string) (string, error) {
	currentCookieKey, previousCookieKey, previousUntil, keyErr := m.cookieKeyRing()
	if keyErr != nil {
		return "", keyErr
	}
	payload, _, err := verifyAdminSessionCookie(value, currentCookieKey, previousCookieKey, previousUntil, time.Now().UTC())
	if err != nil {
		return "", err
	}
	resigned, err := signAdminSessionCookie(payload, currentCookieKey)
	if err != nil || m.db == nil {
		return resigned, err
	}
	claims, err := m.Validate(value)
	if err != nil {
		return "", err
	}
	oldHash, newHash := sha256.Sum256([]byte(value)), sha256.Sum256([]byte(resigned))
	err = m.db.WriteForTable(context.Background(), "admin_sessions", func(tx *sql.Tx) error {
		query := database.BindSQLPlaceholders(m.db.GetType(), `UPDATE admin_sessions SET token_hash = ? WHERE id = ? AND token_hash = ? AND admin_id = ? AND expires_at > ?`)
		result, err := adminTxExec(context.Background(), tx, m.db.GetType(), query, fmt.Sprintf("%x", newHash[:]), claims.ID, fmt.Sprintf("%x", oldHash[:]), claims.AdminID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		if count, countErr := result.RowsAffected(); countErr != nil || count != 1 {
			return ErrInvalidCredentials
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return resigned, nil
}

type Middleware struct {
	service           *Service
	sessions          *SessionManager
	db                *database.Database
	operatorTokenHash [32]byte
	operatorTokenMu   sync.RWMutex
	mfaRequirementMu  sync.RWMutex
	mfaRequirement    func(context.Context, *Account) (required bool, enrolled bool, err error)
}

func NewMiddleware(service *Service, sessions *SessionManager) *Middleware {
	return &Middleware{service: service, sessions: sessions}
}

// SetDatabase enables shared cluster API key authentication.
func (m *Middleware) SetDatabase(db *database.Database) { m.db = db }

func (m *Middleware) SetMFARequirement(check func(context.Context, *Account) (required bool, enrolled bool, err error)) {
	m.mfaRequirementMu.Lock()
	m.mfaRequirement = check
	m.mfaRequirementMu.Unlock()
}

func (m *Middleware) SetOperatorTokenHash(hash [32]byte) {
	m.operatorTokenMu.Lock()
	m.operatorTokenHash = hash
	m.operatorTokenMu.Unlock()
}

func (m *Middleware) Resolve(ctx context.Context, token string) (*Account, error) {
	if strings.HasPrefix(token, "adm_") {
		account, err := m.service.AuthenticateAPIToken(ctx, token)
		if err != nil || m.recoveryBlocks(account) {
			return nil, ErrInvalidCredentials
		}
		return account, nil
	}
	claims, err := m.sessions.Validate(token)
	if err != nil {
		return nil, err
	}
	account, err := m.service.GetByID(ctx, claims.AdminID)
	if err != nil || !account.Enabled || account.Username != claims.Subject || account.Role != claims.Role || m.recoveryBlocks(account) {
		return nil, ErrInvalidCredentials
	}
	account.MustChangePassword = claims.MustChangePassword
	return account, nil
}

func (m *Middleware) AccountFromRequest(r *http.Request) (*Account, error) {
	account, _, err := m.AccountAndScopeFromRequest(r)
	return account, err
}

func (m *Middleware) AccountAndScopeFromRequest(r *http.Request) (*Account, string, error) {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return nil, "", ErrInvalidCredentials
	}
	token := fields[1]
	if !strings.HasPrefix(token, "adm_") {
		return m.authenticateClusterAPIKey(r, token)
	}
	m.operatorTokenMu.RLock()
	operatorHash := m.operatorTokenHash
	m.operatorTokenMu.RUnlock()
	if operatorHash != ([32]byte{}) {
		suppliedHash := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(suppliedHash[:], operatorHash[:]) == 1 {
			return &Account{ID: -1, Username: "operator", Role: "admin", Enabled: true}, "full", nil
		}
	}
	if m.service != nil {
		account, scope, err := m.service.AuthenticateAPITokenWithScope(r.Context(), token)
		if err == nil {
			if m.recoveryBlocks(account) {
				return nil, "", ErrInvalidCredentials
			}
			return account, scope, nil
		}
	}
	return m.authenticateClusterAPIKey(r, token)
}

func (m *Middleware) recoveryBlocks(account *Account) bool {
	return account != nil && account.Role == "superadmin" && m.service != nil && m.service.PrimaryRecoveryPending()
}

func (m *Middleware) authenticateClusterAPIKey(r *http.Request, token string) (*Account, string, error) {
	if m.db == nil || len(token) < 64 || len(token) > 512 {
		return nil, "", ErrInvalidCredentials
	}
	for _, character := range token {
		if character < '!' || character > '~' {
			return nil, "", ErrInvalidCredentials
		}
	}
	stored, found, err := m.db.GetClusterState(r.Context(), "cluster.api_key_hash")
	if err != nil || !found {
		return nil, "", ErrInvalidCredentials
	}
	suppliedHash := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare([]byte(stored), []byte(fmt.Sprintf("%x", suppliedHash[:]))) != 1 {
		return nil, "", ErrInvalidCredentials
	}
	return &Account{ID: -2, Username: "cluster_api_key", Role: "admin", Enabled: true}, "full", nil
}

func (m *Middleware) SessionFromRequest(r *http.Request) (*Account, error) {
	return m.sessionFromRequest(r, false)
}

// SessionFromRequestReadOnly validates a normal administrator session without
// extending its activity timestamp. It is for read-only maintenance pages.
func (m *Middleware) SessionFromRequestReadOnly(r *http.Request) (*Account, error) {
	return m.sessionFromRequest(r, true)
}

func (m *Middleware) sessionFromRequest(r *http.Request, readOnly bool) (*Account, error) {
	cookie, err := r.Cookie(AdminCookieName)
	if err != nil || cookie.Value == "" {
		return nil, ErrInvalidCredentials
	}
	var claims *Claims
	if readOnly {
		claims, err = m.sessions.Validate(cookie.Value)
	} else {
		claims, err = m.sessions.ValidateForRequest(cookie.Value, r.Method)
	}
	if err != nil {
		return nil, err
	}
	account, err := m.service.GetByID(r.Context(), claims.AdminID)
	if err != nil || !account.Enabled || account.Username != claims.Subject || account.Role != claims.Role || m.recoveryBlocks(account) {
		return nil, ErrInvalidCredentials
	}
	return account, nil
}

func (m *Middleware) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		account, scope, err := m.AccountAndScopeFromRequest(r)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
			return
		}
		readOnly := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		writeLimited := r.Method == http.MethodDelete || strings.Contains(r.URL.Path, "/server/")
		if (scope == "read" && readOnly) || (scope == "read-write" && writeLimited) {
			apiresponse.ErrorForStatus(w, http.StatusForbidden, "permission denied")
			return
		}
		m.mfaRequirementMu.RLock()
		checkMFA := m.mfaRequirement
		m.mfaRequirementMu.RUnlock()
		if checkMFA != nil && account.ID > 0 && !isAdminMFAEnrollmentRoute(r.URL.Path, account.Username) {
			required, enrolled, checkErr := checkMFA(r.Context(), account)
			if checkErr != nil {
				apiresponse.ErrorWithStatus(w, http.StatusServiceUnavailable, "MFA_STATUS_FAILED", "administrator factor status is unavailable")
				return
			}
			if required && !enrolled {
				securityURL := adminMFAEnrollmentURL(r.URL.Path, account.Username)
				apiresponse.ErrorWithStatusDetails(w, http.StatusForbidden, "MFA_ENROLLMENT_REQUIRED", "an allowed second factor is required; enroll one at "+securityURL, map[string]string{"security_url": securityURL})
				return
			}
		}
		ctx := context.WithValue(r.Context(), contextKey{}, account)
		ctx = context.WithValue(ctx, tokenScopeContextKey{}, scope)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isAdminMFAEnrollmentRoute(path, username string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for index := 0; index+3 < len(parts); index++ {
		if parts[index] == "server" && parts[index+2] == username && parts[index+3] == "profile" && index+4 < len(parts) && parts[index+4] == "security" {
			return true
		}
	}
	return false
}

func adminMFAEnrollmentURL(path, username string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for index := 0; index+1 < len(parts); index++ {
		if parts[index] == "server" {
			return "/" + strings.Join(parts[:index+2], "/") + "/" + username + "/profile/security"
		}
	}
	return "/server/administration/" + username + "/profile/security"
}

func TokenScopeFromContext(ctx context.Context) string {
	scope, _ := ctx.Value(tokenScopeContextKey{}).(string)
	return scope
}

func FromContext(ctx context.Context) *Account {
	account, _ := ctx.Value(contextKey{}).(*Account)
	return account
}

func WithContext(ctx context.Context, account *Account) context.Context {
	return context.WithValue(ctx, contextKey{}, account)
}
