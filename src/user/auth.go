package user

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/webappsgo/tachyonci/src/database"
)

// Claims represents JWT claims
type Claims struct {
	UserID                   int    `json:"user_id"`
	Username                 string `json:"username"`
	IsAdmin                  bool   `json:"is_admin"`
	MustChangePassword       bool   `json:"must_change_password,omitempty"`
	CookieSignedWithPrevious bool   `json:"-"`
	jwt.RegisteredClaims
}

// AuthManager handles authentication and JWT tokens
type AuthManager struct {
	jwtSecret                  []byte
	previousJWTSecret          []byte
	jwtKeyMu                   sync.RWMutex
	cookieKeyMu                sync.RWMutex
	cookieSigningKey           []byte
	previousCookieSigningKey   []byte
	previousCookieSigningUntil time.Time
	sessions                   *database.Database
	maxAge                     time.Duration
	idleTimeout                time.Duration
	extendOnActivity           bool
	activityMu                 sync.Mutex
	pendingActivity            map[string]sessionActivity
}

type sessionActivity struct {
	userID     int
	lastActive int64
}

// SetJWTSigningKeys retains prior session signatures for key-rotation grace reads.
func (am *AuthManager) SetJWTSigningKeys(current, previous string) error {
	if len(current) < MinJWTSecretLength || len(previous) < MinJWTSecretLength {
		return fmt.Errorf("JWT signing keys are invalid")
	}
	am.jwtKeyMu.Lock()
	am.jwtSecret = []byte(current)
	am.previousJWTSecret = []byte(previous)
	am.jwtKeyMu.Unlock()
	return nil
}

// SetSessionDatabase enables persistent session issuance and revocation checks.
func (am *AuthManager) SetSessionDatabase(db *database.Database) { am.sessions = db }

// SetCookieSigningKey configures the persisted application key used to sign session cookies.
func (am *AuthManager) SetCookieSigningKey(key []byte) {
	am.cookieKeyMu.Lock()
	defer am.cookieKeyMu.Unlock()
	am.cookieSigningKey = append(am.cookieSigningKey[:0], key...)
}

func (am *AuthManager) cookieKeyRing() ([]byte, []byte, time.Time, error) {
	if am.sessions != nil {
		values, err := am.sessions.GetAppSecretValues(context.Background(), "cookie_signing_key", "cookie_signing_key_previous", "cookie_signing_key_previous_until")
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
		am.cookieKeyMu.Lock()
		am.cookieSigningKey = append(am.cookieSigningKey[:0], current...)
		am.previousCookieSigningKey = append(am.previousCookieSigningKey[:0], previous...)
		am.previousCookieSigningUntil = until
		am.cookieKeyMu.Unlock()
	}
	am.cookieKeyMu.RLock()
	defer am.cookieKeyMu.RUnlock()
	return append([]byte(nil), am.cookieSigningKey...), append([]byte(nil), am.previousCookieSigningKey...), am.previousCookieSigningUntil, nil
}

func (am *AuthManager) cookieKeyRingForTransaction(tx *sql.Tx) ([]byte, error) {
	if tx == nil {
		current, _, _, err := am.cookieKeyRing()
		return current, err
	}
	am.cookieKeyMu.RLock()
	defer am.cookieKeyMu.RUnlock()
	if len(am.cookieSigningKey) != 32 {
		return nil, fmt.Errorf("current cookie signing key is unavailable")
	}
	return append([]byte(nil), am.cookieSigningKey...), nil
}

func (am *AuthManager) SetSessionLifetime(maxAge, idleTimeout time.Duration, extendOnActivity bool) {
	if maxAge > 0 {
		am.maxAge = maxAge
	}
	if idleTimeout > 0 {
		am.idleTimeout = idleTimeout
	}
	am.extendOnActivity = extendOnActivity
}

func (am *AuthManager) SessionCookieMaxAge() int {
	if am.maxAge <= 0 {
		return SessionMaxAge
	}
	return int(am.maxAge.Seconds())
}

func (am *AuthManager) RemainingSessionCookieMaxAge(token string) int {
	claims, err := am.ValidateToken(token)
	if err != nil || claims.ExpiresAt == nil {
		return 0
	}
	remaining := int(time.Until(claims.ExpiresAt.Time).Seconds())
	if remaining > am.SessionCookieMaxAge() {
		remaining = am.SessionCookieMaxAge()
	}
	return remaining
}

// MinJWTSecretLength is the shortest accepted JWT signing secret, matching the
// 256-bit output of the HS256 signing method
const MinJWTSecretLength = 32

const SessionMaxAge = 7 * 24 * 60 * 60
const SessionIdleTimeout = 24 * time.Hour

// NewAuthManager creates a new auth manager from a caller-supplied JWT signing
// secret. The secret must come from configuration and be stable across
// restarts: a per-process secret invalidates every session on restart and makes
// tokens unverifiable on any other node of a cluster.
func NewAuthManager(secret string) (*AuthManager, error) {
	if secret == "" {
		return nil, fmt.Errorf("JWT signing secret is required")
	}
	if len(secret) < MinJWTSecretLength {
		return nil, fmt.Errorf("JWT signing secret must be at least %d bytes", MinJWTSecretLength)
	}

	cookieKey := sha256.Sum256([]byte(secret))
	return &AuthManager{
		jwtSecret:        []byte(secret),
		cookieSigningKey: cookieKey[:],
		maxAge:           time.Duration(SessionMaxAge) * time.Second,
		idleTimeout:      SessionIdleTimeout,
		extendOnActivity: true,
	}, nil
}

// GenerateToken generates a JWT token for a user
func (am *AuthManager) GenerateToken(user *User) (string, error) {
	return am.GenerateTokenWithMetadata(user, "", "")
}

// GenerateTokenWithMetadata issues a login token and records the request metadata used for the session.
func (am *AuthManager) GenerateTokenWithMetadata(user *User, ipAddress, userAgent string) (string, error) {
	return am.generateTokenWithMetadata(context.Background(), nil, user, ipAddress, userAgent, "local")
}

func (am *AuthManager) GenerateTokenWithMetadataSource(user *User, ipAddress, userAgent, source string) (string, error) {
	return am.generateTokenWithMetadata(context.Background(), nil, user, ipAddress, userAgent, source)
}

func (am *AuthManager) GenerateSessionTokenWithMetadata(ctx context.Context, user *User, ipAddress, userAgent, source string) (string, error) {
	if am.sessions == nil || user == nil || user.ID < 1 {
		return "", fmt.Errorf("user session database is unavailable")
	}
	if source == "" {
		source = "local"
	}
	var token string
	err := am.sessions.WriteForTable(ctx, "user_sessions", func(tx *sql.Tx) error {
		var err error
		token, err = am.generateTokenWithMetadata(ctx, tx, user, ipAddress, userAgent, source)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (am *AuthManager) GenerateLoginTokenWithMetadata(ctx context.Context, user *User, ipAddress, userAgent, source string) (string, error) {
	if am.sessions == nil || user == nil || user.ID < 1 {
		return "", fmt.Errorf("user login session database is unavailable")
	}
	if source == "" {
		source = "local"
	}
	var token string
	err := am.sessions.WriteForTable(ctx, "user_sessions", func(tx *sql.Tx) error {
		var err error
		token, err = am.generateTokenWithMetadata(ctx, tx, user, ipAddress, userAgent, source)
		if err != nil {
			return err
		}
		now := time.Now().UTC().Unix()
		if _, err := userTxExec(ctx, tx, am.sessions.GetType(), `UPDATE users SET last_login = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?`, now, user.ID); err != nil {
			return err
		}
		for _, query := range []string{
			`DELETE FROM account_locks WHERE account_kind = 'user' AND account_id = ?`,
			`DELETE FROM login_failures WHERE account_kind = 'user' AND account_id = ?`,
		} {
			if _, err := userTxExec(ctx, tx, am.sessions.GetType(), query, user.ID); err != nil {
				return err
			}
		}
		_, err = userTxExec(ctx, tx, am.sessions.GetType(), `INSERT INTO user_activity (user_id, event_type, created_at, result) VALUES (?, 'login', ?, 'success')`, user.ID, now)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (am *AuthManager) SetOIDCSessionIdentity(token, sid, subject string) error {
	if am.sessions == nil {
		return fmt.Errorf("user session database is unavailable")
	}
	hash := sha256.Sum256([]byte(token))
	ctx := context.Background()
	var changed int64
	err := am.sessions.WriteForTable(ctx, "user_sessions", func(tx *sql.Tx) error {
		query := `UPDATE user_sessions SET idp_sid = ?, idp_sub = ? WHERE token_hash = ?`
		result, err := userTxExec(ctx, tx, am.sessions.GetType(), query, nullableOIDCSessionValue(sid), nullableOIDCSessionValue(subject), fmt.Sprintf("%x", hash[:]))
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
		return fmt.Errorf("user OIDC session was not found")
	}
	return nil
}

func nullableOIDCSessionValue(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func (am *AuthManager) GenerateTokenWithMetadataTx(ctx context.Context, tx *sql.Tx, user *User, ipAddress, userAgent string) (string, error) {
	if tx == nil {
		return "", fmt.Errorf("user session transaction is required")
	}
	return am.generateTokenWithMetadata(ctx, tx, user, ipAddress, userAgent, "local")
}

func (am *AuthManager) generateTokenWithMetadata(ctx context.Context, tx *sql.Tx, user *User, ipAddress, userAgent, source string) (string, error) {
	createdAt := time.Now().UTC()
	return am.generateTokenWithExpiry(ctx, tx, user, ipAddress, userAgent, source, createdAt, createdAt.Add(am.maxAge))
}

func (am *AuthManager) generateTokenWithExpiry(ctx context.Context, tx *sql.Tx, user *User, ipAddress, userAgent, source string, createdAt, expiresAt time.Time) (string, error) {
	now := time.Now().UTC()

	sessionID, err := am.GenerateSessionID()
	if err != nil {
		return "", fmt.Errorf("generate session ID: %w", err)
	}
	claims := &Claims{
		UserID:             user.ID,
		Username:           user.Username,
		IsAdmin:            user.IsAdmin,
		MustChangePassword: user.MustChangePassword,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        sessionID,
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    "tachyonci",
			Subject:   user.Username,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	am.jwtKeyMu.RLock()
	key := append([]byte(nil), am.jwtSecret...)
	am.jwtKeyMu.RUnlock()
	jwtString, err := token.SignedString(key)
	if err != nil {
		return "", fmt.Errorf("failed to sign token: %w", err)
	}
	currentCookieKey, err := am.cookieKeyRingForTransaction(tx)
	if err != nil {
		return "", err
	}
	tokenString, err := signUserSessionCookie(jwtString, currentCookieKey)
	if err != nil {
		return "", err
	}
	if am.sessions != nil {
		nowUnix := now.Unix()
		tokenHash := sha256.Sum256([]byte(tokenString))
		query := `INSERT INTO user_sessions (id, token_hash, user_id, source, ip_address, user_agent, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
		if len(userAgent) > 512 {
			userAgent = userAgent[:512]
		}
		if host, _, err := net.SplitHostPort(ipAddress); err == nil {
			ipAddress = host
		}
		if net.ParseIP(ipAddress) == nil {
			ipAddress = ""
		}
		if len(ipAddress) > 128 {
			ipAddress = ipAddress[:128]
		}
		var err error
		if tx != nil {
			_, err = userTxExec(ctx, tx, am.sessions.GetType(), query, sessionID, fmt.Sprintf("%x", tokenHash[:]), user.ID, source, ipAddress, userAgent, createdAt.Unix(), expiresAt.Unix(), nowUnix)
		} else {
			err = am.sessions.WriteForTable(ctx, "user_sessions", func(writeTx *sql.Tx) error {
				_, txErr := userTxExec(ctx, writeTx, am.sessions.GetType(), query, sessionID, fmt.Sprintf("%x", tokenHash[:]), user.ID, source, ipAddress, userAgent, createdAt.Unix(), expiresAt.Unix(), nowUnix)
				return txErr
			})
		}
		if err != nil {
			return "", fmt.Errorf("persist user session: %w", err)
		}
	}

	return tokenString, nil
}

// ValidateToken validates a JWT token and returns claims
func (am *AuthManager) ValidateToken(tokenString string) (*Claims, error) {
	return am.validateToken(tokenString, false)
}

func (am *AuthManager) ValidateTokenForRequest(tokenString, method string) (*Claims, error) {
	return am.validateToken(tokenString, method == "GET" && am.extendOnActivity)
}

func (am *AuthManager) validateToken(tokenString string, extend bool) (*Claims, error) {
	currentCookieKey, previousCookieKey, previousUntil, keyErr := am.cookieKeyRing()
	if keyErr != nil {
		return nil, ErrInvalidToken
	}
	jwtString, signedWithPrevious, err := verifyUserSessionCookie(tokenString, currentCookieKey, previousCookieKey, previousUntil, time.Now().UTC())
	if err != nil {
		return nil, ErrInvalidToken
	}
	am.jwtKeyMu.RLock()
	currentKey := append([]byte(nil), am.jwtSecret...)
	previousKey := append([]byte(nil), am.previousJWTSecret...)
	am.jwtKeyMu.RUnlock()
	parse := func(key []byte) (*jwt.Token, error) {
		return jwt.ParseWithClaims(jwtString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
			// Verify signing method
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return key, nil
		})
	}
	token, err := parse(currentKey)
	if err != nil && len(previousKey) > 0 {
		token, err = parse(previousKey)
	}

	if err != nil {
		return nil, ErrInvalidToken
	}

	if claims, ok := token.Claims.(*Claims); ok && token.Valid {
		claims.CookieSignedWithPrevious = signedWithPrevious
		// Check expiration
		if claims.ExpiresAt.Before(time.Now()) {
			return nil, ErrTokenExpired
		}
		if am.sessions != nil {
			activeQuery, queryErr := userTxSQL(am.sessions.GetType(), `SELECT id FROM users WHERE id = ? AND account_status = 'active'`)
			if queryErr != nil {
				return nil, ErrInvalidToken
			}
			var activeUser int
			if readErr := am.sessions.Read(context.Background(), func(read database.ReadQuerier) error {
				return read.QueryRow(activeQuery, claims.UserID).Scan(&activeUser)
			}); readErr != nil {
				return nil, ErrInvalidToken
			}
			tokenHash := sha256.Sum256([]byte(tokenString))
			query, queryErr := userTxSQL(am.sessions.GetType(), `SELECT id, last_active FROM user_sessions WHERE id = ? AND token_hash = ? AND user_id = ? AND expires_at > ? AND last_active > ?`)
			if queryErr != nil {
				return nil, ErrInvalidToken
			}
			var active string
			var lastActive int64
			now := time.Now().UTC().Unix()
			if claims.ID == "" || am.sessions.Read(context.Background(), func(read database.ReadQuerier) error {
				return read.QueryRow(query, claims.ID, fmt.Sprintf("%x", tokenHash[:]), claims.UserID, now, now-int64(am.idleTimeout.Seconds())).Scan(&active, &lastActive)
			}) != nil {
				return nil, ErrInvalidToken
			}
			if !extend {
				return claims, nil
			}
			if lastActive <= now-60 {
				am.activityMu.Lock()
				if am.pendingActivity == nil {
					am.pendingActivity = make(map[string]sessionActivity)
				}
				if am.pendingActivity[claims.ID].lastActive < now {
					am.pendingActivity[claims.ID] = sessionActivity{userID: claims.UserID, lastActive: now}
				}
				am.activityMu.Unlock()
			}
		}
		return claims, nil
	}

	return nil, ErrInvalidToken
}

func (am *AuthManager) FlushSessionActivity(ctx context.Context) error {
	if am == nil || am.sessions == nil {
		return nil
	}
	var finalize func()
	if err := am.sessions.WriteForTable(ctx, "user_sessions", func(tx *sql.Tx) error {
		var err error
		finalize, err = am.FlushSessionActivityTx(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	finalize()
	return nil
}

func (am *AuthManager) FlushSessionActivityTx(ctx context.Context, tx *sql.Tx) (func(), error) {
	am.activityMu.Lock()
	pending := make(map[string]sessionActivity, len(am.pendingActivity))
	for id, activity := range am.pendingActivity {
		pending[id] = activity
	}
	am.activityMu.Unlock()
	if len(pending) == 0 {
		return func() {}, nil
	}
	for id, activity := range pending {
		if _, err := userTxExec(ctx, tx, am.sessions.GetType(), `UPDATE user_sessions SET last_active = ? WHERE id = ? AND user_id = ? AND expires_at > ? AND last_active <= ?`, activity.lastActive, id, activity.userID, activity.lastActive, activity.lastActive-60); err != nil {
			return nil, fmt.Errorf("flush user session activity: %w", err)
		}
	}
	return func() {
		am.activityMu.Lock()
		for id, activity := range pending {
			if am.pendingActivity[id] == activity {
				delete(am.pendingActivity, id)
			}
		}
		am.activityMu.Unlock()
	}, nil
}

// RotateSessionWithMetadata atomically replaces a persisted user session and
// returns the replacement token and its fixed maximum lifetime.
func (am *AuthManager) RotateSessionWithMetadata(ctx context.Context, tokenString, ipAddress, userAgent string) (string, time.Time, error) {
	claims, err := am.ValidateToken(tokenString)
	if err != nil {
		return "", time.Time{}, err
	}
	if am.sessions == nil || claims.ID == "" {
		return "", time.Time{}, ErrInvalidToken
	}
	oldTokenHash := sha256.Sum256([]byte(tokenString))
	query := `SELECT created_at, expires_at, source, idp_sid, idp_sub FROM user_sessions WHERE id = ? AND token_hash = ? AND user_id = ? AND expires_at > ? AND last_active > ?`
	if strings.EqualFold(am.sessions.GetType(), "postgres") || strings.EqualFold(am.sessions.GetType(), "postgresql") {
		query = `SELECT created_at, expires_at, source, idp_sid, idp_sub FROM user_sessions WHERE id = $1 AND token_hash = $2 AND user_id = $3 AND expires_at > $4 AND last_active > $5`
	}
	query = database.BindSQLPlaceholders(am.sessions.GetType(), query)
	now := time.Now().UTC().Unix()
	var newToken string
	var absoluteExpiresAt time.Time
	err = am.sessions.WriteForTable(ctx, "user_sessions", func(tx *sql.Tx) error {
		var createdAt, absoluteExpiry int64
		var source string
		var idpSID, idpSub sql.NullString
		if err := userTxQueryRow(ctx, tx, am.sessions.GetType(), query, claims.ID, fmt.Sprintf("%x", oldTokenHash[:]), claims.UserID, now, now-int64(am.idleTimeout.Seconds())).Scan(&createdAt, &absoluteExpiry, &source, &idpSID, &idpSub); err != nil {
			return ErrInvalidToken
		}
		absoluteExpiresAt = time.Unix(absoluteExpiry, 0).UTC()
		var err error
		newToken, err = am.generateTokenWithExpiry(ctx, tx, &User{ID: claims.UserID, Username: claims.Username, IsAdmin: claims.IsAdmin, MustChangePassword: claims.MustChangePassword}, ipAddress, userAgent, source, time.Unix(createdAt, 0).UTC(), absoluteExpiresAt)
		if err != nil {
			return err
		}
		metadataUpdate := database.BindSQLPlaceholders(am.sessions.GetType(), `UPDATE user_sessions SET idp_sid = ?, idp_sub = ? WHERE token_hash = ?`)
		newTokenHash := sha256.Sum256([]byte(newToken))
		if _, err := userTxExec(ctx, tx, am.sessions.GetType(), metadataUpdate, idpSID, idpSub, fmt.Sprintf("%x", newTokenHash[:])); err != nil {
			return err
		}
		update := `UPDATE user_sessions SET expires_at = 0 WHERE id = ? AND token_hash = ? AND user_id = ? AND expires_at > ?`
		if strings.EqualFold(am.sessions.GetType(), "postgres") || strings.EqualFold(am.sessions.GetType(), "postgresql") {
			update = `UPDATE user_sessions SET expires_at = 0 WHERE id = $1 AND token_hash = $2 AND user_id = $3 AND expires_at > $4`
		}
		update = database.BindSQLPlaceholders(am.sessions.GetType(), update)
		result, err := userTxExec(ctx, tx, am.sessions.GetType(), update, claims.ID, fmt.Sprintf("%x", oldTokenHash[:]), claims.UserID, now)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrInvalidToken
		}
		return nil
	})
	if err != nil {
		return "", time.Time{}, err
	}
	idleExpiresAt := time.Now().UTC().Add(am.idleTimeout)
	if absoluteExpiresAt.Before(idleExpiresAt) {
		idleExpiresAt = absoluteExpiresAt
	}
	return newToken, idleExpiresAt, nil
}

// GenerateSessionID generates a random session ID
func (am *AuthManager) GenerateSessionID() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func signUserSessionCookie(payload string, key []byte) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("cookie signing key must be 32 bytes")
	}
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("v1." + payload))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func verifyUserSessionCookie(value string, key, previousKey []byte, previousUntil, now time.Time) (string, bool, error) {
	if len(key) != 32 {
		return "", false, ErrInvalidToken
	}
	separator := strings.LastIndexByte(value, '.')
	if separator < 1 || separator == len(value)-1 {
		return "", false, ErrInvalidToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(value[:separator])
	if err != nil {
		return "", false, ErrInvalidToken
	}
	supplied, err := base64.RawURLEncoding.DecodeString(value[separator+1:])
	if err != nil {
		return "", false, ErrInvalidToken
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
	return "", false, ErrInvalidToken
}

func (am *AuthManager) SetPreviousCookieSigningKey(key []byte, until time.Time) {
	am.cookieKeyMu.Lock()
	defer am.cookieKeyMu.Unlock()
	am.previousCookieSigningKey = append(am.previousCookieSigningKey[:0], key...)
	am.previousCookieSigningUntil = until.UTC()
}

func (am *AuthManager) RefreshCookieSigningKeys() error {
	_, _, _, err := am.cookieKeyRing()
	return err
}

func (am *AuthManager) ResignCookie(value string) (string, error) {
	currentCookieKey, previousCookieKey, previousUntil, keyErr := am.cookieKeyRing()
	if keyErr != nil {
		return "", keyErr
	}
	payload, _, err := verifyUserSessionCookie(value, currentCookieKey, previousCookieKey, previousUntil, time.Now().UTC())
	if err != nil {
		return "", err
	}
	resigned, err := signUserSessionCookie(payload, currentCookieKey)
	if err != nil || am.sessions == nil {
		return resigned, err
	}
	claims, err := am.ValidateToken(value)
	if err != nil {
		return "", err
	}
	oldHash, newHash := sha256.Sum256([]byte(value)), sha256.Sum256([]byte(resigned))
	query := `UPDATE user_sessions SET token_hash = ? WHERE id = ? AND token_hash = ? AND user_id = ? AND expires_at > ?`
	if strings.EqualFold(am.sessions.GetType(), "postgres") || strings.EqualFold(am.sessions.GetType(), "postgresql") {
		query = `UPDATE user_sessions SET token_hash = $1 WHERE id = $2 AND token_hash = $3 AND user_id = $4 AND expires_at > $5`
	}
	query = database.BindSQLPlaceholders(am.sessions.GetType(), query)
	err = am.sessions.WriteForTable(context.Background(), "user_sessions", func(tx *sql.Tx) error {
		result, err := userTxExec(context.Background(), tx, am.sessions.GetType(), query, fmt.Sprintf("%x", newHash[:]), claims.ID, fmt.Sprintf("%x", oldHash[:]), claims.UserID, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		if count, countErr := result.RowsAffected(); countErr != nil || count != 1 {
			return ErrInvalidToken
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return resigned, nil
}
