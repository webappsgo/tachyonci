package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrInvalidToken = errors.New("administrator API token not found")

type tokenDelivery struct {
	adminID   int
	value     string
	expiresAt time.Time
}

// CreateTokenDelivery creates an opaque, short-lived handle for a one-time token reveal.
func (s *Service) CreateTokenDelivery(adminID int, value string) (string, error) {
	if adminID < 1 || !validAdminAPIToken(value) {
		return "", errors.New("invalid administrator token delivery")
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("create token delivery handle: %w", err)
	}
	handle := base64.RawURLEncoding.EncodeToString(random[:])
	now := time.Now()
	s.tokenDeliveryMu.Lock()
	defer s.tokenDeliveryMu.Unlock()
	for key, delivery := range s.tokenDeliveries {
		if !now.Before(delivery.expiresAt) {
			delete(s.tokenDeliveries, key)
		}
	}
	if len(s.tokenDeliveries) >= 1000 {
		return "", errors.New("token delivery capacity reached")
	}
	s.tokenDeliveries[handle] = tokenDelivery{adminID: adminID, value: value, expiresAt: now.Add(time.Minute)}
	return handle, nil
}

// ConsumeTokenDelivery returns a token at most once and only to its owning administrator.
func (s *Service) ConsumeTokenDelivery(adminID int, handle string) (string, bool) {
	s.tokenDeliveryMu.Lock()
	defer s.tokenDeliveryMu.Unlock()
	delivery, ok := s.tokenDeliveries[handle]
	delete(s.tokenDeliveries, handle)
	if !ok || delivery.adminID != adminID || !time.Now().Before(delivery.expiresAt) {
		return "", false
	}
	return delivery.value, true
}

func validAdminAPIToken(value string) bool {
	if !strings.HasPrefix(value, "adm_") || len(value) != 36 {
		return false
	}
	for _, char := range value[4:] {
		switch {
		case char >= '0' && char <= '9', char >= 'A' && char <= 'Z', char >= 'a' && char <= 'z':
		default:
			return false
		}
	}
	return true
}

// AuthenticateAPITokenWithScope validates a non-agent administrator bearer token
// and records its last-use time.
func (s *Service) AuthenticateAPITokenWithScope(ctx context.Context, value string) (*Account, string, error) {
	if !strings.HasPrefix(value, "adm_") || len(value) != 36 {
		return nil, "", ErrInvalidCredentials
	}
	digest := sha256.Sum256([]byte(value))
	var adminID int
	var scope string
	var expires, lastUsed sql.NullInt64
	hash := hex.EncodeToString(digest[:])
	err := adminReadRow(ctx, s.repo.db, `SELECT owner_id,scope,expires_at,last_used_at FROM tokens WHERE owner_type='admin' AND token_hash=? AND scope <> 'agent'`, []any{hash}, func(row *sql.Row) error { return row.Scan(&adminID, &scope, &expires, &lastUsed) })
	if err != nil || (expires.Valid && expires.Int64 <= time.Now().Unix()) {
		return nil, "", ErrInvalidCredentials
	}
	account, err := s.repo.GetByID(ctx, adminID)
	if err != nil || !account.Enabled {
		return nil, "", ErrInvalidCredentials
	}
	now := time.Now().UTC().Unix()
	if !lastUsed.Valid || now-lastUsed.Int64 >= 60 {
		s.tokenUseMu.Lock()
		if s.tokenUsePending == nil {
			s.tokenUsePending = make(map[string]int64)
		}
		if s.tokenUsePending[hash] < now {
			s.tokenUsePending[hash] = now
		}
		s.tokenUseMu.Unlock()
	}
	return account, scope, nil
}

func (s *Service) FlushAPITokenLastUsed(ctx context.Context) error {
	var finalize func()
	if err := s.repo.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		var err error
		finalize, err = s.FlushAPITokenLastUsedTx(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	finalize()
	return nil
}

func (s *Service) FlushAPITokenLastUsedTx(ctx context.Context, tx *sql.Tx) (func(), error) {
	s.tokenUseMu.Lock()
	pending := make(map[string]int64, len(s.tokenUsePending))
	for hash, timestamp := range s.tokenUsePending {
		pending[hash] = timestamp
	}
	s.tokenUseMu.Unlock()
	if len(pending) == 0 {
		return func() {}, nil
	}
	dialect := s.repo.db.GetType()
	for hash, timestamp := range pending {
		if _, err := adminTxExec(ctx, tx, dialect, `UPDATE tokens SET last_used_at=? WHERE owner_type='admin' AND token_hash=? AND scope <> 'agent'`, timestamp, hash); err != nil {
			return nil, fmt.Errorf("flush administrator token use times: %w", err)
		}
	}
	return func() {
		s.tokenUseMu.Lock()
		for hash, timestamp := range pending {
			if s.tokenUsePending[hash] == timestamp {
				delete(s.tokenUsePending, hash)
			}
		}
		s.tokenUseMu.Unlock()
	}, nil
}

type APIToken struct {
	ID         int64      `json:"id"`
	OwnerType  string     `json:"owner_type"`
	OwnerID    int        `json:"owner_id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"token_prefix"`
	Scope      string     `json:"scope"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	Token      string     `json:"token,omitempty"`
}

// ListAPITokens returns safe metadata for the administrator's own non-agent tokens.
func (s *Service) ListAPITokens(ctx context.Context, adminID int) ([]APIToken, error) {
	var result []APIToken
	err := adminReadRows(ctx, s.repo.db, `SELECT id,owner_type,owner_id,name,token_prefix,scope,expires_at,last_used_at,created_at FROM tokens WHERE owner_type='admin' AND owner_id=? AND scope <> 'agent' ORDER BY created_at DESC,id DESC`, []any{adminID}, func(rows *sql.Rows) error {
		for rows.Next() {
			var token APIToken
			var expires, used sql.NullInt64
			var created int64
			if err := rows.Scan(&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.Prefix, &token.Scope, &expires, &used, &created); err != nil {
				return err
			}
			token.CreatedAt = time.Unix(created, 0).UTC()
			if expires.Valid {
				value := time.Unix(expires.Int64, 0).UTC()
				token.ExpiresAt = &value
			}
			if used.Valid {
				value := time.Unix(used.Int64, 0).UTC()
				token.LastUsedAt = &value
			}
			result = append(result, token)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list administrator API tokens: %w", err)
	}
	return result, nil
}

// GetAPIToken returns safe metadata for one of the administrator's tokens.
func (s *Service) GetAPIToken(ctx context.Context, adminID int, id int64) (APIToken, error) {
	var token APIToken
	var expires, used sql.NullInt64
	var created int64
	err := adminReadRow(ctx, s.repo.db, `SELECT id,owner_type,owner_id,name,token_prefix,scope,expires_at,last_used_at,created_at FROM tokens WHERE owner_type='admin' AND owner_id=? AND id=? AND scope <> 'agent'`, []any{adminID, id}, func(row *sql.Row) error {
		return row.Scan(&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.Prefix, &token.Scope, &expires, &used, &created)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, ErrInvalidToken
	}
	if err != nil {
		return APIToken{}, err
	}
	token.CreatedAt = time.Unix(created, 0).UTC()
	if expires.Valid {
		value := time.Unix(expires.Int64, 0).UTC()
		token.ExpiresAt = &value
	}
	if used.Valid {
		value := time.Unix(used.Int64, 0).UTC()
		token.LastUsedAt = &value
	}
	return token, nil
}

// GetProfileAPIToken returns metadata for the administrator's profile token.
func (s *Service) GetProfileAPIToken(ctx context.Context, adminID int) (APIToken, error) {
	var token APIToken
	var expires, used sql.NullInt64
	var created int64
	err := adminReadRow(ctx, s.repo.db, `SELECT id,name,token_prefix,scope,expires_at,last_used_at,created_at FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile' AND scope <> 'agent' ORDER BY created_at DESC,id DESC LIMIT 1`, []any{adminID}, func(row *sql.Row) error {
		return row.Scan(&token.ID, &token.Name, &token.Prefix, &token.Scope, &expires, &used, &created)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, ErrInvalidToken
	}
	if err != nil {
		return APIToken{}, err
	}
	token.CreatedAt = time.Unix(created, 0).UTC()
	if expires.Valid {
		value := time.Unix(expires.Int64, 0).UTC()
		token.ExpiresAt = &value
	}
	if used.Valid {
		value := time.Unix(used.Int64, 0).UTC()
		token.LastUsedAt = &value
	}
	return token, nil
}

// RegenerateProfileAPIToken replaces the profile token or creates it if absent.
func (s *Service) RegenerateProfileAPIToken(ctx context.Context, adminID int) (APIToken, error) {
	current, err := s.GetProfileAPIToken(ctx, adminID)
	if errors.Is(err, ErrInvalidToken) {
		return s.CreateAPIToken(ctx, adminID, "profile", "global", nil)
	}
	if err != nil {
		return APIToken{}, err
	}
	return s.RotateAPIToken(ctx, adminID, current.ID)
}

// AdoptProfileAPIToken renames one of the administrator's active non-agent
// tokens to profile without changing its secret, scope, or expiry.
func (s *Service) AdoptProfileAPIToken(ctx context.Context, adminID int, value string) error {
	value = strings.TrimSpace(value)
	if !validAdminAPIToken(value) {
		return ErrInvalidToken
	}
	digest := sha256.Sum256([]byte(value))
	db := s.repo.db
	err := db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		query := adminTokenQuery(db.GetType(), `SELECT id,name,expires_at FROM tokens WHERE owner_type='admin' AND owner_id=? AND token_hash=? AND scope <> 'agent'`)
		if db.GetType() == "postgres" || db.GetType() == "postgresql" {
			query += ` FOR UPDATE`
		}
		var id int64
		var name string
		var expires sql.NullInt64
		if err := adminTxQueryRow(ctx, tx, db.GetType(), query, adminID, hex.EncodeToString(digest[:])).Scan(&id, &name, &expires); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalidToken
			}
			return fmt.Errorf("find administrator profile token candidate: %w", err)
		}
		if expires.Valid && expires.Int64 <= time.Now().UTC().Unix() {
			return ErrInvalidToken
		}
		if name != "profile" {
			deleteProfile := adminTokenQuery(db.GetType(), `DELETE FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile' AND id<>?`)
			if _, err := adminTxExec(ctx, tx, db.GetType(), deleteProfile, adminID, id); err != nil {
				return fmt.Errorf("replace administrator profile token: %w", err)
			}
			update := adminTokenQuery(db.GetType(), `UPDATE tokens SET name='profile' WHERE owner_type='admin' AND owner_id=? AND id=? AND token_hash=? AND scope <> 'agent'`)
			result, err := adminTxExec(ctx, tx, db.GetType(), update, adminID, id, hex.EncodeToString(digest[:]))
			if err != nil {
				return fmt.Errorf("adopt administrator profile token: %w", err)
			}
			if changed, err := result.RowsAffected(); err != nil || changed != 1 {
				return ErrInvalidToken
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("adopt administrator profile token: %w", err)
	}
	return nil
}

// CreateSetupAPIToken creates or replaces the one-time token disclosed by the
// first-run wizard. Replacing it makes a lost response safe to retry.
func (s *Service) CreateSetupAPIToken(ctx context.Context, adminID int) (APIToken, error) {
	s.setupAPITokenMu.Lock()
	defer s.setupAPITokenMu.Unlock()
	tokens, err := s.ListAPITokens(ctx, adminID)
	if err != nil {
		return APIToken{}, err
	}
	for _, token := range tokens {
		if token.Name == "default" {
			return s.RotateAPIToken(ctx, adminID, token.ID)
		}
	}
	return s.CreateAPIToken(ctx, adminID, "default", "global", nil)
}

// CreateAPIToken issues a token once and stores only its SHA-256 digest.
func (s *Service) CreateAPIToken(ctx context.Context, adminID int, name, scope string, expiresAt *time.Time) (APIToken, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 255 {
		return APIToken{}, errors.New("token name must contain 1 to 255 characters")
	}
	if scope == "" {
		scope = "global"
	}
	if scope != "global" && scope != "read-write" && scope != "read" {
		return APIToken{}, errors.New("unsupported token scope")
	}
	if expiresAt != nil {
		now := time.Now()
		if !expiresAt.After(now) {
			return APIToken{}, errors.New("token expiration must be in the future")
		}
		if expiresAt.After(now.Add(365 * 24 * time.Hour)) {
			return APIToken{}, errors.New("token expiration cannot exceed 365 days")
		}
	}
	value, err := generateAdminAPIToken()
	if err != nil {
		return APIToken{}, fmt.Errorf("generate administrator API token: %w", err)
	}
	digest := sha256.Sum256([]byte(value))
	var expires any
	if expiresAt != nil {
		expires = expiresAt.UTC().Unix()
	}
	created := time.Now().UTC()
	var id int64
	query := `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,expires_at,created_at) VALUES('admin',?,?,?,?,?,?,?)`
	if s.repo.db.GetType() == "postgres" || s.repo.db.GetType() == "postgresql" {
		err := s.repo.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
			return adminTxQueryRow(ctx, tx, s.repo.db.GetType(), query+" RETURNING id", adminID, name, hex.EncodeToString(digest[:]), value[:8], scope, expires, created.Unix()).Scan(&id)
		})
		if err != nil {
			return APIToken{}, fmt.Errorf("store administrator API token: %w", err)
		}
	} else {
		result, err := adminWriteExec(ctx, s.repo.db, "tokens", query, adminID, name, hex.EncodeToString(digest[:]), value[:8], scope, expires, created.Unix())
		if err != nil {
			return APIToken{}, fmt.Errorf("store administrator API token: %w", err)
		}
		id, err = result.LastInsertId()
		if err != nil {
			return APIToken{}, err
		}
	}
	return APIToken{ID: id, Name: name, Prefix: value[:8], Scope: scope, ExpiresAt: expiresAt, CreatedAt: created, Token: value}, nil
}

// CreateLoginAPIToken issues or rotates the administrator's single API login token.
func (s *Service) CreateLoginAPIToken(ctx context.Context, adminID int) (APIToken, error) {
	s.loginTokenMu.Lock()
	defer s.loginTokenMu.Unlock()
	query := `SELECT id FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='login' AND scope <> 'agent' ORDER BY created_at DESC,id DESC LIMIT 1`
	var id int64
	err := adminReadRow(ctx, s.repo.db, query, []any{adminID}, func(row *sql.Row) error { return row.Scan(&id) })
	if errors.Is(err, sql.ErrNoRows) {
		expires := time.Now().UTC().Add(24 * time.Hour)
		token, createErr := s.CreateAPIToken(ctx, adminID, "login", "global", &expires)
		if createErr == nil {
			return token, nil
		}
		// A second server process may have created the unique login token concurrently.
		if err := adminReadRow(ctx, s.repo.db, query, []any{adminID}, func(row *sql.Row) error { return row.Scan(&id) }); err != nil {
			return APIToken{}, createErr
		}
	} else if err != nil {
		return APIToken{}, err
	}
	value, err := generateAdminAPIToken()
	if err != nil {
		return APIToken{}, fmt.Errorf("generate administrator login token: %w", err)
	}
	digest := sha256.Sum256([]byte(value))
	created := time.Now().UTC()
	expires := created.Add(24 * time.Hour)
	result, err := adminWriteExec(ctx, s.repo.db, "tokens", `UPDATE tokens SET token_hash=?,token_prefix=?,scope='global',expires_at=?,created_at=?,last_used_at=NULL WHERE owner_type='admin' AND owner_id=? AND id=? AND name='login'`, hex.EncodeToString(digest[:]), value[:8], expires.Unix(), created.Unix(), adminID, id)
	if err != nil {
		return APIToken{}, fmt.Errorf("rotate administrator login token: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return APIToken{}, err
	}
	if rows != 1 {
		return APIToken{}, ErrInvalidToken
	}
	return APIToken{ID: id, OwnerType: "admin", OwnerID: adminID, Name: "login", Prefix: value[:8], Scope: "global", ExpiresAt: &expires, CreatedAt: created, Token: value}, nil
}

// RevokeAPIToken removes only a non-agent token owned by the administrator.
func (s *Service) RevokeAPIToken(ctx context.Context, adminID int, id int64) error {
	result, err := adminWriteExec(ctx, s.repo.db, "tokens", `DELETE FROM tokens WHERE owner_type='admin' AND owner_id=? AND id=? AND scope <> 'agent'`, adminID, id)
	if err != nil {
		return fmt.Errorf("revoke administrator API token: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrInvalidToken
	}
	return nil
}

// RotateAPIToken replaces a token's secret while preserving its name, scope, and expiry.
func (s *Service) RotateAPIToken(ctx context.Context, adminID int, id int64) (APIToken, error) {
	current, err := s.GetAPIToken(ctx, adminID, id)
	if err != nil {
		return APIToken{}, err
	}
	value, err := generateAdminAPIToken()
	if err != nil {
		return APIToken{}, fmt.Errorf("generate administrator API token: %w", err)
	}
	digest := sha256.Sum256([]byte(value))
	created := time.Now().UTC()
	result, err := adminWriteExec(ctx, s.repo.db, "tokens", `UPDATE tokens SET token_hash=?,token_prefix=?,created_at=?,last_used_at=NULL WHERE owner_type='admin' AND owner_id=? AND id=? AND scope <> 'agent'`, hex.EncodeToString(digest[:]), value[:8], created.Unix(), adminID, id)
	if err != nil {
		return APIToken{}, fmt.Errorf("rotate administrator API token: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return APIToken{}, err
	}
	if updated == 0 {
		return APIToken{}, ErrInvalidToken
	}
	current.Prefix = value[:8]
	current.Token = value
	current.LastUsedAt = nil
	current.CreatedAt = created
	return current, nil
}

func generateAdminAPIToken() (string, error) {
	return generateAPIToken("adm_")
}

func generateAPIToken(prefix string) (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	const limit = 256 - 256%len(alphabet)
	random := make([]byte, 64)
	token := make([]byte, 32)
	for written := 0; written < len(token); {
		if _, err := rand.Read(random); err != nil {
			return "", err
		}
		for _, value := range random {
			if int(value) >= limit {
				continue
			}
			token[written] = alphabet[int(value)%len(alphabet)]
			written++
			if written == len(token) {
				break
			}
		}
	}
	return prefix + string(token), nil
}

func adminTokenQuery(dialect, query string) string {
	if dialect == "postgres" || dialect == "postgresql" {
		for index := 1; strings.Contains(query, "?"); index++ {
			query = strings.Replace(query, "?", fmt.Sprintf("$%d", index), 1)
		}
	}
	return query
}
