package user

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

var ErrInvalidAPIToken = errors.New("invalid API token")

type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"token_prefix"`
	Scope      string     `json:"scope"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	Token      string     `json:"token,omitempty"`
}

type CreateAPITokenRequest struct {
	Name      string     `json:"name"`
	Scope     string     `json:"scope"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func (r CreateAPITokenRequest) Validate() error {
	if len(r.Name) < 1 || len(r.Name) > 255 {
		return fmt.Errorf("token name must be between 1 and 255 characters")
	}
	if r.Scope == "" {
		r.Scope = "global"
	}
	if r.Scope != "global" && r.Scope != "read-write" && r.Scope != "read" {
		return fmt.Errorf("unsupported token scope")
	}
	if r.ExpiresAt != nil {
		now := time.Now()
		if !r.ExpiresAt.After(now) {
			return fmt.Errorf("token expiration must be in the future")
		}
		if r.ExpiresAt.After(now.Add(365 * 24 * time.Hour)) {
			return fmt.Errorf("token expiration cannot exceed 365 days")
		}
	}
	return nil
}

type APITokenRepository struct {
	db            *database.Database
	loginTokenMu  sync.Mutex
	rotateMu      sync.Mutex
	lastUsedMu    sync.Mutex
	lastUsed      map[string]int64
	agentLastUsed map[int64]int64
}

func NewAPITokenRepository(db *database.Database) *APITokenRepository {
	return &APITokenRepository{db: db}
}

func readUserTokenRow(ctx context.Context, r *APITokenRepository, query string, args []any, dest ...any) error {
	resolved, err := userTxSQL(r.db.GetType(), query)
	if err != nil {
		return err
	}
	return r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(resolved, args...).Scan(dest...)
	})
}

func writeUserToken(ctx context.Context, r *APITokenRepository, query string, args ...any) (int64, error) {
	var affected int64
	err := r.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		result, err := userTxExec(ctx, tx, r.db.GetType(), query, args...)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		return err
	})
	return affected, err
}

func (r *APITokenRepository) List(ctx context.Context, userID int) ([]APIToken, error) {
	query := `SELECT id,name,token_prefix,scope,expires_at,last_used_at,created_at FROM tokens WHERE owner_type='user' AND owner_id=? ORDER BY created_at DESC,id DESC`
	query, err := userTxSQL(r.db.GetType(), query)
	if err != nil {
		return nil, err
	}
	var result []APIToken
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, userID)
		if err != nil {
			return fmt.Errorf("list API tokens: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var token APIToken
			var expires, used sql.NullInt64
			var created int64
			if err := rows.Scan(&token.ID, &token.Name, &token.Prefix, &token.Scope, &expires, &used, &created); err != nil {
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
	return result, err
}

func (r *APITokenRepository) Create(ctx context.Context, userID int, req CreateAPITokenRequest) (APIToken, error) {
	value, err := generateUserAPIToken()
	if err != nil {
		return APIToken{}, err
	}
	sum := sha256.Sum256([]byte(value))
	created := time.Now().UTC()
	var expires any
	if req.ExpiresAt != nil {
		expires = req.ExpiresAt.UTC().Unix()
	}
	query := `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,expires_at,created_at) VALUES('user',?,?,?,?,?,?,?)`
	token := APIToken{Name: req.Name, Prefix: value[:8], Scope: req.Scope, ExpiresAt: req.ExpiresAt, CreatedAt: created, Token: value}
	if token.Scope == "" {
		token.Scope = "global"
	}
	dialect := r.db.GetType()
	returnsID := dialect == "postgres" || dialect == "postgresql" || dialect == "mssql" || dialect == "sqlserver"
	switch dialect {
	case "postgres", "postgresql":
		query += " RETURNING id"
	case "mssql", "sqlserver":
		query = `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,expires_at,created_at) OUTPUT INSERTED.id VALUES('user',?,?,?,?,?,?,?)`
	}
	args := []any{userID, req.Name, hex.EncodeToString(sum[:]), token.Prefix, token.Scope, expires, created.Unix()}
	err = r.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		resolved, err := userTxSQL(dialect, query)
		if err != nil {
			return err
		}
		if returnsID {
			return tx.QueryRowContext(ctx, resolved, args...).Scan(&token.ID)
		}
		result, err := tx.ExecContext(ctx, resolved, args...)
		if err != nil {
			return err
		}
		token.ID, err = result.LastInsertId()
		return err
	})
	if err != nil {
		return APIToken{}, fmt.Errorf("create API token: %w", err)
	}
	return token, nil
}

func (r *APITokenRepository) CreateLogin(ctx context.Context, userID int) (APIToken, error) {
	r.loginTokenMu.Lock()
	defer r.loginTokenMu.Unlock()
	if userID < 1 {
		return APIToken{}, ErrInvalidAPIToken
	}
	query := `SELECT id FROM tokens WHERE owner_type='user' AND owner_id=? AND name='login' ORDER BY created_at DESC,id DESC LIMIT 1`
	if r.db.GetType() == "mssql" || r.db.GetType() == "sqlserver" {
		query = `SELECT TOP (1) id FROM tokens WHERE owner_type='user' AND owner_id=? AND name='login' ORDER BY created_at DESC,id DESC`
	}
	var id int64
	err := readUserTokenRow(ctx, r, query, []any{userID}, &id)
	if errors.Is(err, sql.ErrNoRows) {
		id = 0
		err = nil
	}
	if err != nil {
		return APIToken{}, err
	}
	value, err := generateUserAPIToken()
	if err != nil {
		return APIToken{}, err
	}
	digest := sha256.Sum256([]byte(value))
	created := time.Now().UTC()
	expires := created.Add(24 * time.Hour)
	token := APIToken{ID: id, Name: "login", Prefix: value[:8], Scope: "global", ExpiresAt: &expires, CreatedAt: created, Token: value}
	dialect := r.db.GetType()
	err = r.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		var statement string
		args := []any{userID, "login", hex.EncodeToString(digest[:]), token.Prefix, token.Scope, expires.Unix(), created.Unix()}
		if id == 0 {
			statement = `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,expires_at,created_at) VALUES('user',?,?,?,?,?,?,?)`
			returnsID := false
			switch dialect {
			case "postgres", "postgresql":
				statement += " RETURNING id"
				returnsID = true
			case "mssql", "sqlserver":
				statement = `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,expires_at,created_at) OUTPUT INSERTED.id VALUES('user',?,?,?,?,?,?,?)`
				returnsID = true
			}
			resolved, err := userTxSQL(dialect, statement)
			if err != nil {
				return err
			}
			if returnsID {
				if err := tx.QueryRowContext(ctx, resolved, args...).Scan(&token.ID); err != nil {
					return err
				}
			} else {
				result, err := tx.ExecContext(ctx, resolved, args...)
				if err != nil {
					return err
				}
				token.ID, err = result.LastInsertId()
				if err != nil {
					return err
				}
			}
		} else {
			statement = `UPDATE tokens SET token_hash=?,token_prefix=?,scope='global',expires_at=?,created_at=?,last_used_at=NULL WHERE owner_type='user' AND owner_id=? AND id=? AND name='login'`
			resolved, err := userTxSQL(dialect, statement)
			if err != nil {
				return err
			}
			result, err := tx.ExecContext(ctx, resolved, hex.EncodeToString(digest[:]), token.Prefix, expires.Unix(), created.Unix(), userID, id)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				return ErrInvalidAPIToken
			}
		}
		now := created.Unix()
		for _, operation := range []struct {
			statement string
			values    []any
		}{
			{`UPDATE users SET last_login=?,failed_attempts=0,locked_until=0 WHERE id=?`, []any{now, userID}},
			{`DELETE FROM account_locks WHERE account_kind='user' AND account_id=?`, []any{userID}},
			{`DELETE FROM login_failures WHERE account_kind='user' AND account_id=?`, []any{userID}},
			{`INSERT INTO user_activity (user_id,event_type,created_at,result) VALUES (?,'login',?,'success')`, []any{userID, now}},
		} {
			if _, err := userTxExec(ctx, tx, dialect, operation.statement, operation.values...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return APIToken{}, fmt.Errorf("complete user login: %w", err)
	}
	return token, nil
}

func (r *APITokenRepository) Get(ctx context.Context, userID int, id int64) (APIToken, error) {
	query := `SELECT id,name,token_prefix,scope,expires_at,last_used_at,created_at FROM tokens WHERE owner_type='user' AND owner_id=? AND id=?`
	var token APIToken
	var expires, used sql.NullInt64
	var created int64
	err := readUserTokenRow(ctx, r, query, []any{userID, id}, &token.ID, &token.Name, &token.Prefix, &token.Scope, &expires, &used, &created)
	if err == sql.ErrNoRows {
		return APIToken{}, ErrInvalidAPIToken
	}
	if err != nil {
		return APIToken{}, err
	}
	token.CreatedAt = time.Unix(created, 0).UTC()
	if expires.Valid {
		v := time.Unix(expires.Int64, 0).UTC()
		token.ExpiresAt = &v
	}
	if used.Valid {
		v := time.Unix(used.Int64, 0).UTC()
		token.LastUsedAt = &v
	}
	return token, nil
}

func (r *APITokenRepository) Rotate(ctx context.Context, userID int, id int64) (APIToken, error) {
	r.rotateMu.Lock()
	defer r.rotateMu.Unlock()
	value, err := generateUserAPIToken()
	if err != nil {
		return APIToken{}, err
	}
	digest := sha256.Sum256([]byte(value))
	query := `UPDATE tokens SET token_hash=?,token_prefix=?,last_used_at=NULL WHERE owner_type='user' AND owner_id=? AND id=?`
	rows, err := writeUserToken(ctx, r, query, hex.EncodeToString(digest[:]), value[:8], userID, id)
	if err != nil {
		return APIToken{}, fmt.Errorf("rotate user API token: %w", err)
	}
	if rows != 1 {
		return APIToken{}, ErrInvalidAPIToken
	}
	token, err := r.Get(ctx, userID, id)
	if err != nil {
		return APIToken{}, err
	}
	token.Token = value
	return token, nil
}

func (r *APITokenRepository) Revoke(ctx context.Context, userID int, id int64) error {
	query := `DELETE FROM tokens WHERE owner_type='user' AND owner_id=? AND id=?`
	count, err := writeUserToken(ctx, r, query, userID, id)
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrInvalidAPIToken
	}
	return nil
}

func (r *APITokenRepository) RevokeByValue(ctx context.Context, userID int, value string) error {
	sum := sha256.Sum256([]byte(value))
	query := `DELETE FROM tokens WHERE owner_type='user' AND owner_id=? AND token_hash=?`
	count, err := writeUserToken(ctx, r, query, userID, hex.EncodeToString(sum[:]))
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrInvalidAPIToken
	}
	return nil
}

func (r *APITokenRepository) Resolve(ctx context.Context, value string) (int, string, error) {
	sum := sha256.Sum256([]byte(value))
	hash := hex.EncodeToString(sum[:])
	query := `SELECT t.owner_id,t.scope,t.expires_at,t.last_used_at FROM tokens t WHERE t.owner_type='user' AND t.token_hash=? AND EXISTS (SELECT 1 FROM users u WHERE u.id=t.owner_id AND u.account_status='active')`
	var ownerID int
	var scope string
	var expires, lastUsed sql.NullInt64
	err := readUserTokenRow(ctx, r, query, []any{hash}, &ownerID, &scope, &expires, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", ErrInvalidAPIToken
	}
	if err != nil {
		return 0, "", err
	}
	if expires.Valid && expires.Int64 <= time.Now().Unix() {
		return 0, "", ErrInvalidAPIToken
	}
	now := time.Now().UTC().Unix()
	if !lastUsed.Valid || now-lastUsed.Int64 >= 60 {
		r.lastUsedMu.Lock()
		if r.lastUsed == nil {
			r.lastUsed = make(map[string]int64)
		}
		if r.lastUsed[hash] < now {
			r.lastUsed[hash] = now
		}
		r.lastUsedMu.Unlock()
	}
	return ownerID, scope, nil
}

func (r *APITokenRepository) FlushLastUsed(ctx context.Context) error {
	var finalize func()
	if err := r.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		var err error
		finalize, err = r.FlushLastUsedTx(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	finalize()
	return nil
}

func (r *APITokenRepository) FlushLastUsedTx(ctx context.Context, tx *sql.Tx) (func(), error) {
	r.lastUsedMu.Lock()
	pending := make(map[string]int64, len(r.lastUsed))
	agentPending := make(map[int64]int64, len(r.agentLastUsed))
	for hash, timestamp := range r.lastUsed {
		pending[hash] = timestamp
	}
	for id, timestamp := range r.agentLastUsed {
		agentPending[id] = timestamp
	}
	r.lastUsedMu.Unlock()
	if len(pending) == 0 && len(agentPending) == 0 {
		return func() {}, nil
	}
	for hash, timestamp := range pending {
		if _, err := userTxExec(ctx, tx, r.db.GetType(), `UPDATE tokens SET last_used_at=? WHERE token_hash=?`, timestamp, hash); err != nil {
			return nil, fmt.Errorf("flush API token use times: %w", err)
		}
	}
	for id, timestamp := range agentPending {
		if _, err := userTxExec(ctx, tx, r.db.GetType(), `UPDATE tokens SET last_used_at=? WHERE id=? AND scope='agent'`, timestamp, id); err != nil {
			return nil, fmt.Errorf("flush API token use times: %w", err)
		}
	}
	return func() {
		r.lastUsedMu.Lock()
		for hash, timestamp := range pending {
			if r.lastUsed[hash] == timestamp {
				delete(r.lastUsed, hash)
			}
		}
		for id, timestamp := range agentPending {
			if r.agentLastUsed[id] == timestamp {
				delete(r.agentLastUsed, id)
			}
		}
		r.lastUsedMu.Unlock()
	}, nil
}

func (r *APITokenRepository) TouchAgent(ctx context.Context, agentID string) error {
	query, err := userTxSQL(r.db.GetType(), `SELECT id,last_used_at FROM tokens WHERE agent_id=? AND scope='agent'`)
	if err != nil {
		return err
	}
	type tokenUse struct {
		id       int64
		lastUsed sql.NullInt64
	}
	var tokens []tokenUse
	if err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, agentID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var token tokenUse
			if err := rows.Scan(&token.id, &token.lastUsed); err != nil {
				return err
			}
			tokens = append(tokens, token)
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	r.lastUsedMu.Lock()
	if len(tokens) > 0 && r.agentLastUsed == nil {
		r.agentLastUsed = make(map[int64]int64)
	}
	for _, token := range tokens {
		if !token.lastUsed.Valid || now-token.lastUsed.Int64 >= 60 {
			if r.agentLastUsed[token.id] < now {
				r.agentLastUsed[token.id] = now
			}
		}
	}
	r.lastUsedMu.Unlock()
	return nil
}

func generateUserAPIToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	buf := make([]byte, 32)
	raw := make([]byte, 64)
	filled := 0
	for filled < len(buf) {
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		for _, b := range raw {
			if int(b) >= 256-(256%len(alphabet)) {
				continue
			}
			buf[filled] = alphabet[int(b)%len(alphabet)]
			filled++
			if filled == len(buf) {
				break
			}
		}
	}
	return "usr_" + string(buf), nil
}
