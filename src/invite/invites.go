// Package invites provides hashed, expiring invitation tokens for users and
// server administrators.
package invite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

type Kind string

const (
	User       Kind = "user"
	Server     Kind = "server_admin"
	defaultTTL      = 7 * 24 * time.Hour
)

var (
	ErrInvalidInvite = errors.New("invite is invalid, expired, exhausted, or revoked")
	ErrNotFound      = errors.New("invite not found")
)

type Invite struct {
	ID        int64      `json:"id"`
	Kind      Kind       `json:"kind"`
	Role      string     `json:"role"`
	Username  string     `json:"username,omitempty"`
	Email     string     `json:"email,omitempty"`
	MaxUses   int        `json:"max_uses"`
	UseCount  int        `json:"use_count"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedBy int        `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	Revoked   bool       `json:"revoked"`
	Status    string     `json:"status"`
}

type CreateRequest struct {
	Kind      Kind
	Role      string
	Username  string
	Email     string
	MaxUses   int
	ExpiresAt time.Time
	CreatedBy int
}

type Issued struct {
	Invite Invite `json:"invite"`
	Code   string `json:"code"`
}

type tokenDelivery struct {
	creatorID int
	value     string
	expiresAt time.Time
}

type Service struct {
	db         *database.Database
	deliveryMu sync.Mutex
	deliveries map[string]tokenDelivery
}

func New(ctx context.Context, db *database.Database) (*Service, error) {
	if db == nil {
		return nil, errors.New("database is required")
	}
	s := &Service{db: db, deliveries: make(map[string]tokenDelivery)}
	if err := s.ensureSchema(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) ensureSchema(ctx context.Context) error {
	id := "INTEGER PRIMARY KEY AUTOINCREMENT"
	if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
		id = "BIGSERIAL PRIMARY KEY"
	}
	if s.db.GetType() == "mysql" || s.db.GetType() == "mariadb" {
		id = "BIGINT AUTO_INCREMENT PRIMARY KEY"
	}
	if s.db.GetType() == "mssql" || s.db.GetType() == "sqlserver" {
		id = "INT IDENTITY(1,1) PRIMARY KEY"
	}
	statement := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS invites (
		id %s,
		code_hash VARCHAR(64) NOT NULL UNIQUE,
		kind VARCHAR(16) NOT NULL,
		role VARCHAR(64) NOT NULL,
		username VARCHAR(255) NULL,
		email VARCHAR(255) NULL,
		max_uses INTEGER NOT NULL DEFAULT 1,
		use_count INTEGER NOT NULL DEFAULT 0,
		status VARCHAR(16) NOT NULL DEFAULT 'active',
		expires_at BIGINT NULL,
		created_by BIGINT NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL,
		revoked_at BIGINT
	)`, id)
	if err := s.execWrite(ctx, statement); err != nil {
		return fmt.Errorf("create invite storage: %w", err)
	}
	if err := s.upgradeSchema(ctx); err != nil {
		return fmt.Errorf("upgrade invite storage: %w", err)
	}
	if err := s.execWrite(ctx, `CREATE INDEX IF NOT EXISTS idx_invites_expiration ON invites(expires_at)`); err != nil {
		// MySQL does not support IF NOT EXISTS for index creation on all versions.
		if s.db.GetType() != "mysql" && s.db.GetType() != "mariadb" {
			return fmt.Errorf("index invite expiration: %w", err)
		}
	}
	return nil
}

// Create stores only a SHA-256 digest of the random invite code. User invites
// are always bound to a username and can only be used once; server invites may
// be configured for multiple uses, with zero meaning unlimited.
func (s *Service) Create(ctx context.Context, request CreateRequest) (*Issued, error) {
	request.Kind = Kind(strings.TrimSpace(string(request.Kind)))
	request.Role = strings.TrimSpace(request.Role)
	request.Username = strings.TrimSpace(request.Username)
	request.Email = strings.TrimSpace(request.Email)
	if request.Kind != User && request.Kind != Server {
		return nil, errors.New("invite kind must be user or server_admin")
	}
	if request.Role == "" || len(request.Role) > 64 {
		return nil, errors.New("invite role is required")
	}
	if request.MaxUses < 0 {
		return nil, errors.New("invite max uses cannot be negative")
	}
	if request.Kind == Server && request.MaxUses > 100 {
		return nil, errors.New("server invite max uses cannot exceed 100")
	}
	if request.Kind == User {
		if request.Username == "" || len(request.Username) > 255 {
			return nil, errors.New("user invites require a username")
		}
		request.MaxUses = 1
	} else if request.Username != "" {
		return nil, errors.New("server invites cannot bind a regular-user username")
	}
	now := time.Now().UTC()
	if request.ExpiresAt.IsZero() {
		if request.Kind == User {
			request.ExpiresAt = now.Add(defaultTTL)
		}
	} else if !request.ExpiresAt.After(now) {
		return nil, errors.New("invite expiry must be in the future")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate invite code: %w", err)
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(code))
	query := `INSERT INTO invites (code_hash,kind,role,username,email,max_uses,use_count,status,expires_at,created_by,created_at) VALUES (?,?,?,?,?,?,0,'active',?,?,?)`
	if isPostgres(s.db) {
		query = `INSERT INTO invites (code_hash,kind,role,username,email,max_uses,use_count,status,expires_at,created_by,created_at) VALUES ($1,$2,$3,$4,$5,$6,0,'active',$7,$8,$9) RETURNING id`
	}
	var expiresAt *time.Time
	if !request.ExpiresAt.IsZero() {
		value := request.ExpiresAt.UTC()
		expiresAt = &value
	}
	invite := Invite{Kind: request.Kind, Role: request.Role, Username: request.Username, Email: request.Email, MaxUses: request.MaxUses, ExpiresAt: expiresAt, CreatedBy: request.CreatedBy, CreatedAt: now, Status: "active"}
	var storedExpiry any
	if invite.ExpiresAt != nil {
		storedExpiry = invite.ExpiresAt.Unix()
	}
	var storedUsername any = invite.Username
	if invite.Kind == Server {
		storedUsername = nil
	}
	query, err := s.resolveQuery(query)
	if err != nil {
		return nil, err
	}
	err = s.db.WriteForTable(ctx, "invites", func(tx *sql.Tx) error {
		if isPostgres(s.db) {
			return tx.QueryRowContext(ctx, query, hex.EncodeToString(digest[:]), invite.Kind, invite.Role, storedUsername, invite.Email, invite.MaxUses, storedExpiry, invite.CreatedBy, invite.CreatedAt.Unix()).Scan(&invite.ID)
		}
		result, err := tx.ExecContext(ctx, query, hex.EncodeToString(digest[:]), invite.Kind, invite.Role, storedUsername, invite.Email, invite.MaxUses, storedExpiry, invite.CreatedBy, invite.CreatedAt.Unix())
		if err != nil {
			return err
		}
		invite.ID, err = result.LastInsertId()
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store invite: %w", err)
	}
	return &Issued{Invite: invite, Code: code}, nil
}

func (s *Service) expirePending(ctx context.Context) error {
	query := `UPDATE invites SET status='expired' WHERE status='active' AND expires_at IS NOT NULL AND expires_at<=?`
	if isPostgres(s.db) {
		query = `UPDATE invites SET status='expired' WHERE status='active' AND expires_at IS NOT NULL AND expires_at<=$1`
	}
	if err := s.execWrite(ctx, query, time.Now().UTC().Unix()); err != nil {
		return fmt.Errorf("expire pending invites: %w", err)
	}
	return nil
}

// Validate checks an invite without consuming it. The code is never returned
// from this method or stored in plaintext.
func (s *Service) Validate(ctx context.Context, kind Kind, code string) (*Invite, error) {
	if !validCode(code) {
		return nil, ErrInvalidInvite
	}
	if err := s.expirePending(ctx); err != nil {
		return nil, err
	}
	var invite *Invite
	err := s.db.Read(ctx, func(read database.ReadQuerier) error {
		query, err := s.resolveQuery(`SELECT code_hash, id, kind, role, username, email, max_uses, use_count, status, expires_at, created_by, created_at, revoked_at FROM invites`)
		if err != nil {
			return err
		}
		rows, err := read.Query(query)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		invite, err = findInvite(rows, kind, code)
		return err
	})
	return invite, err
}

func (s *Service) validateTx(ctx context.Context, tx *sql.Tx, kind Kind, code string) (*Invite, error) {
	if !validCode(code) {
		return nil, ErrInvalidInvite
	}
	query, err := s.resolveQuery(`SELECT code_hash, id, kind, role, username, email, max_uses, use_count, status, expires_at, created_by, created_at, revoked_at FROM invites`)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return findInvite(rows, kind, code)
}

func findInvite(rows *sql.Rows, kind Kind, code string) (*Invite, error) {
	digest := inviteDigest(code)
	for rows.Next() {
		var candidate string
		var value Invite
		var expires sql.NullInt64
		var revoked sql.NullInt64
		var username, email sql.NullString
		var created int64
		if err := rows.Scan(&candidate, &value.ID, &value.Kind, &value.Role, &username, &email, &value.MaxUses, &value.UseCount, &value.Status, &expires, &value.CreatedBy, &created, &revoked); err != nil {
			return nil, err
		}
		if username.Valid {
			value.Username = username.String
		}
		if email.Valid {
			value.Email = email.String
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(digest)) != 1 {
			continue
		}
		if expires.Valid {
			expiresAt := time.Unix(expires.Int64, 0).UTC()
			value.ExpiresAt = &expiresAt
		}
		value.CreatedAt = time.Unix(created, 0).UTC()
		value.Revoked = revoked.Valid || value.Status == "revoked"
		if value.Kind != kind || !usable(value, time.Now().UTC()) {
			return nil, ErrInvalidInvite
		}
		return &value, nil
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return nil, ErrInvalidInvite
}

// Redeem atomically consumes one use and returns the invitation metadata. The
// caller should validate account fields before calling this method.
func (s *Service) Redeem(ctx context.Context, kind Kind, code string) (*Invite, error) {
	var invite *Invite
	err := s.db.WriteForTable(ctx, "invites", func(tx *sql.Tx) error {
		var err error
		invite, err = s.RedeemTx(ctx, tx, kind, code)
		return err
	})
	if err != nil {
		return nil, err
	}
	return invite, nil
}

func (s *Service) RedeemTx(ctx context.Context, tx *sql.Tx, kind Kind, code string) (*Invite, error) {
	if tx == nil {
		return nil, errors.New("invite redemption transaction is required")
	}
	invite, err := s.validateTx(ctx, tx, kind, code)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Unix()
	query := `UPDATE invites SET use_count=use_count+1, status=CASE WHEN max_uses>0 AND use_count+1>=max_uses THEN 'used' ELSE 'active' END WHERE id=? AND kind=? AND status='active' AND (expires_at IS NULL OR expires_at>?) AND (max_uses=0 OR use_count<max_uses)`
	query, err = s.resolveQuery(query)
	if err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(ctx, query, invite.ID, kind, now)
	if err != nil {
		return nil, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return nil, ErrInvalidInvite
	}
	invite.UseCount++
	if invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses {
		invite.Status = "used"
	}
	return invite, nil
}

func (s *Service) Get(ctx context.Context, id int64) (*Invite, error) {
	if err := s.expirePending(ctx); err != nil {
		return nil, err
	}
	query, err := s.resolveQuery(`SELECT id, kind, role, username, email, max_uses, use_count, status, expires_at, created_by, created_at, revoked_at FROM invites WHERE id=?`)
	if err != nil {
		return nil, err
	}
	var invite *Invite
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		var readErr error
		invite, readErr = scanInvite(read.QueryRow(query, id))
		return readErr
	})
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return invite, err
}

func (s *Service) List(ctx context.Context, kind Kind) ([]Invite, error) {
	if err := s.expirePending(ctx); err != nil {
		return nil, err
	}
	query, err := s.resolveQuery(`SELECT id, kind, role, username, email, max_uses, use_count, status, expires_at, created_by, created_at, revoked_at FROM invites WHERE kind=? ORDER BY created_at DESC,id DESC`)
	if err != nil {
		return nil, err
	}
	var result []Invite
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, kind)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			invite, err := scanInvite(rows)
			if err != nil {
				return err
			}
			result = append(result, *invite)
		}
		return rows.Err()
	})
	return result, err
}

// ListCreatedBy returns invitations of one kind owned by the given creator.
func (s *Service) ListCreatedBy(ctx context.Context, kind Kind, creatorID int) ([]Invite, error) {
	if err := s.expirePending(ctx); err != nil {
		return nil, err
	}
	query, err := s.resolveQuery(`SELECT id, kind, role, username, email, max_uses, use_count, status, expires_at, created_by, created_at, revoked_at FROM invites WHERE kind=? AND created_by=? ORDER BY created_at DESC,id DESC`)
	if err != nil {
		return nil, err
	}
	var result []Invite
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, kind, creatorID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			invite, err := scanInvite(rows)
			if err != nil {
				return err
			}
			result = append(result, *invite)
		}
		return rows.Err()
	})
	return result, err
}

func (s *Service) Revoke(ctx context.Context, id int64) error {
	query, err := s.resolveQuery(`UPDATE invites SET revoked_at=?, status='revoked' WHERE id=? AND status <> 'revoked'`)
	if err != nil {
		return err
	}
	return s.revoke(ctx, query, []any{time.Now().UTC().Unix(), id}, `SELECT 1 FROM invites WHERE id=? AND status='revoked'`, []any{id}, false)
}

// RevokeKind revokes an invitation only when it has the requested kind.
func (s *Service) RevokeKind(ctx context.Context, kind Kind, id int64) error {
	query, err := s.resolveQuery(`UPDATE invites SET revoked_at=COALESCE(revoked_at, ?), status='revoked' WHERE id=? AND kind=? AND status <> 'revoked'`)
	if err != nil {
		return err
	}
	return s.revoke(ctx, query, []any{time.Now().UTC().Unix(), id, kind}, `SELECT 1 FROM invites WHERE id=? AND kind=? AND status='revoked'`, []any{id, kind}, true)
}

// RevokeCreatedBy revokes an invitation only when its kind and creator match.
func (s *Service) RevokeCreatedBy(ctx context.Context, kind Kind, id int64, creatorID int) error {
	query, err := s.resolveQuery(`UPDATE invites SET revoked_at=COALESCE(revoked_at, ?), status='revoked' WHERE id=? AND kind=? AND created_by=? AND status <> 'revoked'`)
	if err != nil {
		return err
	}
	return s.revoke(ctx, query, []any{time.Now().UTC().Unix(), id, kind, creatorID}, `SELECT 1 FROM invites WHERE id=? AND kind=? AND created_by=? AND status='revoked'`, []any{id, kind, creatorID}, true)
}

func (s *Service) revoke(ctx context.Context, query string, args []any, lookup string, lookupArgs []any, alreadyRevokedIsSuccess bool) error {
	lookup, err := s.resolveQuery(lookup)
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "invites", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 0 {
			return err
		}
		var exists int
		if err := tx.QueryRowContext(ctx, lookup, lookupArgs...).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !alreadyRevokedIsSuccess {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Service) execWrite(ctx context.Context, query string, args ...any) error {
	query, err := s.resolveQuery(query)
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "invites", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	})
}

func (s *Service) resolveQuery(query string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(s.db.GetType(), query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(s.db.Dialect(), resolved), nil
}

// CreateTokenDelivery stores a short-lived secret for one reveal by its creator.
func (s *Service) CreateTokenDelivery(creatorID int, value string) (string, error) {
	if creatorID < 1 || value == "" || len(value) > 4096 || strings.ContainsAny(value, "\r\n") {
		return "", errors.New("invalid invite token delivery")
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("create invite token delivery: %w", err)
	}
	handle := base64.RawURLEncoding.EncodeToString(random[:])
	now := time.Now()
	s.deliveryMu.Lock()
	defer s.deliveryMu.Unlock()
	for key, delivery := range s.deliveries {
		if !now.Before(delivery.expiresAt) {
			delete(s.deliveries, key)
		}
	}
	if len(s.deliveries) >= 1000 {
		return "", errors.New("invite token delivery capacity reached")
	}
	s.deliveries[handle] = tokenDelivery{creatorID: creatorID, value: value, expiresAt: now.Add(time.Minute)}
	return handle, nil
}

// ConsumeTokenDelivery returns a pending secret once to its creating administrator.
func (s *Service) ConsumeTokenDelivery(creatorID int, handle string) (string, bool) {
	s.deliveryMu.Lock()
	defer s.deliveryMu.Unlock()
	delivery, exists := s.deliveries[handle]
	if !exists || delivery.creatorID != creatorID || !time.Now().Before(delivery.expiresAt) {
		return "", false
	}
	delete(s.deliveries, handle)
	return delivery.value, true
}

type scanner interface{ Scan(...any) error }

func scanInvite(row scanner) (*Invite, error) {
	var value Invite
	var expires sql.NullInt64
	var username, email sql.NullString
	var created int64
	var revoked sql.NullInt64
	err := row.Scan(&value.ID, &value.Kind, &value.Role, &username, &email, &value.MaxUses, &value.UseCount, &value.Status, &expires, &value.CreatedBy, &created, &revoked)
	if err != nil {
		return nil, err
	}
	if username.Valid {
		value.Username = username.String
	}
	if email.Valid {
		value.Email = email.String
	}
	if expires.Valid {
		expiresAt := time.Unix(expires.Int64, 0).UTC()
		value.ExpiresAt = &expiresAt
	}
	value.CreatedAt = time.Unix(created, 0).UTC()
	value.Revoked = revoked.Valid || value.Status == "revoked"
	if value.Revoked {
		value.Status = "revoked"
	} else if value.Status == "expired" || value.ExpiresAt != nil && !value.ExpiresAt.After(time.Now().UTC()) {
		value.Status = "expired"
	} else if value.Status == "used" || value.MaxUses > 0 && value.UseCount >= value.MaxUses {
		value.Status = "used"
	} else {
		value.Status = "active"
	}
	return &value, nil
}

func usable(invite Invite, now time.Time) bool {
	return invite.Status == "active" && !invite.Revoked && (invite.ExpiresAt == nil || invite.ExpiresAt.After(now)) && (invite.MaxUses == 0 || invite.UseCount < invite.MaxUses)
}
func validCode(code string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(code)
	return err == nil && len(raw) == 32
}
func inviteDigest(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}
func isPostgres(db *database.Database) bool {
	return db.GetType() == "postgres" || db.GetType() == "postgresql"
}
