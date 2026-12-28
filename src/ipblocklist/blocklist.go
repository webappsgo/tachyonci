// Package ipblocklist stores operator-managed IP and CIDR block rules.
package ipblocklist

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/database"
)

var (
	ErrInvalidCIDR   = errors.New("invalid IP address or CIDR")
	ErrInvalidEntry  = errors.New("invalid blocklist entry")
	ErrEntryNotFound = errors.New("blocklist entry not found")
)

type BlockType string

const (
	BlockTypeTemporary BlockType = "temporary"
	BlockTypeExtended  BlockType = "extended"
	BlockTypePermanent BlockType = "permanent"
)

// Entry is an operator-managed IP block rule.
type Entry struct {
	ID           int64      `json:"-"`
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         BlockType  `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
	BlockedBy    string     `json:"blocked_by,omitempty"`
}

type trieNode struct {
	children [2]*trieNode
	entries  []Entry
}

// Lookup matches addresses against the most specific configured rule.
type Lookup struct {
	mu   sync.RWMutex
	v4   *trieNode
	v6   *trieNode
	byID map[int64]Entry
}

func NewLookup() *Lookup { return &Lookup{byID: make(map[int64]Entry)} }

// Load replaces the active rules atomically after validating and canonicalizing them.
func (l *Lookup) Load(entries []Entry) error {
	v4, v6 := &trieNode{}, &trieNode{}
	byID := make(map[int64]Entry, len(entries))
	for i := range entries {
		value := entries[i].CIDR
		if value == "" {
			value = entries[i].IP
		}
		prefix, canonical, err := parseCIDR(value)
		if err != nil {
			return err
		}
		entries[i].IP, entries[i].CIDR = targetParts(prefix, canonical)
		root := v6
		if prefix.Addr().Is4() {
			root = v4
		}
		insertPrefix(root, prefix, &entries[i])
		byID[entries[i].ID] = entries[i]
	}
	l.mu.Lock()
	l.v4, l.v6, l.byID = v4, v6, byID
	l.mu.Unlock()
	return nil
}

func (l *Lookup) Count() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.byID)
}

func (l *Lookup) Match(ip netip.Addr) *Entry {
	if !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()
	l.mu.RLock()
	root := l.v6
	if ip.Is4() {
		root = l.v4
	}
	entry := matchPrefix(root, ip)
	if entry == nil {
		l.mu.RUnlock()
		return nil
	}
	copyOfEntry := *entry
	l.mu.RUnlock()
	return &copyOfEntry
}

func insertPrefix(root *trieNode, prefix netip.Prefix, entry *Entry) {
	node := root
	addr := prefix.Addr().As16()
	offset := 0
	if prefix.Addr().Is4() {
		a := prefix.Addr().As4()
		addr = [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a[0], a[1], a[2], a[3]}
		offset = 96
	}
	for bit := 0; bit < prefix.Bits(); bit++ {
		index := (addr[(bit+offset)/8] >> (7 - uint((bit+offset)%8))) & 1
		if node.children[index] == nil {
			node.children[index] = &trieNode{}
		}
		node = node.children[index]
	}
	node.entries = append(node.entries, *entry)
}

func matchPrefix(root *trieNode, ip netip.Addr) *Entry {
	if root == nil {
		return nil
	}
	addr := ip.As16()
	bits, offset := 128, 0
	if ip.Is4() {
		a := ip.As4()
		addr = [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a[0], a[1], a[2], a[3]}
		bits, offset = 32, 96
	}
	node := root
	now := time.Now()
	matched := activeEntry(node.entries, now)
	for bit := 0; bit < bits; bit++ {
		index := (addr[(bit+offset)/8] >> (7 - uint((bit+offset)%8))) & 1
		node = node.children[index]
		if node == nil {
			break
		}
		if candidate := activeEntry(node.entries, now); candidate != nil {
			matched = candidate
		}
	}
	return matched
}

func activeEntry(entries []Entry, now time.Time) *Entry {
	for index := len(entries) - 1; index >= 0; index-- {
		entry := &entries[index]
		if entry.ExpiresAt == nil || now.Before(*entry.ExpiresAt) {
			return entry
		}
	}
	return nil
}

func parseCIDR(value string) (netip.Prefix, string, error) {
	value = strings.TrimSpace(value)
	if len(value) > 128 {
		return netip.Prefix{}, "", fmt.Errorf("%w: address or CIDR exceeds 128 bytes", ErrInvalidCIDR)
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return netip.Prefix{}, "", fmt.Errorf("%w: %q", ErrInvalidCIDR, value)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		return prefix, prefix.String(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, "", fmt.Errorf("%w: %q", ErrInvalidCIDR, value)
	}
	addr = addr.Unmap()
	bits := 128
	if addr.Is4() {
		bits = 32
	}
	prefix := netip.PrefixFrom(addr, bits)
	return prefix, prefix.String(), nil
}

// Repository persists operator-managed block rules and maintains their lookup.
type Repository struct {
	db     *database.Database
	lookup *Lookup
	mu     sync.Mutex
}

func New(ctx context.Context, db *database.Database) (*Repository, error) {
	if db == nil {
		return nil, errors.New("blocklist database is nil")
	}
	r := &Repository{db: db, lookup: NewLookup()}
	if err := r.migrate(ctx); err != nil {
		return nil, err
	}
	if err := r.refresh(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Repository) Lookup() *Lookup { return r.lookup }

func (r *Repository) migrate(ctx context.Context) error {
	var statement string
	switch r.db.Dialect() {
	case "sqlite":
		statement = `CREATE TABLE IF NOT EXISTS ip_blocklist (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ip TEXT NOT NULL,
			cidr TEXT NOT NULL,
			type TEXT NOT NULL,
			reason TEXT NOT NULL,
			blocked_at BIGINT NOT NULL,
			expires_at BIGINT,
			offense_count INTEGER NOT NULL,
			auto_blocked INTEGER NOT NULL,
			blocked_by TEXT NOT NULL
		)`
	case "postgres", "postgresql":
		statement = `CREATE TABLE IF NOT EXISTS ip_blocklist (
			id BIGSERIAL PRIMARY KEY,
			ip VARCHAR(128) NOT NULL,
			cidr VARCHAR(128) NOT NULL,
			type VARCHAR(32) NOT NULL,
			reason VARCHAR(512) NOT NULL,
			blocked_at BIGINT NOT NULL,
			expires_at BIGINT,
			offense_count INTEGER NOT NULL,
			auto_blocked BOOLEAN NOT NULL,
			blocked_by VARCHAR(255) NOT NULL
		)`
	case "mysql", "mariadb":
		statement = `CREATE TABLE IF NOT EXISTS ip_blocklist (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			ip VARCHAR(128) NOT NULL,
			cidr VARCHAR(128) NOT NULL,
			type VARCHAR(32) NOT NULL,
			reason VARCHAR(512) NOT NULL,
			blocked_at BIGINT NOT NULL,
			expires_at BIGINT,
			offense_count INTEGER NOT NULL,
			auto_blocked BOOLEAN NOT NULL,
			blocked_by VARCHAR(255) NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`
	case "mssql", "sqlserver":
		statement = `IF OBJECT_ID(N'dbo.srv_ip_blocklist', N'U') IS NULL CREATE TABLE dbo.srv_ip_blocklist (
			id BIGINT IDENTITY(1,1) PRIMARY KEY,
			ip NVARCHAR(128) NOT NULL,
			cidr NVARCHAR(128) NOT NULL,
			type NVARCHAR(32) NOT NULL,
			reason NVARCHAR(512) NOT NULL,
			blocked_at BIGINT NOT NULL,
			expires_at BIGINT NULL,
			offense_count INT NOT NULL,
			auto_blocked BIT NOT NULL,
			blocked_by NVARCHAR(255) NOT NULL
		)`
	default:
		return fmt.Errorf("unsupported blocklist database type %q", r.db.GetType())
	}
	statement, err := database.ResolveSQLTableNames(r.db.GetType(), statement)
	if err != nil {
		return fmt.Errorf("resolve IP blocklist table: %w", err)
	}
	err = r.db.WriteForTable(ctx, "ip_blocklist", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, statement)
		return err
	})
	if err != nil {
		return fmt.Errorf("create IP blocklist table: %w", err)
	}
	return nil
}

func (r *Repository) List(ctx context.Context) ([]Entry, error) {
	entries := make([]Entry, 0)
	query := database.BindSQLPlaceholders(r.db.GetType(), `SELECT id, ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by FROM ip_blocklist ORDER BY blocked_at DESC, id DESC`)
	err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var entry Entry
			var blockedAt int64
			var expiresAt sql.NullInt64
			if err := rows.Scan(&entry.ID, &entry.IP, &entry.CIDR, &entry.Type, &entry.Reason, &blockedAt, &expiresAt, &entry.OffenseCount, &entry.AutoBlocked, &entry.BlockedBy); err != nil {
				return err
			}
			entry.BlockedAt = time.Unix(blockedAt, 0).UTC()
			if expiresAt.Valid {
				expires := time.Unix(expiresAt.Int64, 0).UTC()
				entry.ExpiresAt = &expires
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	return entries, err
}

func (r *Repository) Add(ctx context.Context, entry Entry) (Entry, error) {
	value := entry.CIDR
	if value == "" {
		value = entry.IP
	}
	prefix, canonical, err := parseCIDR(value)
	if err != nil {
		return Entry{}, err
	}
	entry.IP, entry.CIDR = targetParts(prefix, canonical)
	entry.Reason = strings.TrimSpace(entry.Reason)
	if entry.Reason == "" {
		entry.Reason = "manual"
	}
	if utf8.RuneCountInString(entry.Reason) > 512 {
		return Entry{}, fmt.Errorf("%w: reason exceeds 512 characters", ErrInvalidEntry)
	}
	if entry.Type == "" {
		entry.Type = BlockTypePermanent
	}
	if entry.Type != BlockTypeTemporary && entry.Type != BlockTypeExtended && entry.Type != BlockTypePermanent {
		return Entry{}, fmt.Errorf("%w: unsupported block type", ErrInvalidEntry)
	}
	if entry.OffenseCount < 0 {
		return Entry{}, fmt.Errorf("%w: offense_count cannot be negative", ErrInvalidEntry)
	}
	entry.BlockedBy = strings.TrimSpace(entry.BlockedBy)
	if !entry.AutoBlocked && utf8.RuneCountInString(entry.BlockedBy) > 255 {
		return Entry{}, fmt.Errorf("%w: blocked_by exceeds 255 characters", ErrInvalidEntry)
	}
	if entry.ExpiresAt != nil && !entry.ExpiresAt.After(time.Now()) {
		return Entry{}, fmt.Errorf("%w: expiration must be in the future", ErrInvalidEntry)
	}
	entry.BlockedAt = time.Now().UTC()
	if entry.Type == BlockTypePermanent {
		entry.ExpiresAt = nil
	} else if entry.ExpiresAt == nil {
		return Entry{}, fmt.Errorf("%w: temporary and extended blocks require an expiration", ErrInvalidEntry)
	}
	var expiresAt any
	if entry.ExpiresAt != nil {
		expiresAt = entry.ExpiresAt.Unix()
	}
	dialect := r.db.GetType()
	query := `INSERT INTO ip_blocklist (ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	switch dialect {
	case "postgres", "postgresql":
		query += ` RETURNING id`
	case "mssql", "sqlserver":
		query = `INSERT INTO ip_blocklist (ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by) OUTPUT INSERTED.id VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	}
	query = database.BindSQLPlaceholders(dialect, query)
	if err := r.db.WriteForTable(ctx, "ip_blocklist", func(tx *sql.Tx) error {
		args := []any{entry.IP, entry.CIDR, entry.Type, entry.Reason, entry.BlockedAt.Unix(), expiresAt, entry.OffenseCount, entry.AutoBlocked, entry.BlockedBy}
		switch dialect {
		case "postgres", "postgresql", "mssql", "sqlserver":
			return tx.QueryRowContext(ctx, query, args...).Scan(&entry.ID)
		}
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		entry.ID, err = result.LastInsertId()
		return err
	}); err != nil {
		return Entry{}, err
	}
	if err := r.refresh(ctx); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

func targetParts(prefix netip.Prefix, canonical string) (string, string) {
	if prefix.Bits() == prefix.Addr().BitLen() {
		return prefix.Addr().String(), ""
	}
	return prefix.Addr().String(), canonical
}

func (r *Repository) Delete(ctx context.Context, id int64) error {
	if id < 1 {
		return ErrEntryNotFound
	}
	query := database.BindSQLPlaceholders(r.db.GetType(), `DELETE FROM ip_blocklist WHERE id = ?`)
	var changed int64
	if err := r.db.WriteForTable(ctx, "ip_blocklist", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, id)
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		return err
	}); err != nil {
		return err
	}
	if changed == 0 {
		return ErrEntryNotFound
	}
	return r.refresh(ctx)
}

// UpdateManualAction changes the active policy for one stored block after an admin action.
func (r *Repository) UpdateManualAction(ctx context.Context, id int64, blockType BlockType, expiresAt *time.Time, blockedBy string) error {
	if id < 1 {
		return ErrEntryNotFound
	}
	if blockType != BlockTypeTemporary && blockType != BlockTypeExtended && blockType != BlockTypePermanent {
		return ErrInvalidEntry
	}
	if blockType == BlockTypePermanent {
		expiresAt = nil
	} else if expiresAt == nil || !expiresAt.After(time.Now()) {
		return fmt.Errorf("%w: temporary and extended blocks require a future expiration", ErrInvalidEntry)
	}
	var expiration any
	if expiresAt != nil {
		expiration = expiresAt.Unix()
	}
	query := database.BindSQLPlaceholders(r.db.GetType(), `UPDATE ip_blocklist SET type = ?, expires_at = ?, auto_blocked = ?, blocked_by = ? WHERE id = ?`)
	var changed int64
	if err := r.db.WriteForTable(ctx, "ip_blocklist", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, blockType, expiration, false, strings.TrimSpace(blockedBy), id)
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		return err
	}); err != nil {
		return err
	}
	if changed == 0 {
		return ErrEntryNotFound
	}
	return r.refresh(ctx)
}

// Get returns the newest stored rule for an address or CIDR.
func (r *Repository) Get(ctx context.Context, value string) (*Entry, error) {
	prefix, canonical, err := parseCIDR(value)
	if err != nil {
		return nil, err
	}
	ip, cidr := targetParts(prefix, canonical)
	query := database.BindSQLPlaceholders(r.db.GetType(), `SELECT id, ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by FROM ip_blocklist WHERE ip = ? AND cidr = ? ORDER BY blocked_at DESC, id DESC`)
	var entry Entry
	var blockedAt int64
	var expiresAt sql.NullInt64
	if err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, ip, cidr).Scan(&entry.ID, &entry.IP, &entry.CIDR, &entry.Type, &entry.Reason, &blockedAt, &expiresAt, &entry.OffenseCount, &entry.AutoBlocked, &entry.BlockedBy)
	}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrEntryNotFound
		}
		return nil, err
	}
	entry.BlockedAt = time.Unix(blockedAt, 0).UTC()
	if expiresAt.Valid {
		expires := time.Unix(expiresAt.Int64, 0).UTC()
		entry.ExpiresAt = &expires
	}
	return &entry, nil
}

// DeleteTarget removes the newest rule for an address or CIDR.
func (r *Repository) DeleteTarget(ctx context.Context, value string) error {
	entry, err := r.Get(ctx, value)
	if err != nil {
		return err
	}
	return r.Delete(ctx, entry.ID)
}

// PurgeExpired permanently removes expired rules from the block history.
func (r *Repository) PurgeExpired(ctx context.Context) (int64, error) {
	query := database.BindSQLPlaceholders(r.db.GetType(), `DELETE FROM ip_blocklist WHERE expires_at IS NOT NULL AND expires_at <= ?`)
	var count int64
	if err := r.db.WriteForTable(ctx, "ip_blocklist", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, time.Now().Unix())
		if err != nil {
			return err
		}
		count, err = result.RowsAffected()
		return err
	}); err != nil {
		return 0, err
	}
	return count, r.refresh(ctx)
}

func (r *Repository) Check(ctx context.Context, value string) (*Entry, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return nil, fmt.Errorf("invalid IP address %q", value)
	}
	return r.lookup.Match(ip), nil
}

// Refresh reloads persisted blocks so scheduled expiry checks update the active index.
func (r *Repository) Refresh(ctx context.Context) error { return r.refresh(ctx) }

func (r *Repository) refresh(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	entries, err := r.List(ctx)
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].CIDR == entries[j].CIDR {
			return entries[i].ID < entries[j].ID
		}
		return entries[i].CIDR < entries[j].CIDR
	})
	if err := r.lookup.Load(entries); err != nil {
		return fmt.Errorf("load persisted IP block rules: %w", err)
	}
	return nil
}
