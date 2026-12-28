package ipallowlist

import (
	"context"
	"database/sql"
	"encoding/base64"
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
	ErrInvalidEntry  = errors.New("invalid allowlist entry")
	ErrInvalidID     = errors.New("invalid allowlist entry ID")
	ErrDuplicateCIDR = errors.New("allowlist CIDR already exists")
	ErrConfigEntry   = errors.New("configuration allowlist entries are read-only")
	ErrEntryNotFound = errors.New("allowlist entry not found")
)

type AllowlistEntry struct {
	ID          string    `json:"id"`
	CIDR        string    `json:"cidr" yaml:"cidr"`
	Description string    `json:"description,omitempty" yaml:"description,omitempty"`
	AddedAt     time.Time `json:"added_at"`
	AddedBy     string    `json:"added_by"`
}

type Entry = AllowlistEntry

type trieNode struct {
	children [2]*trieNode
	entry    *Entry
}

type Lookup struct {
	mu   sync.RWMutex
	v4   *trieNode
	v6   *trieNode
	byID map[string]Entry
}

func NewLookup() *Lookup { return &Lookup{byID: make(map[string]Entry)} }

func (l *Lookup) Load(entries []Entry) error {
	v4, v6 := &trieNode{}, &trieNode{}
	byID := make(map[string]Entry, len(entries))
	for i := range entries {
		prefix, canonical, err := parseCIDR(entries[i].CIDR)
		if err != nil {
			return err
		}
		entries[i].CIDR = canonical
		entries[i].ID = entryID(canonical)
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

func (l *Lookup) Contains(ip netip.Addr) bool { return l.Match(ip) != nil }

func (l *Lookup) Count() int { l.mu.RLock(); defer l.mu.RUnlock(); return len(l.byID) }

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
	matched := matchPrefix(root, ip)
	l.mu.RUnlock()
	return matched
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
	node.entry = entry
}

func matchPrefix(root *trieNode, ip netip.Addr) *Entry {
	if root == nil {
		return nil
	}
	addr := ip.As16()
	bits := 128
	offset := 0
	if ip.Is4() {
		a := ip.As4()
		addr = [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a[0], a[1], a[2], a[3]}
		bits = 32
		offset = 96
	}
	node := root
	matched := node.entry
	for bit := 0; bit < bits; bit++ {
		index := (addr[(bit+offset)/8] >> (7 - uint((bit+offset)%8))) & 1
		node = node.children[index]
		if node == nil {
			break
		}
		if node.entry != nil {
			matched = node.entry
		}
	}
	return matched
}

func parseCIDR(value string) (netip.Prefix, string, error) {
	value = strings.TrimSpace(value)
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

func entryID(cidr string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(cidr))
}

func cidrForEntryID(id string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != id {
		return "", ErrInvalidID
	}
	_, canonical, err := parseCIDR(string(decoded))
	if err != nil || canonical != string(decoded) {
		return "", ErrInvalidID
	}
	return canonical, nil
}

func CIDRForID(id string) (string, error) { return cidrForEntryID(id) }

type Repository struct {
	db            *database.Database
	lookup        *Lookup
	mu            sync.Mutex
	configMu      sync.RWMutex
	configEntries []Entry
}

func New(ctx context.Context, db *database.Database) (*Repository, error) {
	r := &Repository{db: db, lookup: NewLookup()}
	if err := r.refresh(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Repository) Lookup() *Lookup { return r.lookup }

func (r *Repository) Initialize(ctx context.Context, entries []Entry) error {
	configEntries := make([]Entry, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		_, canonical, err := parseCIDR(entry.CIDR)
		if err != nil {
			return err
		}
		entry.CIDR = canonical
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		entry.ID = entryID(canonical)
		entry.AddedBy = "config"
		configEntries = append(configEntries, entry)
	}
	r.configMu.Lock()
	r.configEntries = configEntries
	r.configMu.Unlock()
	return r.refresh(ctx)
}

func (r *Repository) List(ctx context.Context) ([]Entry, error) {
	entries := make([]Entry, 0)
	query := database.BindSQLPlaceholders(r.db.GetType(), `SELECT cidr, description, added_at, added_by FROM security_allowlist ORDER BY cidr`)
	err := r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var entry Entry
			var addedAt int64
			if err := rows.Scan(&entry.CIDR, &entry.Description, &addedAt, &entry.AddedBy); err != nil {
				return err
			}
			_, canonical, err := parseCIDR(entry.CIDR)
			if err != nil {
				return fmt.Errorf("invalid stored allowlist CIDR: %w", err)
			}
			entry.CIDR = canonical
			entry.ID = entryID(canonical)
			entry.AddedAt = time.Unix(addedAt, 0).UTC()
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	r.configMu.RLock()
	for _, configured := range r.configEntries {
		found := false
		for i := range entries {
			if entries[i].CIDR != configured.CIDR {
				continue
			}
			entries[i].AddedBy = "config"
			entries[i].Description = configured.Description
			entries[i].AddedAt = configured.AddedAt
			found = true
			break
		}
		if !found {
			configured.ID = entryID(configured.CIDR)
			entries = append(entries, configured)
		}
	}
	r.configMu.RUnlock()
	return entries, err
}

func (r *Repository) Add(ctx context.Context, entry Entry) (Entry, error) {
	if len(strings.TrimSpace(entry.CIDR)) > 128 {
		return Entry{}, fmt.Errorf("%w: address or CIDR exceeds 128 bytes", ErrInvalidCIDR)
	}
	_, canonical, err := parseCIDR(entry.CIDR)
	if err != nil {
		return Entry{}, err
	}
	entry.CIDR = canonical
	entries, err := r.List(ctx)
	if err != nil {
		return Entry{}, err
	}
	for _, existing := range entries {
		if existing.CIDR == canonical {
			return Entry{}, ErrDuplicateCIDR
		}
	}
	entry.Description = strings.TrimSpace(entry.Description)
	if entry.Description == "" {
		entry.Description = "(no description)"
	}
	if utf8.RuneCountInString(entry.Description) > 512 {
		return Entry{}, fmt.Errorf("%w: description exceeds 512 characters", ErrInvalidEntry)
	}
	entry.AddedBy = strings.TrimSpace(entry.AddedBy)
	if entry.AddedBy == "" {
		entry.AddedBy = "config"
	}
	if utf8.RuneCountInString(entry.AddedBy) > 255 {
		return Entry{}, fmt.Errorf("%w: added_by exceeds 255 characters", ErrInvalidEntry)
	}
	entry.AddedAt = time.Now().UTC()
	entry.ID = entryID(canonical)
	dialect := r.db.GetType()
	query := `INSERT INTO security_allowlist (cidr, description, added_at, added_by) VALUES (?, ?, ?, ?)`
	query = database.BindSQLPlaceholders(dialect, query)
	if err := r.db.WriteForTable(ctx, "security_allowlist", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, entry.CIDR, entry.Description, entry.AddedAt.Unix(), entry.AddedBy)
		return err
	}); err != nil {
		exists := 0
		checkQuery := database.BindSQLPlaceholders(dialect, `SELECT 1 FROM security_allowlist WHERE cidr = ?`)
		checkErr := r.db.Read(ctx, func(read database.ReadQuerier) error {
			return read.QueryRow(checkQuery, canonical).Scan(&exists)
		})
		if checkErr == nil && exists == 1 {
			return Entry{}, ErrDuplicateCIDR
		}
		return Entry{}, err
	}
	if err := r.refresh(ctx); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

func (r *Repository) Delete(ctx context.Context, id string) error {
	cidr, err := cidrForEntryID(id)
	if err != nil {
		return err
	}
	r.configMu.RLock()
	for _, configured := range r.configEntries {
		if configured.CIDR == cidr {
			r.configMu.RUnlock()
			return ErrConfigEntry
		}
	}
	r.configMu.RUnlock()
	query := database.BindSQLPlaceholders(r.db.GetType(), `DELETE FROM security_allowlist WHERE cidr = ? AND added_by <> 'config'`)
	var changed int64
	if err := r.db.WriteForTable(ctx, "security_allowlist", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, cidr)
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

func (r *Repository) Check(ctx context.Context, value string) (*Entry, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return nil, fmt.Errorf("invalid IP address %q", value)
	}
	return r.lookup.Match(ip), nil
}

func (r *Repository) refresh(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	entries, err := r.List(ctx)
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].CIDR < entries[j].CIDR })
	return r.lookup.Load(entries)
}
