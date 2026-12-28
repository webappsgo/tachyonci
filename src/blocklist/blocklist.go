// Package blocklist loads, validates, persists, and matches external network
// blocklists without making them part of the application binary.
package blocklist

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	BuiltinID       = "firehol_level1"
	BuiltinURL      = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	MaxAge          = 72 * time.Hour
	maxDownloadSize = 64 << 20
	maxLineSize     = 1 << 20
	updateInterval  = time.Hour
)

var ErrInvalidSource = errors.New("invalid blocklist source")
var ErrInvalidSourceData = errors.New("blocklist source data is invalid for its declared format")
var ErrUpdateTooSoon = errors.New("blocklist update is within the freshness interval")

// Source is one configured extra source. The built-in FireHOL source is
// implicit and cannot be disabled or replaced through configuration.
type Source struct {
	ID      string `json:"id" yaml:"id"`
	Type    string `json:"type" yaml:"type"`
	URL     string `json:"url" yaml:"url"`
	Format  string `json:"format" yaml:"format"`
	Enabled bool   `json:"enabled" yaml:"enabled"`
}

// Parsed contains normalized rules from one source.
type Parsed struct {
	Prefixes []netip.Prefix
	Domains  []string
	Skipped  int
	ipv4     *prefixNode
	ipv6     *prefixNode
}

type prefixNode struct {
	children [2]*prefixNode
	terminal bool
}

// Status describes the last known state of a source.
type Status struct {
	ID          string     `json:"id"`
	Type        string     `json:"type"`
	Enabled     bool       `json:"enabled"`
	RuleCount   int        `json:"rule_count"`
	Skipped     int        `json:"skipped"`
	FileSize    int64      `json:"file_size"`
	LastUpdated *time.Time `json:"last_updated,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	Health      string     `json:"health"`
}

type sourceRules struct {
	source Source
	rules  Parsed
	status Status
}

// Manager owns the on-disk source copies and their in-memory matching rules.
type Manager struct {
	dir         string
	client      *http.Client
	now         func() time.Time
	updateMu    sync.Mutex
	lastAttempt map[string]time.Time
	mu          sync.RWMutex
	source      map[string]sourceRules
}

// New creates a manager and loads any valid previously downloaded sources.
// Existing files with invalid contents are ignored and reported in status.
func New(directory string, client *http.Client) (*Manager, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, fmt.Errorf("blocklist directory is empty")
	}
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second, CheckRedirect: checkHTTPSRedirect}
	} else {
		client = cloneHTTPSClient(client)
	}
	manager := &Manager{dir: directory, client: client, now: time.Now, source: make(map[string]sourceRules), lastAttempt: make(map[string]time.Time)}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create blocklist directory: %w", err)
	}
	builtin := Source{ID: BuiltinID, Type: "ip", URL: BuiltinURL, Enabled: true}
	manager.source[BuiltinID] = sourceRules{source: builtin, status: Status{ID: BuiltinID, Type: "ip", Enabled: true, Health: "error"}}
	if err := manager.loadSaved(builtin); err != nil {
		manager.source[BuiltinID] = sourceRules{source: builtin, status: Status{ID: BuiltinID, Type: "ip", Enabled: true, Health: "error", LastError: err.Error()}}
	}
	return manager, nil
}

func cloneHTTPSClient(client *http.Client) *http.Client {
	cloned := *client
	previous := client.CheckRedirect
	cloned.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if err := checkHTTPSRedirect(request, via); err != nil {
			return err
		}
		if previous != nil {
			return previous(request, via)
		}
		return nil
	}
	return &cloned
}

func checkHTTPSRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	if request.URL.Scheme != "https" {
		return errors.New("blocklist redirects must remain HTTPS")
	}
	return nil
}

// ValidateSource enforces the source contract before it is stored or fetched.
func ValidateSource(source Source) error {
	if !validID(source.ID) || source.ID == BuiltinID {
		return fmt.Errorf("%w: id must be unique lowercase a-z, 0-9, or underscore and cannot be %q", ErrInvalidSource, BuiltinID)
	}
	if source.Type != "ip" && source.Type != "domain" {
		return fmt.Errorf("%w: type must be ip or domain", ErrInvalidSource)
	}
	if source.Format == "" {
		source.Format = "auto"
	}
	if source.Format != "auto" && source.Format != "plain" && source.Format != "cidr" && source.Format != "hosts" {
		return fmt.Errorf("%w: format must be auto, plain, cidr, or hosts", ErrInvalidSource)
	}
	if source.Type == "domain" && (source.Format == "cidr" || source.Format == "hosts") {
		return fmt.Errorf("%w: cidr and hosts formats require type ip", ErrInvalidSource)
	}
	parsed, err := url.Parse(strings.TrimSpace(source.URL))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return fmt.Errorf("%w: URL must be an HTTPS URL without user information", ErrInvalidSource)
	}
	return nil
}

func validID(value string) bool {
	if value == "" || len(value) > 64 || (value[0] < 'a' || value[0] > 'z') && (value[0] < '0' || value[0] > '9') {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' && char != '-' {
			return false
		}
	}
	return true
}

// Parse reads one source in the supported one-entry-per-line format. Invalid
// entries and excluded IP ranges are counted and skipped. An empty usable list
// is rejected to protect the currently active copy from empty updates.
func Parse(sourceType string, input io.Reader) (Parsed, error) {
	return ParseFormat(sourceType, "auto", input)
}

// ParseFormat reads and validates a list using the selected line layout.
func ParseFormat(sourceType, format string, input io.Reader) (Parsed, error) {
	if sourceType != "ip" && sourceType != "domain" {
		return Parsed{}, fmt.Errorf("%w: type must be ip or domain", ErrInvalidSource)
	}
	if format == "" {
		format = "auto"
	}
	if format != "auto" && format != "plain" && format != "cidr" && format != "hosts" || sourceType == "domain" && (format == "cidr" || format == "hosts") {
		return Parsed{}, fmt.Errorf("%w: unsupported type and format combination", ErrInvalidSource)
	}
	limited := io.LimitReader(input, maxDownloadSize+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return Parsed{}, fmt.Errorf("read blocklist: %w", err)
	}
	if len(data) > maxDownloadSize {
		return Parsed{}, fmt.Errorf("blocklist exceeds %d bytes", maxDownloadSize)
	}
	reader := bufio.NewReader(bytes.NewReader(data))
	if signature, _ := reader.Peek(2); len(signature) == 2 && signature[0] == 0x1f && signature[1] == 0x8b {
		compressed, err := gzip.NewReader(reader)
		if err != nil {
			return Parsed{}, fmt.Errorf("open gzip blocklist: %w", err)
		}
		defer func() { _ = compressed.Close() }()
		decompressed, err := io.ReadAll(io.LimitReader(compressed, maxDownloadSize+1))
		if err != nil {
			return Parsed{}, fmt.Errorf("decompress blocklist: %w", err)
		}
		if len(decompressed) > maxDownloadSize {
			return Parsed{}, fmt.Errorf("decompressed blocklist exceeds %d bytes", maxDownloadSize)
		}
		data = decompressed
	}

	parsed := Parsed{}
	seenPrefixes := make(map[netip.Prefix]struct{})
	seenDomains := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), maxLineSize)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if format == "hosts" {
			fields := strings.Fields(line)
			if len(fields) < 2 || strings.HasPrefix(fields[1], "#") || strings.HasPrefix(fields[1], ";") {
				parsed.Skipped++
				continue
			}
			line = fields[0]
		} else {
			line = stripTrailingComment(line)
		}
		if line == "" {
			continue
		}
		if sourceType == "ip" {
			if format == "cidr" && !strings.Contains(line, "/") || format == "hosts" && strings.Contains(line, "/") {
				parsed.Skipped++
				continue
			}
			prefix, err := parsePrefix(line)
			if err != nil || isExcludedPrefix(prefix) {
				parsed.Skipped++
				continue
			}
			if _, exists := seenPrefixes[prefix]; !exists {
				seenPrefixes[prefix] = struct{}{}
				parsed.Prefixes = append(parsed.Prefixes, prefix)
			}
			continue
		}
		domain, wildcard, err := normalizeDomainEntry(line)
		if err != nil || wildcard && isPublicSuffix(domain) {
			parsed.Skipped++
			continue
		}
		if wildcard {
			domain = "*." + domain
		}
		if _, exists := seenDomains[domain]; !exists {
			seenDomains[domain] = struct{}{}
			parsed.Domains = append(parsed.Domains, domain)
		}
	}
	if err := scanner.Err(); err != nil {
		return Parsed{}, fmt.Errorf("parse blocklist: %w", err)
	}
	if len(parsed.Prefixes)+len(parsed.Domains) == 0 {
		return Parsed{}, fmt.Errorf("blocklist has no valid %s entries", sourceType)
	}
	sort.Slice(parsed.Prefixes, func(i, j int) bool {
		if parsed.Prefixes[i].Addr().Is4() != parsed.Prefixes[j].Addr().Is4() {
			return parsed.Prefixes[i].Addr().Is4()
		}
		if parsed.Prefixes[i].Addr() != parsed.Prefixes[j].Addr() {
			return parsed.Prefixes[i].Addr().Less(parsed.Prefixes[j].Addr())
		}
		return parsed.Prefixes[i].Bits() < parsed.Prefixes[j].Bits()
	})
	sort.Strings(parsed.Domains)
	for _, prefix := range parsed.Prefixes {
		if prefix.Addr().Is4() {
			if parsed.ipv4 == nil {
				parsed.ipv4 = &prefixNode{}
			}
			insertPrefix(parsed.ipv4, prefix)
		} else {
			if parsed.ipv6 == nil {
				parsed.ipv6 = &prefixNode{}
			}
			insertPrefix(parsed.ipv6, prefix)
		}
	}
	return parsed, nil
}

func insertPrefix(root *prefixNode, prefix netip.Prefix) {
	node := root
	address := prefix.Addr()
	for bit := 0; bit < prefix.Bits(); bit++ {
		branch := addressBit(address, bit)
		if node.children[branch] == nil {
			node.children[branch] = &prefixNode{}
		}
		node = node.children[branch]
	}
	node.terminal = true
}

func addressBit(address netip.Addr, bit int) int {
	bytes := address.As16()
	if address.Is4() {
		bytes = [16]byte{}
		v4 := address.As4()
		copy(bytes[12:], v4[:])
		bit += 96
	}
	return int((bytes[bit/8] >> uint(7-bit%8)) & 1)
}

func prefixContains(root *prefixNode, address netip.Addr) bool {
	if root == nil {
		return false
	}
	node := root
	if node.terminal {
		return true
	}
	for bit := 0; bit < address.BitLen(); bit++ {
		node = node.children[addressBit(address, bit)]
		if node == nil {
			return false
		}
		if node.terminal {
			return true
		}
	}
	return false
}

func stripTrailingComment(line string) string {
	for index, char := range line {
		if char == ';' || char == ' ' || char == '\t' || char == '\r' || char == '\n' {
			return strings.TrimSpace(line[:index])
		}
	}
	return line
}

func parsePrefix(value string) (netip.Prefix, error) {
	if address, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		address = address.WithZone("").Unmap()
		bits := address.BitLen()
		return netip.PrefixFrom(address, bits), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("invalid IPv4-mapped prefix")
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

var excludedPrefixes = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::/128", "::1/128",
	"fc00::/7", "fe80::/10",
)

func mustPrefixes(values ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefixes = append(prefixes, netip.MustParsePrefix(value))
	}
	return prefixes
}

func isExcludedPrefix(candidate netip.Prefix) bool {
	for _, excluded := range excludedPrefixes {
		if candidate.Addr().Is4() != excluded.Addr().Is4() {
			continue
		}
		if candidate.Contains(excluded.Addr()) || excluded.Contains(candidate.Addr()) {
			return true
		}
	}
	return false
}

func normalizeDomainEntry(value string) (string, bool, error) {
	value = strings.TrimSpace(value)
	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		value = strings.TrimPrefix(value, "*.")
	}
	if value == "" || strings.ContainsAny(value, "/\\@?#\r\n\x00") {
		return "", wildcard, fmt.Errorf("invalid domain entry")
	}
	if strings.Contains(value, ":") {
		return "", wildcard, fmt.Errorf("domain entries cannot contain ports")
	}
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil || !validDomain(ascii) || net.ParseIP(ascii) != nil {
		return "", wildcard, fmt.Errorf("invalid domain entry")
	}
	return strings.ToLower(ascii), wildcard, nil
}

func validDomain(value string) bool {
	if value == "" || len(value) > 253 || strings.HasPrefix(value, ".") || !strings.Contains(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func isPublicSuffix(domain string) bool {
	publicSuffix, _ := publicsuffix.PublicSuffix(domain)
	return strings.EqualFold(publicSuffix, domain)
}

// NormalizeDomainTarget extracts an ASCII hostname from a URL, origin,
// hostname with port, or email address. IP literals are intentionally ignored.
func NormalizeDomainTarget(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	if at := strings.LastIndex(value, "@"); at >= 0 {
		value = value[at+1:]
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
		value = parsed.Hostname()
	} else if parsed, err := url.Parse("//" + value); err == nil && parsed.Hostname() != "" {
		value = parsed.Hostname()
	}
	value = strings.TrimSuffix(strings.ToLower(value), ".")
	if net.ParseIP(strings.Trim(value, "[]")) != nil {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil || !validDomain(ascii) {
		return "", false
	}
	return strings.ToLower(ascii), true
}

// ContainsIP reports whether any loaded source contains the normalized IP.
func (p Parsed) ContainsIP(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	address = address.WithZone("").Unmap()
	if address.Is4() && p.ipv4 != nil {
		return prefixContains(p.ipv4, address)
	}
	if address.Is6() && p.ipv6 != nil {
		return prefixContains(p.ipv6, address)
	}
	for _, prefix := range p.Prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// ContainsDomain reports whether a normalized target matches an exact or
// wildcard domain rule. A wildcard never matches its base domain.
func (p Parsed) ContainsDomain(target string) bool {
	domain, ok := NormalizeDomainTarget(target)
	if !ok {
		return false
	}
	for _, rule := range p.Domains {
		if !strings.HasPrefix(rule, "*.") {
			if domain == rule {
				return true
			}
			continue
		}
		base := strings.TrimPrefix(rule, "*.")
		if strings.HasSuffix(domain, "."+base) && domain != base {
			return true
		}
	}
	return false
}

// Update downloads, validates, and atomically installs an enabled source.
// A failed update never replaces the last good in-memory or on-disk rules.
func (m *Manager) Update(ctx context.Context, source Source) error {
	return m.UpdateWithForce(ctx, source, false)
}

// UpdateWithForce honors the per-source hourly update interval unless forced.
func (m *Manager) UpdateWithForce(ctx context.Context, source Source, force bool) error {
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	now := m.now()
	if previous := m.lastAttempt[source.ID]; !force && !previous.IsZero() && now.Sub(previous) < updateInterval {
		return ErrUpdateTooSoon
	}
	m.lastAttempt[source.ID] = now
	if source.ID == BuiltinID {
		if source.Type != "ip" || source.URL != BuiltinURL || !source.Enabled {
			return fmt.Errorf("%w: built-in source is immutable", ErrInvalidSource)
		}
	} else if err := ValidateSource(source); err != nil {
		return err
	}
	if !source.Enabled {
		return fmt.Errorf("%w: source is disabled", ErrInvalidSource)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return fmt.Errorf("create blocklist request: %w", err)
	}
	response, err := m.client.Do(request)
	if err != nil {
		m.setError(source, err)
		return fmt.Errorf("download blocklist %s: %w", source.ID, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		err := fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
		m.setError(source, err)
		return fmt.Errorf("download blocklist %s: %w", source.ID, err)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxDownloadSize+1))
	if err != nil {
		m.setError(source, err)
		return fmt.Errorf("read blocklist %s: %w", source.ID, err)
	}
	if len(body) > maxDownloadSize {
		err := fmt.Errorf("download exceeds %d bytes", maxDownloadSize)
		m.setError(source, err)
		return err
	}
	rules, err := ParseFormat(source.Type, source.Format, bytes.NewReader(body))
	if err != nil {
		m.setError(source, err)
		return fmt.Errorf("validate blocklist %s: %w", source.ID, err)
	}
	updated := m.now().UTC().Truncate(time.Second)
	if err := m.install(source.ID, body, updated); err != nil {
		m.setError(source, err)
		return fmt.Errorf("install blocklist %s: %w", source.ID, err)
	}
	status := statusFor(source, rules, int64(len(body)), updated, "", m.now())
	m.mu.Lock()
	m.source[source.ID] = sourceRules{source: source, rules: rules, status: status}
	m.mu.Unlock()
	return nil
}

func (m *Manager) install(id string, data []byte, updated time.Time) error {
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	dataTemp, err := os.CreateTemp(m.dir, "."+id+"-*.tmp")
	if err != nil {
		return err
	}
	dataTempName := dataTemp.Name()
	defer func() { _ = os.Remove(dataTempName) }()
	if _, err := dataTemp.Write(data); err != nil {
		_ = dataTemp.Close()
		return err
	}
	if err := dataTemp.Sync(); err != nil {
		_ = dataTemp.Close()
		return err
	}
	if err := dataTemp.Close(); err != nil {
		return err
	}
	stampTemp, err := os.CreateTemp(m.dir, "."+id+"-stamp-*.tmp")
	if err != nil {
		return err
	}
	stampTempName := stampTemp.Name()
	defer func() { _ = os.Remove(stampTempName) }()
	if _, err := io.WriteString(stampTemp, updated.Format(time.RFC3339)+"\n"); err != nil {
		_ = stampTemp.Close()
		return err
	}
	if err := stampTemp.Sync(); err != nil {
		_ = stampTemp.Close()
		return err
	}
	if err := stampTemp.Close(); err != nil {
		return err
	}
	dataPath := filepath.Join(m.dir, id+".txt")
	stampPath := filepath.Join(m.dir, id+".last_updated")
	dataBackup, hadData, err := backupFile(dataPath)
	if err != nil {
		return err
	}
	defer func() {
		if dataBackup != "" {
			_ = os.Remove(dataBackup)
		}
	}()
	stampBackup, hadStamp, err := backupFile(stampPath)
	if err != nil {
		if hadData {
			_ = os.Rename(dataBackup, dataPath)
		}
		return err
	}
	defer func() {
		if stampBackup != "" {
			_ = os.Remove(stampBackup)
		}
	}()
	rollback := func() {
		_ = os.Remove(dataPath)
		_ = os.Remove(stampPath)
		if hadData {
			_ = os.Rename(dataBackup, dataPath)
		}
		if hadStamp {
			_ = os.Rename(stampBackup, stampPath)
		}
	}
	if err := os.Rename(dataTempName, dataPath); err != nil {
		rollback()
		return err
	}
	if err := os.Rename(stampTempName, stampPath); err != nil {
		rollback()
		return err
	}
	return nil
}

func backupFile(path string) (string, bool, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	backup, err := os.CreateTemp(filepath.Dir(path), ".blocklist-backup-*.tmp")
	if err != nil {
		return "", false, err
	}
	backupName := backup.Name()
	if err := backup.Close(); err != nil {
		_ = os.Remove(backupName)
		return "", false, err
	}
	if err := os.Remove(backupName); err != nil {
		return "", false, err
	}
	if err := os.Rename(path, backupName); err != nil {
		return "", false, err
	}
	return backupName, true, nil
}

func (m *Manager) loadSaved(source Source) error {
	dataPath := filepath.Join(m.dir, source.ID+".txt")
	data, err := os.ReadFile(dataPath)
	if err != nil {
		return err
	}
	rules, err := ParseFormat(source.Type, source.Format, bytes.NewReader(data))
	if err != nil {
		return err
	}
	stampPath := filepath.Join(m.dir, source.ID+".last_updated")
	stampBytes, err := os.ReadFile(stampPath)
	if err != nil {
		return err
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(stampBytes)))
	if err != nil {
		return fmt.Errorf("invalid last-updated timestamp: %w", err)
	}
	status := statusFor(source, rules, int64(len(data)), updated.UTC(), "", m.now())
	m.source[source.ID] = sourceRules{source: source, rules: rules, status: status}
	return nil
}

func statusFor(source Source, rules Parsed, size int64, updated time.Time, lastError string, now time.Time) Status {
	count := len(rules.Prefixes) + len(rules.Domains)
	status := Status{ID: source.ID, Type: source.Type, Enabled: source.Enabled, RuleCount: count, Skipped: rules.Skipped, FileSize: size, LastError: lastError, Health: "healthy"}
	if !updated.IsZero() {
		value := updated.UTC()
		status.LastUpdated = &value
		if now.Sub(value) > MaxAge {
			status.Health = "degraded"
		}
	} else {
		status.Health = "error"
	}
	return status
}

func (m *Manager) setError(source Source, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.source[source.ID]
	current.source = source
	current.status.ID = source.ID
	current.status.Type = source.Type
	current.status.Enabled = source.Enabled
	current.status.LastError = err.Error()
	if current.status.LastUpdated == nil {
		current.status.Health = "error"
	} else if m.now().Sub(*current.status.LastUpdated) > MaxAge {
		current.status.Health = "degraded"
	} else {
		current.status.Health = "healthy"
	}
	m.source[source.ID] = current
}

// AddSource registers a configured source; it never permits replacing the
// immutable built-in source.
func (m *Manager) AddSource(source Source) error {
	if err := ValidateSource(source); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.source[source.ID]; exists {
		return fmt.Errorf("blocklist source %q already exists", source.ID)
	}
	m.source[source.ID] = sourceRules{source: source, status: Status{ID: source.ID, Type: source.Type, Enabled: source.Enabled, Health: "error", LastError: "source has not loaded"}}
	if err := m.loadSaved(source); err != nil && !errors.Is(err, os.ErrNotExist) {
		current := m.source[source.ID]
		current.status.LastError = err.Error()
		m.source[source.ID] = current
	}
	return nil
}

// ConfigureSource replaces mutable metadata for an existing extra source while
// retaining its last good rules when the source type remains unchanged.
func (m *Manager) ConfigureSource(source Source) error {
	if err := ValidateSource(source); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	current, exists := m.source[source.ID]
	if !exists {
		return os.ErrNotExist
	}
	if source.Type != current.source.Type || source.Format != current.source.Format {
		data, err := os.ReadFile(filepath.Join(m.dir, source.ID+".txt"))
		if err == nil {
			rules, parseErr := ParseFormat(source.Type, source.Format, bytes.NewReader(data))
			if parseErr != nil {
				return fmt.Errorf("%w: revalidate blocklist %s: %v", ErrInvalidSourceData, source.ID, parseErr)
			}
			current.rules = rules
			current.status.RuleCount = len(rules.Prefixes) + len(rules.Domains)
			current.status.Skipped = rules.Skipped
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read saved blocklist %s: %w", source.ID, err)
		}
	}
	current.source = source
	current.status.Enabled = source.Enabled
	current.status.Type = source.Type
	current.status.LastError = ""
	m.source[source.ID] = current
	return nil
}

// RemoveSource removes a configured source. The built-in source is immutable.
func (m *Manager) RemoveSource(id string) error {
	if id == BuiltinID {
		return fmt.Errorf("built-in source cannot be removed")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.source[id]; !exists {
		return os.ErrNotExist
	}
	delete(m.source, id)
	for _, suffix := range []string{".txt", ".last_updated"} {
		if err := os.Remove(filepath.Join(m.dir, id+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// MatchIP returns the first enabled source that contains an IP address.
func (m *Manager) MatchIP(value string) (string, bool) {
	sources, _ := m.MatchIPDetails(value)
	if len(sources) == 0 {
		return "", false
	}
	return sources[0], true
}

// MatchIPDetails returns all matching enabled sources and the most-specific
// matching range, when one is available.
func (m *Manager) MatchIPDetails(value string) ([]string, string) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return nil, ""
	}
	address = address.WithZone("").Unmap()
	m.mu.RLock()
	defer m.mu.RUnlock()
	sources := make([]string, 0)
	matchedRange := netip.Prefix{}
	for _, id := range sortedSourceIDs(m.source) {
		source := m.source[id]
		if !source.source.Enabled || source.status.Health == "error" || !source.rules.ContainsIP(address) {
			continue
		}
		sources = append(sources, id)
		for _, prefix := range source.rules.Prefixes {
			if prefix.Contains(address) && (!matchedRange.IsValid() || prefix.Bits() > matchedRange.Bits()) {
				matchedRange = prefix
			}
		}
	}
	if matchedRange.IsValid() {
		return sources, matchedRange.Masked().String()
	}
	return sources, ""
}

// MatchDomain returns the first enabled source that contains a domain target.
func (m *Manager) MatchDomain(value string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, id := range sortedSourceIDs(m.source) {
		source := m.source[id]
		if source.source.Enabled && source.status.Health != "error" && source.rules.ContainsDomain(value) {
			return id, true
		}
	}
	return "", false
}

func sortedSourceIDs(sources map[string]sourceRules) []string {
	ids := make([]string, 0, len(sources))
	for id := range sources {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		iBuiltin, jBuiltin := ids[i] == BuiltinID, ids[j] == BuiltinID
		if iBuiltin != jBuiltin {
			return iBuiltin
		}
		return ids[i] < ids[j]
	})
	return ids
}

// Statuses returns a stable, sorted status view.
func (m *Manager) Statuses() []Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]Status, 0, len(m.source))
	for _, source := range m.source {
		status := source.status
		if status.LastUpdated != nil && m.now().Sub(*status.LastUpdated) > MaxAge {
			status.Health = "degraded"
		}
		result = append(result, status)
	}
	sort.Slice(result, func(i, j int) bool {
		iBuiltin, jBuiltin := result[i].ID == BuiltinID, result[j].ID == BuiltinID
		if iBuiltin != jBuiltin {
			return iBuiltin
		}
		return result[i].ID < result[j].ID
	})
	return result
}

// FreshnessFor reports the required health state: error before the first
// successful load, degraded after 72 hours, healthy otherwise.
func FreshnessFor(lastUpdated time.Time, now time.Time) string {
	if lastUpdated.IsZero() {
		return "error"
	}
	if now.Sub(lastUpdated) > MaxAge {
		return "degraded"
	}
	return "healthy"
}

// NormalizeID ensures caller-provided IDs match the safe filename alphabet.
func NormalizeID(value string) (string, error) {
	value = strings.TrimSpace(value)
	if !validID(value) || value == BuiltinID {
		return "", fmt.Errorf("%w: invalid or reserved id", ErrInvalidSource)
	}
	return value, nil
}

// ParseStatusTimestamp parses the one-line UTC RFC3339 sidecar timestamp.
func ParseStatusTimestamp(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(value))
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

// ValidateTimestampFile is exposed for health-check integrations that read
// status directly from disk.
func ValidateTimestampFile(filename string) (time.Time, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return time.Time{}, err
	}
	return ParseStatusTimestamp(string(data))
}

// CanonicalIP converts an IP literal to its unzoned, unmapped canonical form.
func CanonicalIP(value string) (string, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return "", err
	}
	return address.WithZone("").Unmap().String(), nil
}
