package audit

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

var auditEmailPattern = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

type ChainIssue struct {
	Reason string
	File   string
	Line   int
}

type FileLedger struct {
	mu         sync.Mutex
	dir        string
	path       string
	file       *os.File
	previous   string
	currentDay string
	rotation   string
	retention  string
	compress   bool
	issue      *ChainIssue
	reported   bool
}

type ledgerActor struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

type ledgerTarget struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

type ledgerRecord struct {
	ID       string            `json:"id"`
	Time     string            `json:"time"`
	Event    string            `json:"event"`
	Category string            `json:"category"`
	Severity string            `json:"severity"`
	Actor    ledgerActor       `json:"actor"`
	Target   *ledgerTarget     `json:"target,omitempty"`
	Details  map[string]string `json:"details,omitempty"`
	Result   string            `json:"result"`
	Prev     string            `json:"prev"`
}

func NewFileLedger(dir string) (*FileLedger, error) {
	return NewFileLedgerWithPolicy(dir, "daily", "none", false)
}

func NewFileLedgerWithPolicy(dir, rotation, retention string, compress bool) (*FileLedger, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create audit log directory: %w", err)
	}
	ledger := &FileLedger{dir: dir, path: filepath.Join(dir, "audit.log"), rotation: rotation, retention: retention, compress: compress}
	if err := ledger.load(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(ledger.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	if err := file.Chmod(0o640); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("set audit log permissions: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("sync audit log directory: %w", err)
	}
	data, err := os.ReadFile(ledger.path)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("recheck audit log tail: %w", err)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		if _, err := file.Write([]byte{'\n'}); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("terminate incomplete audit line: %w", err)
		}
		if err := file.Sync(); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("sync audit line terminator: %w", err)
		}
	}
	ledger.file = file
	if err := ledger.rotateIfNeeded(time.Now().UTC()); err != nil {
		if ledger.file != nil {
			_ = ledger.file.Close()
		}
		ledger.file = nil
		return nil, fmt.Errorf("rotate stale audit log: %w", err)
	}
	return ledger, nil
}

func (l *FileLedger) load() error {
	anchorPath := filepath.Join(l.dir, "audit.anchor")
	anchor, err := os.ReadFile(anchorPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read audit anchor: %w", err)
	}
	hasAnchor := err == nil
	if hasAnchor {
		l.previous = strings.TrimSpace(string(anchor))
		if !validHash(l.previous) {
			l.issue = &ChainIssue{Reason: "anchor_mismatch", File: filepath.Base(anchorPath), Line: 1}
			l.previous = zeroHash
		}
	} else {
		l.previous = zeroHash
	}
	data, err := os.ReadFile(l.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read audit log: %w", err)
	}
	if errors.Is(err, os.ErrNotExist) || len(data) == 0 {
		if tail, tailErr := os.ReadFile(filepath.Join(l.dir, "audit.tail")); tailErr == nil {
			tailHash := strings.TrimSpace(string(tail))
			if !validHash(tailHash) || (hasAnchor && tailHash != l.previous) || (!hasAnchor && tailHash != zeroHash) {
				l.setIssue("tail_mismatch", 0)
			}
		} else if !errors.Is(tailErr, os.ErrNotExist) {
			return fmt.Errorf("read audit tail checkpoint: %w", tailErr)
		}
		l.currentDay = time.Now().UTC().Format("2006-01-02")
		return nil
	}
	expected := l.previous
	lineNumber := 0
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	for scanner.Scan() {
		lineNumber++
		line := append([]byte(nil), scanner.Bytes()...)
		var record ledgerRecord
		if err := json.Unmarshal(line, &record); err != nil {
			l.setIssue("hash_mismatch", lineNumber)
		} else {
			if lineNumber == 1 && !hasAnchor && record.Prev != zeroHash {
				l.setIssue("anchor_missing", lineNumber)
			}
			if record.Prev != expected {
				l.setIssue("hash_mismatch", lineNumber)
			}
			if parsedTime, err := time.Parse(time.RFC3339Nano, record.Time); err == nil {
				l.currentDay = parsedTime.UTC().Format("2006-01-02")
			} else {
				l.setIssue("hash_mismatch", lineNumber)
			}
		}
		hash := sha256.Sum256(line)
		expected = hex.EncodeToString(hash[:])
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("verify audit log: %w", err)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		l.setIssue("line_termination", lineNumber)
	}
	if l.issue != nil {
		scan := bufio.NewScanner(strings.NewReader(string(data)))
		scan.Buffer(make([]byte, 4096), 4*1024*1024)
		want := fmt.Sprintf("reason=%s file=%s line=%d", l.issue.Reason, l.issue.File, l.issue.Line)
		for scan.Scan() {
			var record ledgerRecord
			if json.Unmarshal(scan.Bytes(), &record) == nil && record.Event == "security.audit_chain_broken" && record.Details["message"] == want {
				l.reported = true
				break
			}
		}
	}
	tail, tailErr := os.ReadFile(filepath.Join(l.dir, "audit.tail"))
	if tailErr != nil {
		if errors.Is(tailErr, os.ErrNotExist) {
			l.setIssue("checkpoint_missing", lineNumber)
		} else {
			return fmt.Errorf("read audit tail checkpoint: %w", tailErr)
		}
	} else if strings.TrimSpace(string(tail)) != expected {
		l.setIssue("tail_mismatch", lineNumber)
	}
	l.previous = expected
	if lineNumber == 0 {
		l.currentDay = time.Now().UTC().Format("2006-01-02")
	}
	return nil
}

func (l *FileLedger) setIssue(reason string, line int) {
	if l.issue == nil || l.reported {
		l.issue = &ChainIssue{Reason: reason, File: filepath.Base(l.path), Line: line}
		l.reported = false
	}
}

func (l *FileLedger) ChainIssue() *ChainIssue {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.issue == nil {
		return nil
	}
	issue := *l.issue
	return &issue
}

func (l *FileLedger) ClaimChainIssue() *ChainIssue {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.issue == nil || l.reported {
		return nil
	}
	l.reported = true
	issue := *l.issue
	return &issue
}

func (l *FileLedger) Append(event *AuditEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if event == nil {
		return errors.New("audit event is nil")
	}
	if l.file == nil {
		return errors.New("audit ledger is closed")
	}
	now := event.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := l.rotateIfNeeded(now); err != nil {
		return err
	}
	id, err := newULID(now)
	if err != nil {
		return fmt.Errorf("create audit event id: %w", err)
	}
	now = now.UTC().Truncate(time.Millisecond)
	actor := ledgerActor{Type: event.ActorType, ID: maskAuditEmails(event.ActorID)}
	if actor.Type == "" {
		switch {
		case event.UserID > 0:
			actor.Type = "user"
			actor.ID = fmt.Sprint(event.UserID)
		case event.Username == "anonymous":
			actor.Type = "anonymous"
		case isSystemActor(event.Username), event.Username == "":
			actor.Type = "system"
		default:
			actor.Type = "admin"
			actor.ID = maskAuditEmails(event.Username)
		}
	}
	record := ledgerRecord{
		ID: id, Time: now.Format("2006-01-02T15:04:05.000Z"), Event: event.Action, Category: event.Category,
		Severity: event.Severity, Actor: actor,
		Result: "failure", Prev: l.previous,
	}
	if event.Success {
		record.Result = "success"
	}
	if event.IPAddress != "" {
		record.Actor.IP = event.IPAddress
	}
	if event.UserAgent != "" {
		record.Actor.UserAgent = event.UserAgent
	}
	if event.Resource != "" {
		record.Target = &ledgerTarget{Type: event.Resource}
		if event.ResourceID > 0 {
			record.Target.ID = fmt.Sprint(event.ResourceID)
		}
	}
	if event.Details != "" || event.Error != "" {
		record.Details = make(map[string]string, 2)
		if event.Details != "" {
			record.Details["message"] = maskAuditEmails(event.Details)
		}
		if event.Error != "" {
			record.Details["error"] = maskAuditEmails(event.Error)
		}
	}
	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	line = append(asciiJSON(line), '\n')
	if _, err := l.file.Write(line); err != nil {
		return fmt.Errorf("append audit event: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("sync audit event: %w", err)
	}
	line = line[:len(line)-1]
	hash := sha256.Sum256(line)
	newPrevious := hex.EncodeToString(hash[:])
	if err := writeCheckpoint(l.dir, newPrevious); err != nil {
		return fmt.Errorf("checkpoint audit event: %w", err)
	}
	l.previous = newPrevious
	event.Timestamp = now
	event.AuditID = id
	return nil
}

func asciiJSON(data []byte) []byte {
	var result strings.Builder
	for _, char := range string(data) {
		if char <= 0x7e {
			result.WriteRune(char)
			continue
		}
		if char <= 0xffff {
			_, _ = fmt.Fprintf(&result, "\\u%04x", char)
			continue
		}
		value := char - 0x10000
		_, _ = fmt.Fprintf(&result, "\\u%04x\\u%04x", 0xd800+(value>>10), 0xdc00+(value&0x3ff))
	}
	return []byte(result.String())
}

func (l *FileLedger) Rotate(now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return errors.New("audit ledger is closed")
	}
	return l.rotateIfNeeded(now.UTC())
}

func isSystemActor(actor string) bool {
	switch strings.ToLower(strings.TrimSpace(actor)) {
	case "system", "scheduler", "server":
		return true
	default:
		return false
	}
}

func maskAuditEmails(value string) string {
	return auditEmailPattern.ReplaceAllStringFunc(value, func(email string) string {
		parts := strings.SplitN(email, "@", 2)
		local := parts[0]
		if len(local) > 1 {
			local = local[:1] + "***" + local[len(local)-1:]
		} else {
			local += "***"
		}
		domainParts := strings.Split(parts[1], ".")
		if len(domainParts) > 1 {
			label := domainParts[0]
			if len(label) > 1 {
				label = label[:1] + "***"
			} else {
				label += "***"
			}
			domainParts[0] = label
		}
		return local + "@" + strings.Join(domainParts, ".")
	})
}

func (l *FileLedger) rotateIfNeeded(now time.Time) error {
	day := now.UTC().Format("2006-01-02")
	info, err := l.file.Stat()
	if err != nil {
		return err
	}
	if !l.shouldRotate(info, now) {
		return nil
	}
	if info.Size() == 0 {
		l.currentDay = day
		return nil
	}
	if err := l.verifyCurrent(); err != nil {
		return err
	}
	if err := l.file.Sync(); err != nil {
		return err
	}
	if err := l.file.Close(); err != nil {
		return err
	}
	if err := writeAnchor(l.dir, l.previous); err != nil {
		return err
	}
	archivePath := filepath.Join(l.dir, "audit.log."+l.currentDay)
	if _, err := os.Stat(archivePath); err == nil {
		archivePath += "." + now.UTC().Format("150405.000000000")
	}
	if err := os.Rename(l.path, archivePath); err != nil {
		return err
	}
	if l.compress {
		if err := compressAuditArchive(archivePath); err != nil {
			return err
		}
	}
	if err := l.pruneArchives(now); err != nil {
		return err
	}
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	if err := file.Chmod(0o640); err != nil {
		_ = file.Close()
		return err
	}
	l.file = file
	l.currentDay = day
	if err := syncDirectory(l.dir); err != nil {
		return err
	}
	return nil
}

func (l *FileLedger) shouldRotate(info os.FileInfo, now time.Time) bool {
	previousDay, err := time.Parse("2006-01-02", l.currentDay)
	if err != nil {
		previousDay = info.ModTime().UTC()
	}
	for _, part := range strings.Split(strings.ToLower(strings.TrimSpace(l.rotation)), ",") {
		switch strings.TrimSpace(part) {
		case "never":
			continue
		case "daily":
			if previousDay.Format("2006-01-02") != now.UTC().Format("2006-01-02") {
				return true
			}
		case "weekly":
			y1, w1 := previousDay.ISOWeek()
			y2, w2 := now.UTC().ISOWeek()
			if y1 != y2 || w1 != w2 {
				return true
			}
		case "monthly":
			if previousDay.Format("2006-01") != now.UTC().Format("2006-01") {
				return true
			}
		case "yearly":
			if previousDay.Year() != now.UTC().Year() {
				return true
			}
		default:
			if size := auditSizeLimit(part); size > 0 && info.Size() >= size {
				return true
			}
		}
	}
	return false
}

func auditSizeLimit(value string) int64 {
	value = strings.ToUpper(strings.TrimSpace(value))
	var multiplier int64
	if strings.HasSuffix(value, "GB") {
		multiplier, value = 1024*1024*1024, strings.TrimSuffix(value, "GB")
	} else if strings.HasSuffix(value, "MB") {
		multiplier, value = 1024*1024, strings.TrimSuffix(value, "MB")
	} else {
		return 0
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 1 || n > int64(^uint64(0)>>1)/multiplier {
		return 0
	}
	return n * multiplier
}

func compressAuditArchive(path string) error {
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	target, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		_ = source.Close()
		return err
	}
	writer := gzip.NewWriter(target)
	_, copyErr := io.Copy(writer, source)
	gzipErr, targetErr, sourceErr := writer.Close(), target.Close(), source.Close()
	if copyErr != nil || gzipErr != nil || targetErr != nil || sourceErr != nil {
		_ = os.Remove(path + ".gz")
		for _, failure := range []error{copyErr, gzipErr, targetErr, sourceErr} {
			if failure != nil {
				return failure
			}
		}
	}
	return os.Remove(path)
}

func (l *FileLedger) pruneArchives(now time.Time) error {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return err
	}
	var archives []os.FileInfo
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "audit.log.") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		archives = append(archives, info)
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].ModTime().After(archives[j].ModTime()) })
	switch strings.ToLower(strings.TrimSpace(l.retention)) {
	case "", "none":
		return removeAuditArchives(l.dir, archives)
	case "forever":
		return nil
	}
	retention := strings.ToLower(strings.TrimSpace(l.retention))
	if strings.HasPrefix(retention, "weekly:") || strings.HasPrefix(retention, "monthly:") {
		return pruneAuditArchivesByPeriod(l.dir, archives, retention)
	}
	if count, err := strconv.Atoi(l.retention); err == nil {
		if count < 0 {
			return fmt.Errorf("invalid audit retention %q", l.retention)
		}
		if count < len(archives) {
			return removeAuditArchives(l.dir, archives[count:])
		}
		return nil
	}
	duration, err := auditRetentionDuration(l.retention)
	if err != nil {
		return err
	}
	for _, archive := range archives {
		if now.Sub(archive.ModTime()) > duration {
			if err := os.Remove(filepath.Join(l.dir, archive.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func pruneAuditArchivesByPeriod(dir string, archives []os.FileInfo, retention string) error {
	parts := strings.SplitN(retention, ":", 2)
	count, err := strconv.Atoi(parts[1])
	if err != nil || count < 1 {
		return fmt.Errorf("invalid audit retention %q", retention)
	}
	periods := make(map[string]struct{})
	keep := make(map[string]struct{})
	for _, archive := range archives {
		period := archive.ModTime().UTC().Format("2006-01")
		if parts[0] == "weekly" {
			year, week := archive.ModTime().UTC().ISOWeek()
			period = fmt.Sprintf("%04d-%02d", year, week)
		}
		if _, found := periods[period]; !found {
			if len(periods) < count {
				keep[period] = struct{}{}
			}
			periods[period] = struct{}{}
		}
	}
	for _, archive := range archives {
		period := archive.ModTime().UTC().Format("2006-01")
		if parts[0] == "weekly" {
			year, week := archive.ModTime().UTC().ISOWeek()
			period = fmt.Sprintf("%04d-%02d", year, week)
		}
		if _, found := keep[period]; !found {
			if err := os.Remove(filepath.Join(dir, archive.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func auditRetentionDuration(value string) (time.Duration, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) < 2 {
		return 0, fmt.Errorf("invalid audit retention %q", value)
	}
	n, err := strconv.Atoi(value[:len(value)-1])
	if err != nil || n < 1 {
		return 0, fmt.Errorf("invalid audit retention %q", value)
	}
	switch value[len(value)-1] {
	case 'd':
		return time.Duration(n) * 24 * time.Hour, nil
	case 'w':
		return time.Duration(n) * 7 * 24 * time.Hour, nil
	case 'm':
		return time.Duration(n) * 30 * 24 * time.Hour, nil
	default:
		return 0, fmt.Errorf("invalid audit retention %q", value)
	}
}

func removeAuditArchives(dir string, archives []os.FileInfo) error {
	for _, archive := range archives {
		if err := os.Remove(filepath.Join(dir, archive.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (l *FileLedger) verifyCurrent() error {
	data, err := os.ReadFile(l.path)
	if err != nil {
		return err
	}
	anchor, err := os.ReadFile(filepath.Join(l.dir, "audit.anchor"))
	expected := zeroHash
	hasAnchor := err == nil
	if err == nil {
		expected = strings.TrimSpace(string(anchor))
		if !validHash(expected) {
			l.setIssue("anchor_mismatch", 1)
			expected = zeroHash
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		raw := append([]byte(nil), scanner.Bytes()...)
		var record ledgerRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			l.setIssue("hash_mismatch", line)
		} else {
			if line == 1 && !hasAnchor && record.Prev != zeroHash {
				l.setIssue("anchor_missing", line)
			}
			if record.Prev != expected {
				l.setIssue("hash_mismatch", line)
			}
		}
		hash := sha256.Sum256(raw)
		expected = hex.EncodeToString(hash[:])
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		l.setIssue("line_termination", line)
	}
	tail, err := os.ReadFile(filepath.Join(l.dir, "audit.tail"))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		l.setIssue("checkpoint_missing", line)
	} else if strings.TrimSpace(string(tail)) != expected {
		l.setIssue("tail_mismatch", line)
	}
	l.previous = expected
	return nil
}

func writeAnchor(dir, hash string) error {
	return writePrivateHash(dir, "audit.anchor", ".audit-anchor-*", hash)
}

func writeCheckpoint(dir, hash string) error {
	return writePrivateHash(dir, "audit.tail", ".audit-tail-*", hash)
}

func writePrivateHash(dir, name, pattern, hash string) error {
	temporary, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	tempPath := temporary.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := io.WriteString(temporary, hash+"\n"); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func validHash(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func newULID(now time.Time) (string, error) {
	var value [16]byte
	millis := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		value[i] = byte(millis)
		millis >>= 8
	}
	if _, err := rand.Read(value[6:]); err != nil {
		return "", err
	}
	encoding := base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)
	return encoding.EncodeToString(value[:]), nil
}

func (l *FileLedger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	syncErr := l.file.Sync()
	closeErr := l.file.Close()
	l.file = nil
	if syncErr != nil {
		return fmt.Errorf("sync audit log on close: %w", syncErr)
	}
	return closeErr
}
