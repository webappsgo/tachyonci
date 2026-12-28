package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func auditLedgerTestDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), "webappsgo", "tachyonci")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "audit-ledger-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestFileLedgerAppendsVerifiableJSONLinesAndCheckpoint(t *testing.T) {
	dir := auditLedgerTestDir(t)
	ledger, err := NewFileLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	event := &AuditEvent{Timestamp: time.Date(2026, 11, 26, 12, 0, 0, 123000000, time.UTC), Username: "operator", UserID: 1, Action: "admin.login", Category: "authentication", Severity: "info", Resource: "session", IPAddress: "192.0.2.10", Success: true}
	if err := ledger.Append(event); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	for path, wantMode := range map[string]os.FileMode{
		filepath.Join(dir, "audit.log"):  0o640,
		filepath.Join(dir, "audit.tail"): 0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", filepath.Base(path), err)
		}
		if got := info.Mode().Perm(); got != wantMode {
			t.Errorf("%s mode = %#o, want %#o", filepath.Base(path), got, wantMode)
		}
	}
	file, err := os.Open(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		_ = file.Close()
		t.Fatalf("audit log has no record: %v", scanner.Err())
	}
	line := append([]byte(nil), scanner.Bytes()...)
	if scanner.Scan() {
		_ = file.Close()
		t.Fatal("expected one audit record")
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	var record ledgerRecord
	if err := json.Unmarshal(line, &record); err != nil {
		t.Fatal(err)
	}
	if len(record.ID) != 26 || record.Time != "2026-11-26T12:00:00.123Z" || record.Prev != zeroHash || record.Category != "authentication" || record.Severity != "info" || record.Result != "success" || record.Actor.Type != "user" || record.Actor.ID != "1" {
		t.Fatalf("audit record is missing required fields: %+v", record)
	}
	hash := sha256.Sum256(line)
	checkpoint, err := os.ReadFile(filepath.Join(dir, "audit.tail"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(checkpoint)) != hex.EncodeToString(hash[:]) {
		t.Fatal("tail checkpoint does not match the serialized line hash")
	}
	reopened, err := NewFileLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	if issue := reopened.ChainIssue(); issue != nil {
		t.Fatalf("valid chain reported an issue: %+v", issue)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFileLedgerMasksEmailAddressesInActorAndDetails(t *testing.T) {
	dir := auditLedgerTestDir(t)
	ledger, err := NewFileLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Append(&AuditEvent{Username: "jane.doe@example.com", Action: "user.update", Category: "user", Severity: "info", Details: "contact=jane.doe@example.com", Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "jane.doe@example.com") || !strings.Contains(string(data), "j***e@e***.com") {
		t.Fatalf("audit log email masking is incorrect: %s", data)
	}
}

func TestFileLedgerDetectsTamperedCurrentTail(t *testing.T) {
	dir := auditLedgerTestDir(t)
	ledger, err := NewFileLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Append(&AuditEvent{Action: "user.login", Category: "authentication", Severity: "info", Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.log")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(data), `"event":"user.login"`, `"event":"user.logut"`, 1)
	if changed == string(data) {
		t.Fatal("could not prepare audit tail tampering")
	}
	if err := os.WriteFile(path, []byte(changed), 0o640); err != nil {
		t.Fatal(err)
	}
	ledger, err = NewFileLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ledger.Close() }()
	issue := ledger.ClaimChainIssue()
	if issue == nil || issue.Reason != "tail_mismatch" || issue.Line != 1 {
		t.Fatalf("tampered tail issue = %+v, want tail_mismatch at line 1", issue)
	}
	if again := ledger.ClaimChainIssue(); again != nil {
		t.Fatalf("chain issue was claimable more than once: %+v", again)
	}
}

func TestFileLedgerDailyRotationKeepsAnchorAndDeletesOldFile(t *testing.T) {
	dir := auditLedgerTestDir(t)
	ledger, err := NewFileLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	firstTime := time.Date(2026, 11, 25, 23, 59, 0, 0, time.UTC)
	if err := ledger.Append(&AuditEvent{Timestamp: firstTime, Action: "user.login", Category: "authentication", Severity: "info", Success: true}); err != nil {
		t.Fatal(err)
	}
	firstLine, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	firstHash := sha256.Sum256([]byte(strings.TrimSuffix(string(firstLine), "\n")))
	secondTime := firstTime.Add(24 * time.Hour)
	if err := ledger.Append(&AuditEvent{Timestamp: secondTime, Action: "settings.update", Category: "configuration", Severity: "info", Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log.2026-11-25")); !os.IsNotExist(err) {
		t.Fatalf("rotated log exists with keep:none: stat error = %v", err)
	}
	anchor, err := os.ReadFile(filepath.Join(dir, "audit.anchor"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(anchor)) != hex.EncodeToString(firstHash[:]) {
		t.Fatal("rotation anchor does not match the last hash of the closed file")
	}
	active, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var record ledgerRecord
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(active))), &record); err != nil {
		t.Fatal(err)
	}
	if record.Prev != strings.TrimSpace(string(anchor)) {
		t.Fatalf("first rotated event prev = %q, want anchor %q", record.Prev, strings.TrimSpace(string(anchor)))
	}
	ledger, err = NewFileLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	if issue := ledger.ChainIssue(); issue != nil {
		t.Fatalf("rotated chain reported an issue: %+v", issue)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFileLedgerConfiguredRetentionAndCompression(t *testing.T) {
	dir := auditLedgerTestDir(t)
	ledger, err := NewFileLedgerWithPolicy(dir, "daily", "1", true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := ledger.Append(&AuditEvent{Timestamp: now.Add(-48 * time.Hour), Action: "user.login", Category: "authentication", Severity: "info", Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Append(&AuditEvent{Timestamp: now, Action: "settings.update", Category: "configuration", Severity: "info", Success: true}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	archives := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "audit.log.") && strings.HasSuffix(entry.Name(), ".gz") {
			archives++
		}
	}
	if archives != 1 {
		t.Fatalf("compressed archive count = %d, want 1", archives)
	}
	ledger, err = NewFileLedgerWithPolicy(dir, "daily", "1", true)
	if err != nil {
		t.Fatalf("reopen ledger after rotation: %v", err)
	}
	if issue := ledger.ChainIssue(); issue != nil {
		t.Fatalf("active chain after rotation reports issue: %+v", issue)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFileLedgerWritesASCIIJSONWithoutChangingEventValues(t *testing.T) {
	dir := auditLedgerTestDir(t)
	ledger, err := NewFileLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	event := &AuditEvent{Timestamp: time.Now().UTC(), Action: "settings.update", Category: "configuration", Severity: "info", Details: "café 🔐", Success: true}
	if err := ledger.Append(event); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range data {
		if value > 0x7f {
			t.Fatalf("audit log contains non-ASCII byte %#x", value)
		}
	}
	var record ledgerRecord
	if err := json.Unmarshal(bytes.TrimSpace(data), &record); err != nil {
		t.Fatalf("decode escaped audit JSON: %v", err)
	}
	if record.Details["message"] != event.Details {
		t.Fatalf("decoded message = %q, want %q", record.Details["message"], event.Details)
	}
}
