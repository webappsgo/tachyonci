package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

func TestParseSecurityExportOptions(t *testing.T) {
	options, err := parseSecurityExportOptions([]string{"--output", "report.asc", "--token-file", "token"})
	if err != nil || options.output != "report.asc" || options.tokenFile != "token" {
		t.Fatalf("security export options = %+v, error = %v", options, err)
	}
	for _, args := range [][]string{{"--output"}, {"--output", ""}, {"--output", "one", "--output", "two"}, {"--unknown", "value"}} {
		if _, err := parseSecurityExportOptions(args); err == nil {
			t.Errorf("accepted invalid security export options %q", args)
		}
	}
}

func TestValidSecurityReportTrackingID(t *testing.T) {
	if !validSecurityReportTrackingID("sec_0123456789abcdef") {
		t.Fatal("valid security report tracking ID was rejected")
	}
	for _, value := range []string{"", "sec_0123456789abcde", "sec_0123456789abcdeg", "sec_0123456789ABCDEF", "../0123456789abcdef"} {
		if validSecurityReportTrackingID(value) {
			t.Errorf("invalid security report tracking ID %q was accepted", value)
		}
	}
}

func TestWriteSecurityExportWritesExactCiphertext(t *testing.T) {
	ciphertext := []byte{0x00, 0x01, 0x02, 0xfd, 0xfe, 0xff}
	var stdout bytes.Buffer
	if err := writeSecurityExport("-", ciphertext, &stdout); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stdout.Bytes(), ciphertext) {
		t.Fatalf("stdout export = %v, want %v", stdout.Bytes(), ciphertext)
	}
	filename := filepath.Join(t.TempDir(), "nested", "sec_0123456789abcdef.asc")
	if err := writeSecurityExport(filename, ciphertext, &stdout); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filename)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("export permissions = %04o; want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(filename)
	if err != nil || !bytes.Equal(data, ciphertext) {
		t.Fatalf("file export = %v, %v; want %v", data, err, ciphertext)
	}
	if err := writeSecurityExport(filename, []byte("replacement"), &stdout); err == nil {
		t.Fatal("security report export overwrote an existing file")
	}
}

func TestWriteSecurityExportClassifiesStdoutFailuresAsIOErrors(t *testing.T) {
	writeErr := errors.New("pipe closed")
	for _, test := range []struct {
		name   string
		stdout io.Writer
	}{
		{name: "unavailable"},
		{name: "write failure", stdout: failingSecurityExportWriter{err: writeErr}},
		{name: "short write", stdout: shortSecurityExportWriter{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := writeSecurityExport("-", []byte("ciphertext"), test.stdout)
			if err == nil {
				t.Fatal("writeSecurityExport() succeeded")
			}
			if code := ExitCode(err); code != 74 {
				t.Fatalf("ExitCode(%v) = %d, want 74", err, code)
			}
			if test.name == "write failure" && !errors.Is(err, writeErr) {
				t.Fatalf("write error %v does not wrap %v", err, writeErr)
			}
		})
	}
}

type failingSecurityExportWriter struct {
	err error
}

func (w failingSecurityExportWriter) Write([]byte) (int, error) {
	return 0, w.err
}

type shortSecurityExportWriter struct{}

func (shortSecurityExportWriter) Write(data []byte) (int, error) {
	return len(data) - 1, nil
}

func TestRecordSecurityReportExportAuditsTrackingIDOnly(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service := audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: true})
	actor := pgpCLIActor{id: "cli:root"}
	if err := recordSecurityReportExport(ctx, service, actor, "sec_0123456789abcdef", true, nil); err != nil {
		t.Fatal(err)
	}
	var action, details string
	var success bool
	if err := db.QueryRow(ctx, "SELECT action, details, success FROM audit_log WHERE action = ?", "security.report_exported").Scan(&action, &details, &success); err != nil {
		t.Fatal(err)
	}
	if action != "security.report_exported" || details != "tracking_id=sec_0123456789abcdef" || !success {
		t.Fatalf("export audit = %q %q %v", action, details, success)
	}
	if err := recordSecurityReportExport(ctx, service, actor, "sec_0123456789abcdef", false, context.DeadlineExceeded); err == nil {
		t.Fatal("failed export audit omitted its operation error")
	}
	var failed bool
	if err := db.QueryRow(ctx, "SELECT success FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1", "security.report_exported").Scan(&failed); err != nil || failed {
		t.Fatalf("failed export audit = %v, %v", failed, err)
	}
}

func TestRunMaintenanceSecurityExportsStoredEncryptedReport(t *testing.T) {
	if !isElevated() {
		t.Skip("security report export requires an elevated CLI actor or server token")
	}
	setupMaintenanceTestConfig(t)
	appConfig, err := config.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	reports, err := securityreports.NewService(securityreports.NewSQLRepositoryWithDatabase(db), appConfig.EncryptionKey)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	trackingID, _, err := reports.Submit(ctx, 123, securityreports.Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "authentication", Severity: "high",
		Summary: "Encrypted export regression", Reproduction: "Step one", Impact: "Account access",
		CreditPreference: "no", DisclosureAgreed: true,
	}, securityreports.RequestMetadata{Timestamp: time.Now().UTC()})
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	stored, err := reports.GetEncrypted(ctx, trackingID)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(t.TempDir(), trackingID+".asc")
	if err := runMaintenanceSecurity([]string{"export", trackingID, "--output", filename}); err != nil {
		t.Fatalf("runMaintenanceSecurity() error = %v", err)
	}
	exported, err := os.ReadFile(filename)
	if err != nil || !bytes.Equal(exported, stored.BodyEncrypted) {
		t.Fatalf("exported report = %v, %v; want original encrypted body", exported, err)
	}
	db, err = database.New(ctx, appConfig.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var details string
	if err := db.QueryRow(ctx, "SELECT details FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1", "security.report_exported").Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(details, "tracking_id="+trackingID) || strings.Contains(details, "Encrypted export regression") {
		t.Fatalf("export audit details = %q", details)
	}
}
