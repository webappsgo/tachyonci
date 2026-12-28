package server

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestASCIIAndLogRotationHelpers(t *testing.T) {
	for _, tc := range []struct {
		name, input, format, want string
	}{
		{name: "controls", input: "line\twith\x01control\n", format: "text", want: "line?with?control\n"},
		{name: "unicode text", input: "café\n", format: "text", want: "caf?\n"},
		{name: "unicode JSON", input: "🙂\n", format: "json", want: "\\ud83d\\ude42\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := asciiLogLine(tc.input, tc.format); got != tc.want {
				t.Fatalf("asciiLogLine() = %q, want %q", got, tc.want)
			}
		})
	}

	now := time.Date(2025, time.January, 8, 12, 0, 0, 0, time.UTC)
	for policy, want := range map[string]string{
		"daily": "2025-01-08", "weekly": "2025-02", "monthly": "2025-01", "yearly": "2025",
		"2MB,daily": "2025-01-08", "none": "",
	} {
		if got := logPeriod(policy, now); got != want {
			t.Errorf("logPeriod(%q) = %q, want %q", policy, got, want)
		}
	}
	if got := parseLogSizeBytes("2MB"); got != 2*1024*1024 {
		t.Errorf("parseLogSizeBytes(2MB) = %d", got)
	}
	for _, invalid := range []string{"", "0MB", "-1GB", "2KB", "999999999999999999999GB"} {
		if got := parseLogSizeBytes(invalid); got != 0 {
			t.Errorf("parseLogSizeBytes(%q) = %d, want 0", invalid, got)
		}
	}
	info := logFileInfo{size: 1024 * 1024}
	if !shouldRotateLog(info, 1, "1MB", now, "") {
		t.Error("size threshold did not rotate after exceeding its limit")
	}
	if !shouldRotateLog(info, 0, "daily", now, "2025-01-07") {
		t.Error("daily period change did not rotate")
	}
	if shouldRotateLog(info, 0, "daily", now, "2025-01-08") {
		t.Error("unchanged daily period rotated")
	}
	for policy, want := range map[string]time.Duration{"1d": 24 * time.Hour, "2w": 14 * 24 * time.Hour, "1m": 30 * 24 * time.Hour} {
		if got, err := logRetentionDuration(policy); err != nil || got != want {
			t.Errorf("logRetentionDuration(%q) = (%v, %v), want %v", policy, got, err, want)
		}
	}
	for _, invalid := range []string{"", "0d", "2h", "xd"} {
		if _, err := logRetentionDuration(invalid); err == nil {
			t.Errorf("logRetentionDuration(%q) accepted invalid policy", invalid)
		}
	}
	if firstLogError(nil, io.ErrUnexpectedEOF, os.ErrClosed) != io.ErrUnexpectedEOF || firstLogError(nil, nil) != nil {
		t.Fatal("firstLogError did not return the first non-nil error")
	}
}

type logFileInfo struct{ size int64 }

func (i logFileInfo) Name() string       { return "test" }
func (i logFileInfo) Size() int64        { return i.size }
func (i logFileInfo) Mode() os.FileMode  { return 0o600 }
func (i logFileInfo) ModTime() time.Time { return time.Time{} }
func (i logFileInfo) IsDir() bool        { return false }
func (i logFileInfo) Sys() any           { return nil }

func TestConfiguredFileWriterBuffersAndRotatesCompressedArchives(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewConfiguredFileWriter(dir, "disabled.log", config.LogKindConfig{}); err == nil {
		t.Fatal("disabled log writer was created")
	}
	policy := config.LogKindConfig{Enabled: true, Format: "text", Rotate: "daily", Keep: "forever", Compress: true}
	writer, err := NewConfiguredFileWriter(dir, "server.log", policy)
	if err != nil {
		t.Fatalf("create configured writer: %v", err)
	}
	if n, err := writer.Write([]byte("first\npartial")); err != nil || n != len("first\npartial") {
		t.Fatalf("first writer write = (%d, %v)", n, err)
	}
	if n, err := writer.Write([]byte(" tail\n")); err != nil || n != len(" tail\n") {
		t.Fatalf("second writer write = (%d, %v)", n, err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close configured writer: %v", err)
	}
	current, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil || string(current) != "first\npartial tail\n" {
		t.Fatalf("configured log contents = %q, %v", current, err)
	}

	periodFile := filepath.Join(dir, ".server.log.period")
	if err := os.WriteFile(periodFile, []byte("2025-01-07\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2025, time.January, 8, 12, 0, 0, 0, time.UTC)
	if err := RotateConfiguredLog(dir, "server.log", policy, now); err != nil {
		t.Fatalf("rotate configured log: %v", err)
	}
	archive := filepath.Join(dir, "server.log.20250108T120000.000000000.gz")
	file, err := os.Open(archive)
	if err != nil {
		t.Fatalf("open compressed log archive: %v", err)
	}
	reader, err := gzip.NewReader(file)
	if err != nil {
		_ = file.Close()
		t.Fatalf("read compressed log archive: %v", err)
	}
	contents, readErr := io.ReadAll(reader)
	closeReaderErr := reader.Close()
	closeFileErr := file.Close()
	if readErr != nil || closeReaderErr != nil || closeFileErr != nil || string(contents) != string(current) {
		t.Fatalf("compressed log contents = %q (%v, %v, %v)", contents, readErr, closeReaderErr, closeFileErr)
	}
	if period, err := os.ReadFile(periodFile); err != nil || string(period) != "2025-01-08\n" {
		t.Fatalf("rotated log period = %q, %v", period, err)
	}
}

func TestPruneLogsHonorsCountPeriodAndNonePolicies(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	archives := []struct {
		name string
		date time.Time
	}{
		{name: "app.log.old", date: base},
		{name: "app.log.week2", date: base.AddDate(0, 0, 8)},
		{name: "app.log.week3", date: base.AddDate(0, 0, 15)},
		{name: "other.log.keep", date: base},
	}
	for _, archive := range archives {
		path := filepath.Join(dir, archive.name)
		if err := os.WriteFile(path, []byte("log"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, archive.date, archive.date); err != nil {
			t.Fatal(err)
		}
	}
	if err := pruneLogs(dir, "app.log", "weekly:2", base.AddDate(0, 0, 20)); err != nil {
		t.Fatalf("weekly retention: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "app.log.old")); !os.IsNotExist(err) {
		t.Errorf("old weekly archive still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "app.log.week2")); err != nil {
		t.Errorf("second newest weekly archive was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "other.log.keep")); err != nil {
		t.Errorf("unrelated archive was removed: %v", err)
	}
	if err := pruneLogs(dir, "app.log", "none", base.AddDate(0, 0, 20)); err != nil {
		t.Fatalf("none retention: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "app.log.week2")); !os.IsNotExist(err) {
		t.Errorf("none retention left archive: %v", err)
	}
	if err := pruneLogs(dir, "app.log", "invalid", base); err == nil || !strings.Contains(err.Error(), "invalid log retention") {
		t.Fatalf("invalid retention error = %v", err)
	}
}
