package executor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	projectconfig "github.com/webappsgo/tachyonci/src/config"
)

func writeScannerDatabaseFixture(t *testing.T, root string, updated, next time.Time) {
	t.Helper()
	for _, directory := range []string{trivyDatabaseDirectory, trivyJavaDirectory} {
		path := filepath.Join(root, directory)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		metadata, err := json.Marshal(trivyDBMetadata{Version: 2, UpdatedAt: updated, NextUpdate: next})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "metadata.json"), metadata, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "trivy.db"), []byte("database"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScannerDatabaseValidationFreshnessAndRefreshStaging(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	root := t.TempDir()
	securityDir := filepath.Join(root, "security", "trivy")
	writeScannerDatabaseFixture(t, securityDir, now.Add(-time.Hour), now.Add(24*time.Hour))
	if err := validateScannerDatabase(securityDir); err != nil {
		t.Fatalf("validateScannerDatabase() error = %v", err)
	}
	if !scannerDBFresh(securityDir) {
		t.Fatal("scannerDBFresh() = false for current database")
	}
	if err := writeDatasetMarker(filepath.Join(securityDir, ".last_updated"), now); err != nil {
		t.Fatal(err)
	}
	if got := trivyDatasetStatus(securityDir); got != "ok" {
		t.Fatalf("trivyDatasetStatus() = %q, want ok", got)
	}
	builds := projectconfig.BuildExecutionConfig{}
	if err := refreshScannerDatabase(context.Background(), builds, trivyDBRepository, root); err != nil {
		t.Fatalf("refreshScannerDatabase() using fresh database = %v", err)
	}
	for _, path := range []string{
		filepath.Join(root, "security", "trivy", "db", "trivy.db"),
		filepath.Join(root, "builds", "db", "java-db", "metadata.json"),
		filepath.Join(root, "security", "trivy", ".last_updated"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("expected staged database path %q: %v", path, err)
		}
	}
	if err := refreshScannerDatabase(context.Background(), builds, "https://example.invalid/db", root); err == nil {
		t.Fatal("refreshScannerDatabase() accepted an unsupported data source")
	}
	if err := os.Remove(filepath.Join(root, "security", "trivy", "db", "trivy.db")); err != nil {
		t.Fatal(err)
	}
	if err := validateScannerDatabase(securityDir); err == nil {
		t.Fatal("validateScannerDatabase() accepted a database with a missing data file")
	}
}

func TestScannerDatabaseStatusReportsInvalidAndStaleData(t *testing.T) {
	root := t.TempDir()
	if got := nvdDatasetStatus(filepath.Join(root, "missing")); got != "error" {
		t.Fatalf("missing NVD status = %q, want error", got)
	}
	nvdDir := filepath.Join(root, "security", "cve")
	if err := os.MkdirAll(nvdDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvdDir, "nvd.json"), []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := nvdDatasetStatus(nvdDir); got != "error" {
		t.Fatalf("empty NVD status = %q, want error", got)
	}
	if err := os.WriteFile(filepath.Join(nvdDir, "nvd.json"), []byte(`[{"id":"CVE-2026-1234"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeDatasetMarker(filepath.Join(nvdDir, ".last_updated"), time.Now().Add(-73*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := nvdDatasetStatus(nvdDir); got != "degraded" {
		t.Fatalf("stale NVD status = %q, want degraded", got)
	}
	if got := CVEDatasetHealth(root, false); len(got) != 1 || got[0].Key != "cve_nvd" {
		t.Fatalf("disabled Trivy health checks = %+v", got)
	}
	if got := CVEDatasetHealth(root, true); len(got) != 2 || got[1].Key != "trivy_db" {
		t.Fatalf("enabled Trivy health checks = %+v", got)
	}
	trivyDir := filepath.Join(root, "security", "trivy")
	writeScannerDatabaseFixture(t, trivyDir, time.Now().Add(-73*time.Hour), time.Now().Add(24*time.Hour))
	if err := writeDatasetMarker(filepath.Join(trivyDir, ".last_updated"), time.Now().Add(-73*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := trivyDatasetStatus(trivyDir); got != "degraded" {
		t.Fatalf("stale Trivy status = %q, want degraded", got)
	}
	if err := os.WriteFile(filepath.Join(trivyDir, "db", "metadata.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := trivyDatasetStatus(trivyDir); got != "error" {
		t.Fatalf("invalid Trivy metadata status = %q, want error", got)
	}
}

func TestTrivyLayerExtractionAcceptsOnlySafeRequiredEntries(t *testing.T) {
	tests := []struct {
		name    string
		entries []tarEntry
		wantErr bool
	}{
		{name: "valid", entries: []tarEntry{{name: "db/trivy.db", data: []byte("db")}, {name: "db/metadata.json", data: []byte("{}")}}},
		{name: "unsafe path", entries: []tarEntry{{name: "../trivy.db", data: []byte("db")}, {name: "metadata.json", data: []byte("{}")}}, wantErr: true},
		{name: "unexpected entry", entries: []tarEntry{{name: "trivy.db", data: []byte("db")}, {name: "metadata.json", data: []byte("{}")}, {name: "secret", data: []byte("x")}}, wantErr: true},
		{name: "missing required entry", entries: []tarEntry{{name: "trivy.db", data: []byte("db")}}, wantErr: true},
		{name: "duplicate file", entries: []tarEntry{{name: "trivy.db", data: []byte("db")}, {name: "trivy.db", data: []byte("db2")}, {name: "metadata.json", data: []byte("{}")}}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			destination := t.TempDir()
			err := extractTrivyLayer(makeTrivyLayer(t, test.entries), destination)
			if (err != nil) != test.wantErr {
				t.Fatalf("extractTrivyLayer() error = %v, wantErr %t", err, test.wantErr)
			}
			if err == nil {
				for _, name := range []string{"trivy.db", "metadata.json"} {
					if _, statErr := os.Stat(filepath.Join(destination, name)); statErr != nil {
						t.Errorf("required extracted file %q missing: %v", name, statErr)
					}
				}
			}
		})
	}
	if err := extractTrivyLayer(strings.NewReader("not gzip"), t.TempDir()); err == nil {
		t.Fatal("extractTrivyLayer() accepted malformed gzip data")
	}
}

type tarEntry struct {
	name string
	data []byte
}

func makeTrivyLayer(t *testing.T, entries []tarEntry) io.Reader {
	t.Helper()
	var compressed bytes.Buffer
	gzipWriter := gzip.NewWriter(&compressed)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		if err := tarWriter.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o600, Size: int64(len(entry.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(compressed.Bytes())
}

func TestOCIChallengeAndBearerTokenValidation(t *testing.T) {
	challenge, err := parseOCIChallenge(`Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:aquasecurity/trivy-db:pull"`)
	if err != nil || challenge.Realm != "https://ghcr.io/token" || challenge.Service != "ghcr.io" {
		t.Fatalf("parseOCIChallenge() = %+v, %v", challenge, err)
	}
	for _, header := range []string{"Basic abc", `Bearer realm="http://ghcr.io/token",scope="x"`, `Bearer realm="https://evil.example/token",scope="x"`, `Bearer realm="https://ghcr.io/token"`} {
		if _, err := parseOCIChallenge(header); err == nil {
			t.Errorf("parseOCIChallenge(%q) succeeded", header)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("scope") != "repository:test:pull" {
			t.Errorf("scope query = %q", r.URL.Query().Get("scope"))
		}
		_, _ = io.WriteString(w, `{"access_token":"registry-token"}`)
	}))
	defer server.Close()
	token, err := ociBearerToken(context.Background(), server.Client(), &ociBearerChallenge{Realm: server.URL, Scope: "repository:test:pull"})
	if err != nil || token != "registry-token" {
		t.Fatalf("ociBearerToken() = %q, %v", token, err)
	}
}

func TestScannerDatabaseFilesystemHelpersHandleInvalidMetadataAndPaths(t *testing.T) {
	root := t.TempDir()
	if err := copyDirectory(filepath.Join(root, "missing"), filepath.Join(root, "copy")); err == nil {
		t.Fatal("copyDirectory() accepted a missing source")
	}
	if _, err := readDatasetMarker(filepath.Join(root, "missing")); err == nil {
		t.Fatal("readDatasetMarker() accepted a missing marker")
	}
	if err := writeDatasetMarker(filepath.Join(root, "missing", "marker"), time.Now()); err == nil {
		t.Fatal("writeDatasetMarker() created a missing parent directory")
	}
	metadataPath := filepath.Join(root, "metadata.json")
	if err := os.WriteFile(metadataPath, []byte(`{"Version":0,"UpdatedAt":"2026-01-01T00:00:00Z","NextUpdate":"2026-01-02T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readValidTrivyMetadata(metadataPath); err != nil {
		t.Fatalf("readValidTrivyMetadata() rejected a valid time window: %v", err)
	}
	if err := os.WriteFile(metadataPath, []byte(`{"UpdatedAt":"2026-01-02T00:00:00Z","NextUpdate":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readValidTrivyMetadata(metadataPath); err == nil {
		t.Fatal("readValidTrivyMetadata() accepted a reversed update window")
	}
	if err := os.Mkdir(filepath.Join(root, "source"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "source", "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := copyDirectory(filepath.Join(root, "source"), filepath.Join(root, "copy")); err == nil {
		t.Fatal("copyDirectory() accepted a non-regular entry")
	}
	if err := os.WriteFile(filepath.Join(root, "source", "nested"), []byte("x"), 0o600); err == nil {
		t.Fatal("WriteFile() unexpectedly replaced a directory")
	}
	if err := writeDatasetMarker(filepath.Join(root, "good", ".last_updated"), time.Now()); err == nil {
		t.Fatal("writeDatasetMarker() wrote to a missing parent")
	}
}

func TestScannerDatabaseReplacementRestoresPreviousCopyOnFailure(t *testing.T) {
	root := t.TempDir()
	destination := filepath.Join(root, "db")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	oldData := filepath.Join(destination, "old.db")
	if err := os.WriteFile(oldData, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replaceScannerDatabase(filepath.Join(root, "missing-stage"), destination); err == nil {
		t.Fatal("replaceScannerDatabase() succeeded with a missing stage")
	}
	got, err := os.ReadFile(oldData)
	if err != nil || string(got) != "previous" {
		t.Fatalf("previous database was not restored: data=%q error=%v", got, err)
	}
	if _, err := os.Stat(destination + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("previous database backup remains after restoration: %v", err)
	}
	staged := filepath.Join(root, "staged")
	if err := os.Mkdir(staged, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "new.db"), []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replaceScannerDatabase(staged, destination); err != nil {
		t.Fatalf("replaceScannerDatabase() error = %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(destination, "new.db")); err != nil || string(got) != "current" {
		t.Fatalf("replacement database = %q, %v", got, err)
	}
	if _, err := os.Stat(destination + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("successful replacement kept its previous database: %v", err)
	}
}

func TestScannerDatabasePermissionsAndFreshnessMarker(t *testing.T) {
	root := t.TempDir()
	updated := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	writeScannerDatabaseFixture(t, root, updated, time.Now().UTC().Add(24*time.Hour))
	if err := makeScannerDatabaseReadable(root); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{root, filepath.Join(root, "db"), filepath.Join(root, "db", "trivy.db")} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if path == root || path == filepath.Join(root, "db") {
				if info.Mode().Perm() != 0o555 {
					t.Errorf("directory mode for %q = %o, want 0555", path, info.Mode().Perm())
				}
			} else if info.Mode().Perm() != 0o444 {
				t.Errorf("file mode for %q = %o, want 0444", path, info.Mode().Perm())
			}
		}
	}
	marker := filepath.Join(root, ".last_updated")
	if err := ensureTrivyFreshnessMarker(root); err != nil {
		t.Fatalf("ensureTrivyFreshnessMarker() error = %v", err)
	}
	got, err := readDatasetMarker(marker)
	if err != nil || !got.Equal(updated) {
		t.Fatalf("freshness marker = %s, %v; want %s", got, err, updated)
	}
	if err := os.WriteFile(marker, []byte(updated.Add(-time.Hour).Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureTrivyFreshnessMarker(root); err != nil {
		t.Fatal(err)
	}
	got, err = readDatasetMarker(marker)
	if err != nil || !got.Equal(updated.Add(-time.Hour)) {
		t.Fatalf("existing freshness marker changed: %s, %v", got, err)
	}
	if err := ensureTrivyFreshnessMarker(filepath.Join(root, "missing")); err == nil {
		t.Fatal("ensureTrivyFreshnessMarker() accepted missing database metadata")
	}
}

func TestScannerDatabaseValidationRejectsMissingMetadataAndEmptyFiles(t *testing.T) {
	root := t.TempDir()
	if err := validateScannerDatabase(root); err == nil {
		t.Fatal("validateScannerDatabase() accepted missing metadata")
	}
	writeScannerDatabaseFixture(t, root, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err := os.WriteFile(filepath.Join(root, "db", "trivy.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateScannerDatabase(root); err == nil {
		t.Fatal("validateScannerDatabase() accepted an empty database")
	}
	if err := os.WriteFile(filepath.Join(root, "db", "metadata.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if scannerDBFresh(root) {
		t.Fatal("scannerDBFresh() accepted invalid update metadata")
	}
}
