package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestBinaryReleaseDiscoveryAndDownload(t *testing.T) {
	dataDir := serverTempDir(t)
	t.Setenv("DATA_DIR", dataDir)
	directory := filepath.Join(dataDir, "cli")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	filename := "tachyonci-cli-linux-amd64"
	contents := []byte("release binary")
	if err := os.WriteFile(filepath.Join(directory, filename), contents, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(contents)
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(hex.EncodeToString(digest[:])+"  "+filename+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	versions := discoverBinaryVersions("cli", directory)
	if release, ok := versions["linux-amd64"]; !ok || release.Version != "1.2.3" || release.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("discovered release = %#v, want verified linux-amd64 release", versions)
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/"+filename, nil)
	(&Server{config: &config.Config{Server: config.ServerSettings{APIVersion: "v1"}}}).handleCLIBinary(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Body.String() != string(contents) || recorder.Header().Get("X-Checksum-SHA256") != hex.EncodeToString(digest[:]) {
		t.Fatalf("binary response = (%d, %q, checksum %q)", recorder.Code, recorder.Body.String(), recorder.Header().Get("X-Checksum-SHA256"))
	}

	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(strings.Repeat("0", 64)+"  "+filename+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := discoverBinaryVersions("cli", directory)["linux-amd64"]; ok {
		t.Fatal("published a binary whose checksum does not match")
	}
}

func TestAPIPathPrefixDefaultsAndNormalizesVersion(t *testing.T) {
	for version, want := range map[string]string{"": "/api/v1", "v1": "/api/v1", "/v2/": "/api/v2"} {
		if got := apiPathPrefix(version); got != want {
			t.Errorf("apiPathPrefix(%q) = %q, want %q", version, got, want)
		}
	}
}

func TestBinaryDownloadRejectsInvalidPathAndMethod(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
		status int
	}{{http.MethodPost, "/api/v1/cli/binaries/tachyonci-cli-linux-amd64", http.StatusMethodNotAllowed}, {http.MethodGet, "/api/v1/cli/binaries/../secret", http.StatusNotFound}, {http.MethodGet, "/cli/binaries/tachyonci-cli-linux-amd64", http.StatusNotFound}} {
		recorder := httptest.NewRecorder()
		server := &Server{config: &config.Config{Server: config.ServerSettings{APIVersion: "v1"}}}
		server.handleCLIBinary(recorder, httptest.NewRequest(test.method, test.path, nil))
		if recorder.Code != test.status {
			t.Errorf("%s %s status = %d, want %d", test.method, test.path, recorder.Code, test.status)
		}
	}
}

func TestBinaryDownloadCanRequireBearerAuthentication(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{APIVersion: "v1"}, CLI: config.CLIConfig{RequireAuth: true}}}
	recorder := httptest.NewRecorder()
	server.handleCLIBinary(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/tachyonci-cli-linux-amd64?lang=fr", nil))
	if recorder.Code != http.StatusUnauthorized || recorder.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("unauthenticated download response = (%d, %q)", recorder.Code, recorder.Header().Get("WWW-Authenticate"))
	}
	if !strings.Contains(recorder.Body.String(), "Une authentification est requise.") {
		t.Fatalf("unauthenticated download error is not localized: %s", recorder.Body.String())
	}
}
