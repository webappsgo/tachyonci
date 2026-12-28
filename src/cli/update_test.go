package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

func updateTestTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestNormalizeUpdateBranch(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"stable", "stable"}, {"beta", "beta"}, {"daily", "devel"},
		{"rolling", "devel"}, {"dev", "devel"}, {"development", "devel"},
	} {
		got, err := normalizeUpdateBranch(test.input)
		if err != nil || got != test.want {
			t.Errorf("normalizeUpdateBranch(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	if _, err := normalizeUpdateBranch("nightly"); err == nil {
		t.Fatal("normalizeUpdateBranch(nightly) succeeded")
	}
}

func TestPublicUpdateChecksValidateInputsAndHonorCancellation(t *testing.T) {
	if _, err := CheckForUpdate(context.Background(), "1.0.0", "nightly"); err == nil {
		t.Fatal("CheckForUpdate accepted an unknown update channel")
	}
	if _, err := CheckForScheduledUpdate(context.Background(), "1.0.0", "stable", -1); err == nil {
		t.Fatal("CheckForScheduledUpdate accepted a negative defer period")
	}
	if _, err := CheckForScheduledUpdate(context.Background(), "1.0.0", "stable", 366); err == nil {
		t.Fatal("CheckForScheduledUpdate accepted a defer period above 365 days")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CheckForUpdate(ctx, "1.0.0", "stable"); err == nil || !strings.Contains(err.Error(), "check GitHub releases") {
		t.Fatalf("CheckForUpdate(cancelled context) error = %v", err)
	}
	if _, err := CheckForScheduledUpdate(ctx, "1.0.0", "stable", 0); err == nil || !strings.Contains(err.Error(), "check GitHub releases") {
		t.Fatalf("CheckForScheduledUpdate(cancelled context) error = %v", err)
	}
}

func TestReleaseChannelAndVersionComparison(t *testing.T) {
	if releaseMatchesChannel(Release{TagName: "nightly"}, "stable") {
		t.Fatal("stable channel accepted a non-version tag")
	}
	if !releaseMatchesChannel(Release{TagName: "v1.2.3-beta", Prerelease: true}, "beta") {
		t.Fatal("beta channel rejected a beta release")
	}
	for _, test := range []struct {
		candidate, current string
		want               int
	}{
		{"v1.10.0", "v1.9.9", 1}, {"1.2.3-beta", "v1.2.3", -1}, {"v2.0.0", "v2.0.0", 0},
	} {
		got, ok := compareReleaseTags(test.candidate, test.current)
		if !ok || got != test.want {
			t.Errorf("compareReleaseTags(%q, %q) = (%d, %t), want %d", test.candidate, test.current, got, ok, test.want)
		}
	}
}

func TestCheckForUpdateUsesCumulativeChannels(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	releases := []Release{
		{TagName: "v1.0.0", PublishedAt: base},
		{TagName: "v1.1.0", PublishedAt: base.Add(24 * time.Hour)},
		{TagName: "v1.2.0-beta", Prerelease: true, PublishedAt: base.Add(48 * time.Hour)},
		{TagName: "devel", Prerelease: true, PublishedAt: base.Add(72 * time.Hour)},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(releases)
	}))
	defer server.Close()
	for _, test := range []struct{ branch, want string }{
		{"stable", "v1.1.0"}, {"beta", "v1.2.0-beta"}, {"devel", "devel"},
	} {
		got, err := checkForUpdate(context.Background(), "v1.0.0", fmt.Sprint(base.Add(-time.Hour).Unix()), test.branch, server.URL, 0, false)
		if err != nil {
			t.Fatalf("checkForUpdate(%s) error = %v", test.branch, err)
		}
		if got == nil || got.TagName != test.want {
			t.Errorf("checkForUpdate(%s) = %v, want %s", test.branch, got, test.want)
		}
	}
}

func TestCheckForUpdateReturnsNilWhenCurrentIsNewest(t *testing.T) {
	published := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]Release{{TagName: "v1.2.3", PublishedAt: published}})
	}))
	defer server.Close()
	got, err := checkForUpdate(context.Background(), "1.2.3", "0", "stable", server.URL, 0, false)
	if err != nil || got != nil {
		t.Fatalf("checkForUpdate(current) = (%v, %v), want (nil, nil)", got, err)
	}
}

func TestScheduledCheckSelectsNewestEligibleRelease(t *testing.T) {
	now := time.Now().UTC()
	releases := []Release{
		{TagName: "v1.2.0", PublishedAt: now.Add(-2 * 24 * time.Hour)},
		{TagName: "v1.1.0", PublishedAt: now.Add(-10 * 24 * time.Hour)},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(releases)
	}))
	defer server.Close()
	got, err := checkForUpdate(context.Background(), "v1.0.0", "0", "stable", server.URL, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.TagName != "v1.1.0" {
		t.Fatalf("scheduled update = %v, want v1.1.0", got)
	}
}

func TestCheckForUpdateHandlesReleaseAPIResponses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		body       string
		wantErr    string
		wantResult bool
	}{
		{name: "not found means no releases", status: http.StatusNotFound, wantResult: false},
		{name: "server error", status: http.StatusServiceUnavailable, body: "offline", wantErr: "503"},
		{name: "malformed JSON", status: http.StatusOK, body: "not json", wantErr: "decode GitHub releases"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			got, err := checkForUpdate(context.Background(), "v1.0.0", "0", "stable", server.URL, 0, false)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkForUpdate() error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || (got != nil) != tc.wantResult {
				t.Fatalf("checkForUpdate() = (%v, %v), want nil release and no error", got, err)
			}
		})
	}
}

func TestCheckForUpdatePaginatesFullReleasePages(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Query().Get("per_page") != "100" {
			t.Errorf("per_page = %q, want 100", r.URL.Query().Get("per_page"))
		}
		if r.URL.Query().Get("page") == "1" {
			releases := make([]Release, 100)
			for index := range releases {
				releases[index] = Release{TagName: fmt.Sprintf("v1.%d.0", index), PublishedAt: time.Date(2026, 1, 1, 0, index, 0, 0, time.UTC)}
			}
			_ = json.NewEncoder(w).Encode(releases)
			return
		}
		_ = json.NewEncoder(w).Encode([]Release{})
	}))
	defer server.Close()

	got, err := checkForUpdate(context.Background(), "v1.0.0", "0", "stable", server.URL, 0, false)
	if err != nil || got == nil || got.TagName != "v1.99.0" || requests != 2 {
		t.Fatalf("paginated update = (%+v, %v), requests=%d; want v1.99.0 in two pages", got, err, requests)
	}
}

func TestSetUpdateBranchPreservesOtherSettings(t *testing.T) {
	directory := updateTestTempDir(t)
	t.Setenv("CONFIG_DIR", directory)
	path := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  mode: production\n  update:\n    auto_install: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.SetUpdateBranch("daily"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	server, ok := root["server"].(map[string]any)
	if !ok {
		t.Fatalf("server config = %#v", root["server"])
	}
	update, ok := server["update"].(map[string]any)
	if !ok {
		t.Fatalf("update config = %#v", server["update"])
	}
	if update["branch"] != "devel" || update["auto_install"] != false || server["mode"] != "production" {
		t.Fatalf("updated configuration = %#v", root)
	}
}

func TestChecksumForAssetAndVerifyBytes(t *testing.T) {
	data := []byte("signed release payload")
	digest := sha256.Sum256(data)
	want := hex.EncodeToString(digest[:])
	got, err := checksumForAsset(fmt.Sprintf("%s  tachyonci-linux-amd64\n", want), "tachyonci-linux-amd64")
	if err != nil || got != want {
		t.Fatalf("checksumForAsset() = (%q, %v), want %q", got, err, want)
	}
	if err := verifyBytes(data, got); err != nil {
		t.Fatal(err)
	}
	if err := verifyBytes([]byte(strings.ToUpper(string(data))), got); err == nil {
		t.Fatal("verifyBytes accepted modified content")
	}
}

func TestUpdateDownloadValidationAndLimits(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{"https://github.com/releases/download/v1/asset", true},
		{"https://objects.githubusercontent.com/asset", true},
		{"https://release-assets.githubusercontent.com/asset", true},
		{"http://github.com/asset", false},
		{"https://github.com:444/asset", false},
		{"https://user@github.com/asset", false},
		{"https://example.test/asset", false},
		{"not a URL", false},
	} {
		err := validateGitHubDownloadURL(tc.raw)
		if (err == nil) != tc.valid {
			t.Errorf("validateGitHubDownloadURL(%q) error = %v", tc.raw, err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("payload"))
		case "/large":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("payload"))
		case "/error":
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case "/redirect":
			http.Redirect(w, r, "http://example.test/asset", http.StatusFound)
		}
	}))
	defer server.Close()
	body, err := downloadLimited(context.Background(), server.URL+"/ok", 7)
	if err != nil || string(body) != "payload" {
		t.Fatalf("downloadLimited success = %q, %v", body, err)
	}
	if _, err := downloadLimited(context.Background(), server.URL+"/large", 6); err == nil {
		t.Fatal("downloadLimited accepted an oversized body")
	}
	if _, err := downloadLimited(context.Background(), server.URL+"/error", 20); err == nil {
		t.Fatal("downloadLimited accepted non-200 response")
	}
	if _, err := downloadLimited(context.Background(), server.URL+"/redirect", 20); err == nil {
		t.Fatal("downloadLimited followed a redirect away from HTTPS")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := downloadLimited(canceled, server.URL+"/ok", 20); err == nil {
		t.Fatal("downloadLimited ignored cancellation")
	}
}

func TestUpdateChecksumParsingAndPrivateAtomicWrite(t *testing.T) {
	valid := strings.Repeat("a", 64)
	got, err := checksumForAsset(valid+" *tachyonci-linux-amd64\n", "tachyonci-linux-amd64")
	if err != nil || got != valid {
		t.Fatalf("checksumForAsset(binary format) = (%q,%v)", got, err)
	}
	for _, input := range []string{"short  asset\n", strings.Repeat("z", 64) + " asset\n", ""} {
		if _, err := checksumForAsset(input, "asset"); err == nil {
			t.Errorf("checksumForAsset(%q) unexpectedly succeeded", input)
		}
	}
	dir := updateTestTempDir(t)
	path := filepath.Join(dir, "private")
	if err := atomicWritePrivate(path, []byte("checked")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private file permissions = %o", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "checked" {
		t.Fatalf("private file content = %q,%v", data, err)
	}
}

func TestUpdateStagingRejectsIncompleteAndUnsafeInputs(t *testing.T) {
	ctx := context.Background()
	if _, err := StageUpdate(ctx, Release{TagName: "v1.0.0"}); err == nil {
		t.Fatal("StageUpdate accepted a release with no assets")
	}
	if _, err := StageUpdate(ctx, Release{TagName: "v1.0.0", Assets: []Asset{{Name: updateBinaryName(), BrowserDownloadURL: "https://example.test/binary"}, {Name: "sha256.txt", BrowserDownloadURL: "https://example.test/checksum"}}}); err == nil {
		t.Fatal("StageUpdate accepted an untrusted asset host")
	}
	dir := updateTestTempDir(t)
	t.Setenv("DATA_DIR", dir)
	if _, err := ApplyStagedUpdate(false); err != nil {
		t.Fatalf("ApplyStagedUpdate(no staged file) error = %v", err)
	}
	updateDir := filepath.Join(dir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(updateDir, paths.ProjectName+".new")
	if err := os.WriteFile(staged, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if installed, err := ApplyStagedUpdate(false); err != nil || installed {
		t.Fatalf("ApplyStagedUpdate(unprivileged) = (%t,%v)", installed, err)
	}
	if err := os.WriteFile(staged+".metadata.json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if installed, err := ApplyStagedUpdate(true); err == nil || installed {
		t.Fatalf("ApplyStagedUpdate(malformed metadata) = (%t,%v)", installed, err)
	}
	if _, err := os.Lstat(staged); !os.IsNotExist(err) {
		t.Fatalf("failed staged update binary remains: %v", err)
	}
	if err := installStagedUpdate(filepath.Join(dir, "outside.new")); err == nil {
		t.Fatal("installStagedUpdate accepted a path outside the data update directory")
	}
}

type updateRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip updateRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func TestStageUpdateDownloadsVerifiesAndPublishesPrivateFiles(t *testing.T) {
	dataDir := updateTestTempDir(t)
	t.Setenv("DATA_DIR", dataDir)
	binary := []byte("verified release binary")
	binaryName := updateBinaryName()
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:]) + "  " + binaryName + "\n"
	originalTransport := http.DefaultTransport
	http.DefaultTransport = updateRoundTripper(func(request *http.Request) (*http.Response, error) {
		var payload string
		switch filepath.Base(request.URL.Path) {
		case binaryName:
			payload = string(binary)
		case "sha256.txt":
			payload = checksum
		default:
			return nil, fmt.Errorf("unexpected update request path %q", request.URL.Path)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(payload)),
			Request:    request,
		}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = originalTransport })

	release := Release{
		TagName: "v1.2.3",
		Assets: []Asset{
			{Name: binaryName, BrowserDownloadURL: "https://github.com/webappsgo/tachyonci/releases/download/v1.2.3/" + binaryName},
			{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/webappsgo/tachyonci/releases/download/v1.2.3/sha256.txt"},
		},
	}
	staged, err := StageUpdate(context.Background(), release)
	if err != nil {
		t.Fatalf("StageUpdate() error = %v", err)
	}
	if staged != filepath.Join(dataDir, "update", paths.ProjectName+".new") {
		t.Fatalf("staged path = %q", staged)
	}
	for path, want := range map[string][]byte{
		staged:                    binary,
		staged + ".sha256":        []byte(hex.EncodeToString(digest[:]) + "  " + filepath.Base(staged) + "\n"),
		staged + ".metadata.json": nil,
	} {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("read staged file %q: %v", filepath.Base(path), readErr)
		}
		if want != nil && string(data) != string(want) {
			t.Errorf("staged file %q = %q, want %q", filepath.Base(path), data, want)
		}
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Errorf("stat staged file %q: %v", filepath.Base(path), statErr)
		} else if info.Mode().Perm() != map[string]os.FileMode{staged: 0o700, staged + ".sha256": 0o600, staged + ".metadata.json": 0o600}[path] {
			t.Errorf("staged file permissions for %q = %v, %v", filepath.Base(path), info, statErr)
		}
	}
	var metadata stagedUpdateMetadata
	metadataData, err := os.ReadFile(staged + ".metadata.json")
	if err != nil || json.Unmarshal(metadataData, &metadata) != nil {
		t.Fatalf("decode staged update metadata: %v", err)
	}
	if metadata.TagName != release.TagName || metadata.AssetName != binaryName || metadata.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("staged update metadata = %+v", metadata)
	}
}

func TestStageUpdateRejectsInvalidDownloadsAndStagingPaths(t *testing.T) {
	binary := []byte("verified release binary")
	binaryName := updateBinaryName()
	digest := sha256.Sum256(binary)
	validChecksum := hex.EncodeToString(digest[:]) + "  " + binaryName + "\n"
	tests := []struct {
		name      string
		checksum  string
		binary    string
		setup     func(*testing.T, string)
		wantError string
	}{
		{name: "checksum download failure", checksum: "unavailable", binary: string(binary), wantError: "download release checksum"},
		{name: "missing checksum entry", checksum: "not a checksum", binary: string(binary), wantError: "no checksum entry"},
		{name: "binary download failure", checksum: validChecksum, binary: "unavailable", wantError: "download release binary"},
		{name: "checksum mismatch", checksum: strings.Repeat("0", 64) + "  " + binaryName + "\n", binary: string(binary), wantError: "checksum mismatch"},
		{
			name: "staging directory symlink", checksum: validChecksum, binary: string(binary), wantError: "not a real directory",
			setup: func(t *testing.T, dataDir string) {
				t.Helper()
				if err := os.Mkdir(filepath.Join(dataDir, "target"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(dataDir, "target"), filepath.Join(dataDir, "update")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "staged binary symlink", checksum: validChecksum, binary: string(binary), wantError: "unexpected staged file",
			setup: func(t *testing.T, dataDir string) {
				t.Helper()
				updateDir := filepath.Join(dataDir, "update")
				if err := os.Mkdir(updateDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(updateDir, "target"), []byte("existing"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(updateDir, "target"), filepath.Join(updateDir, paths.ProjectName+".new")); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dataDir := updateTestTempDir(t)
			t.Setenv("DATA_DIR", dataDir)
			if test.setup != nil {
				test.setup(t, dataDir)
			}
			originalTransport := http.DefaultTransport
			http.DefaultTransport = updateRoundTripper(func(request *http.Request) (*http.Response, error) {
				payload := test.binary
				status := http.StatusOK
				if filepath.Base(request.URL.Path) == "sha256.txt" {
					payload = test.checksum
					if payload == "unavailable" {
						status = http.StatusServiceUnavailable
					}
				} else if payload == "unavailable" {
					status = http.StatusNotFound
				}
				return &http.Response{
					StatusCode: status,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(payload)),
					Request:    request,
				}, nil
			})
			t.Cleanup(func() { http.DefaultTransport = originalTransport })

			release := Release{TagName: "v1.2.3", Assets: []Asset{
				{Name: binaryName, BrowserDownloadURL: "https://github.com/webappsgo/tachyonci/releases/download/v1.2.3/" + binaryName},
				{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/webappsgo/tachyonci/releases/download/v1.2.3/sha256.txt"},
			}}
			if _, err := StageUpdate(context.Background(), release); err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("StageUpdate() error = %v, want containing %q", err, test.wantError)
			}
		})
	}
}
