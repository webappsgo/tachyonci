package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestResolveBrandImageUsesPrivateFreshCache(t *testing.T) {
	cacheRoot := t.TempDir()
	t.Setenv("CACHE_DIR", cacheRoot)
	cacheDir := filepath.Join(cacheRoot, "branding-images")
	if err := os.Mkdir(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	remoteURL := "https://cdn.example.test/logo.png"
	hash := sha256.Sum256([]byte(remoteURL))
	name := hex.EncodeToString(hash[:]) + ".png"
	if err := os.WriteFile(filepath.Join(cacheDir, name), []byte("cached-image"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &Server{config: &config.Config{}}
	got := srv.resolveBrandImage(httptest.NewRequest(http.MethodGet, "/", nil).Context(), remoteURL)
	if want := "/branding-cache/" + name; got != want {
		t.Fatalf("cached remote URL = %q, want %q", got, want)
	}
	request := httptest.NewRequest(http.MethodGet, got, nil)
	request.SetPathValue("filename", name)
	response := httptest.NewRecorder()
	srv.handleBrandingCache(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "cached-image" || response.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("cache handler response = %d, %q, %v", response.Code, response.Body.String(), response.Header())
	}
}
