package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigAssetHandlerServesOnlyRegularImageFiles(t *testing.T) {
	dataDir := t.TempDir()
	assetsDir := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assetsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "logo.svg"), []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "notes.txt"), []byte("private note"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "large.png"), make([]byte, maxBrandImageAssetSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "logo.gif"), []byte("gif"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATA_DIR", dataDir)
	srv := &Server{}
	request := func(name string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/assets/asset", nil)
		req.SetPathValue("filename", name)
		recorder := httptest.NewRecorder()
		srv.handleConfigAsset(recorder, req)
		return recorder
	}
	valid := request("logo.svg")
	if valid.Code != http.StatusOK || valid.Header().Get("Content-Type") != "image/svg+xml" || valid.Body.String() == "" {
		t.Fatalf("valid image response = %d, %q, %q", valid.Code, valid.Header().Get("Content-Type"), valid.Body.String())
	}
	if valid.Header().Get("X-Content-Type-Options") != "nosniff" || valid.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
		t.Fatalf("image security headers = %v", valid.Header())
	}
	for _, name := range []string{"../notes.txt", "notes.txt", "missing.svg", "large.png", "logo.gif"} {
		if got := request(name).Code; got != http.StatusNotFound {
			t.Errorf("asset %q status = %d, want 404", name, got)
		}
	}
	if err := os.Symlink(filepath.Join(assetsDir, "logo.svg"), filepath.Join(assetsDir, "linked.svg")); err == nil {
		if got := request("linked.svg").Code; got != http.StatusNotFound {
			t.Errorf("symlinked asset status = %d, want 404", got)
		}
	}
	if err := os.Chmod(assetsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := request("logo.svg").Code; got != http.StatusNotFound {
		t.Errorf("asset in non-private directory status = %d, want 404", got)
	}
}
