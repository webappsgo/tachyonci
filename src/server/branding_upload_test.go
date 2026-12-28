package server

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminBrandingFormStoresBoundedImageUpload(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DATA_DIR", dataDir)
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		config:           &config.Config{Server: config.ServerSettings{ApplicationName: "TachyonCI", AdminPath: "administration"}},
		templateRenderer: renderer,
		csrfManager:      NewCSRFManager(),
	}
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for key, value := range map[string]string{"csrf_token": token, "title": "TachyonCI", "tagline": "Build", "theme": "dark"} {
		if err := form.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	part, err := form.CreateFormFile("logo_file", "logo.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte{137, 80, 78, 71, 13, 10, 26, 10, 1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/branding", &body)
	request.Header.Set("Content-Type", form.FormDataContentType())
	request = request.WithContext(admin.WithContext(context.Background(), &admin.Account{ID: 1, Username: "operator"}))
	response := httptest.NewRecorder()
	srv.handleAdminSection(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "saved=1") {
		t.Fatalf("upload response = %d, %q, %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, "assets"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("asset directory entries = %v, %v", entries, err)
	}
	assetPath := filepath.Join(dataDir, "assets", entries[0].Name())
	info, err := os.Stat(assetPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("asset mode = %v, %v", info, err)
	}
	branding, err := os.ReadFile(filepath.Join(configDir, "server.d", "branding.yml"))
	if err != nil || !strings.Contains(string(branding), "logo: "+entries[0].Name()) {
		t.Fatalf("saved branding asset = %q, %v", branding, err)
	}
}

func TestStoreBrandingUploadRejectsOversizeAndMismatchedContent(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "oversize", data: append([]byte{137, 80, 78, 71, 13, 10, 26, 10}, bytes.Repeat([]byte{0}, int(maxBrandImageAssetSize))...)},
		{name: "mismatched content", data: []byte("not an image")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			form := multipart.NewWriter(&body)
			part, err := form.CreateFormFile("image", "image.png")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := part.Write(tc.data); err != nil {
				t.Fatal(err)
			}
			if err := form.Close(); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/", &body)
			request.Header.Set("Content-Type", form.FormDataContentType())
			if err := request.ParseMultipartForm(1 << 20); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := request.MultipartForm.RemoveAll(); err != nil {
					t.Errorf("remove temporary multipart form files: %v", err)
				}
			})
			if _, err := storeBrandingUpload(request.MultipartForm.File["image"][0]); err == nil {
				t.Fatal("invalid upload was accepted")
			}
		})
	}
}
