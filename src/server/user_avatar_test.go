package server

import (
	"context"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserAvatarRejectsExternalURLAndOffersOnlySupportedSettings(t *testing.T) {
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	userService := users.NewService(db)
	account, err := userService.Register(context.Background(), &users.CreateUserRequest{Username: "avatar-user", Email: "avatar@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.ApplicationName = "TachyonCI"
	csrf := NewCSRFManager()
	server := &Server{config: cfg, db: db, userService: userService, templateRenderer: renderer, csrfManager: csrf}

	pageRequest := httptest.NewRequest(http.MethodGet, "/users/avatar", nil)
	pageRequest = pageRequest.WithContext(context.WithValue(pageRequest.Context(), users.UserContextKey, account))
	page := httptest.NewRecorder()
	server.handleUserAvatar(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `enctype="multipart/form-data"`) || strings.Contains(page.Body.String(), `name="url"`) {
		t.Fatalf("avatar page = %d %q", page.Code, page.Body.String())
	}
	cookies := page.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("avatar page did not issue its CSRF cookie")
	}
	marker := `name="csrf_token" value="`
	start := strings.Index(page.Body.String(), marker)
	if start < 0 {
		t.Fatal("avatar page did not render a CSRF token")
	}
	start += len(marker)
	end := strings.IndexByte(page.Body.String()[start:], '"')
	if end < 0 {
		t.Fatal("avatar page rendered an invalid CSRF token")
	}
	token := page.Body.String()[start : start+end]
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/users/avatar", strings.NewReader(`{"type":"url","url":"https://images.example.test/avatar.png"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "fr")
	request.Header.Set("X-CSRF-Token", token)
	request.AddCookie(cookies[0])
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, account))
	saved := httptest.NewRecorder()
	server.handleUserAvatar(saved, request)
	if saved.Code != http.StatusBadRequest || !strings.Contains(saved.Body.String(), "VALIDATION_FAILED") || !strings.Contains(saved.Body.String(), "L’action sur l’avatar est invalide.") {
		t.Fatalf("localized external avatar URL update = %d body %q", saved.Code, saved.Body.String())
	}
	avatar, err := server.getUserAvatar(context.Background(), account)
	if err != nil || avatar.Type != "gravatar" {
		t.Fatalf("saved avatar = (%+v, %v)", avatar, err)
	}
}

func TestUserAvatarPageUploadsRasterWithoutJavaScript(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	account, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "avatar-upload", Email: "avatar-upload@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/users/avatar", nil)
	pageRequest = pageRequest.WithContext(context.WithValue(pageRequest.Context(), users.UserContextKey, account))
	page := httptest.NewRecorder()
	srv.handleUserAvatar(page, pageRequest)
	if page.Code != http.StatusOK {
		t.Fatalf("avatar page = %d %q", page.Code, page.Body.String())
	}
	frenchPageRequest := httptest.NewRequest(http.MethodGet, "/users/avatar?lang=fr", nil).WithContext(context.WithValue(context.Background(), users.UserContextKey, account))
	frenchPage := httptest.NewRecorder()
	srv.handleUserAvatar(frenchPage, frenchPageRequest)
	if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), "<h1 class=\"page-title\">Avatar du profil</h1>") || !strings.Contains(frenchPage.Body.String(), "Importer un avatar") || !strings.Contains(frenchPage.Body.String(), "Rétablir Gravatar") {
		t.Fatalf("French avatar page = %d %q", frenchPage.Code, frenchPage.Body.String())
	}
	cookies := page.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("avatar page did not issue its CSRF cookie")
	}
	marker := `name="csrf_token" value="`
	start := strings.Index(page.Body.String(), marker)
	if start < 0 {
		t.Fatal("avatar page did not render a CSRF token")
	}
	start += len(marker)
	end := strings.IndexByte(page.Body.String()[start:], '"')
	if end < 0 {
		t.Fatal("avatar page rendered an invalid CSRF token")
	}
	token := page.Body.String()[start : start+end]

	var body strings.Builder
	form := multipart.NewWriter(&body)
	if err := form.WriteField("action", "upload"); err != nil {
		t.Fatal(err)
	}
	if err := form.WriteField("csrf_token", token); err != nil {
		t.Fatal(err)
	}
	part, err := form.CreateFormFile("file", "avatar.png")
	if err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 80, 80))
	for y := 0; y < 80; y++ {
		for x := 0; x < 80; x++ {
			img.Set(x, y, color.RGBA{R: 40, G: 120, B: 200, A: 255})
		}
	}
	if err := png.Encode(part, img); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/users/avatar", strings.NewReader(body.String()))
	request.Header.Set("Content-Type", form.FormDataContentType())
	request.AddCookie(cookies[0])
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, account))
	response := httptest.NewRecorder()
	srv.handleUserAvatar(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/avatar?saved=1" {
		t.Fatalf("avatar upload = %d Location %q body %q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	avatar, err := srv.getUserAvatar(ctx, account)
	if err != nil || avatar.Type != "upload" {
		t.Fatalf("saved avatar = (%+v, %v)", avatar, err)
	}
	var avatarPath string
	if err := srv.db.QueryRow(ctx, "SELECT avatar_url FROM user_avatar_settings WHERE user_id = ?", account.ID).Scan(&avatarPath); err != nil || avatarPath != srv.userAvatarFilePath(account.ID) {
		t.Fatalf("registered avatar file path = (%q, %v), want %q", avatarPath, err, srv.userAvatarFilePath(account.ID))
	}
	for _, variant := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(paths.DataDir(), "uploads", "avatars", avatarFileName(account.ID, variant))
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s avatar variant: %v", variant, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s avatar mode = %o, want 600", variant, info.Mode().Perm())
		}
	}

	assetRequest := httptest.NewRequest(http.MethodGet, avatar.URLs["64"], nil)
	assetRequest.SetPathValue("filename", filepath.Base(avatar.URLs["64"]))
	asset := httptest.NewRecorder()
	srv.handleAvatarAsset(asset, assetRequest)
	if asset.Code != http.StatusOK || asset.Header().Get("X-Content-Type-Options") != "nosniff" || asset.Header().Get("Cache-Control") != "public, max-age=300" || asset.Header().Get("ETag") == "" {
		t.Fatalf("public avatar asset = %d headers %v", asset.Code, asset.Header())
	}

	private := "private"
	if _, err := srv.userService.UpdateSettings(ctx, account.ID, users.UserSettingsPatch{Visibility: &private}); err != nil {
		t.Fatal(err)
	}
	privateRequest := httptest.NewRequest(http.MethodGet, avatar.URLs["64"], nil)
	privateRequest.SetPathValue("filename", filepath.Base(avatar.URLs["64"]))
	privateAsset := httptest.NewRecorder()
	srv.handleAvatarAsset(privateAsset, privateRequest)
	if privateAsset.Code != http.StatusNotFound {
		t.Fatalf("private avatar asset without owner = %d, want 404", privateAsset.Code)
	}
	privateRequest = privateRequest.WithContext(context.WithValue(privateRequest.Context(), users.UserContextKey, account))
	privateAsset = httptest.NewRecorder()
	srv.handleAvatarAsset(privateAsset, privateRequest)
	if privateAsset.Code != http.StatusOK || privateAsset.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("owner private avatar asset = %d headers %v", privateAsset.Code, privateAsset.Header())
	}
}
