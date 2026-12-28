package server

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "golang.org/x/image/bmp"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

const avatarMaximumBytes = 2 << 20

var avatarVariantSizes = []int{256, 128, 64, 32}

func (s *Server) handleUserAvatar(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	s.handleUserAvatarFor(w, r, user)
}

func (s *Server) handleUserAvatarFor(w http.ResponseWriter, r *http.Request, user *users.User) {
	if r.Method == http.MethodGet {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			avatar, err := s.getUserAvatar(r.Context(), user)
			if err != nil {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_avatar_page.load_error"), err)
				return
			}
			s.renderUserAvatarPage(w, r, user, avatar)
			return
		}
		avatar, err := s.getUserAvatar(r.Context(), user)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			prefix := baseURLFromRequest(r, configuredBaseURL(s))
			if isOverlayRequest(s, r) && avatar.Type != "upload" {
				apiresponse.Success(w, prefixAvatarResponse(prefix, avatarResponse{Type: "gravatar", URL: "/static/icons/icon-72.png"}))
				return
			}
			apiresponse.Success(w, prefixAvatarResponse(prefix, avatar))
			return
		}
		if avatar.Type == "upload" {
			http.Redirect(w, r, avatar.URLs["original"], http.StatusFound)
			return
		}
		http.Redirect(w, r, avatar.URL, http.StatusFound)
		return
	}
	if r.Method == http.MethodPost {
		s.handleAvatarUpload(w, r, user)
		return
	}
	if r.Method == http.MethodDelete {
		if !s.validatePrivacyCSRF(w, r) {
			return
		}
		if err := s.saveAvatarSetting(r.Context(), user.ID, "gravatar", ""); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_settings_update_rejected")
			return
		}
		s.removeUserAvatarFiles(user.ID)
		apiresponse.Success(w, map[string]string{"type": "gravatar", "url": gravatarAvatarURL(user.Email)})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, POST, PATCH, DELETE")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if !s.validatePrivacyCSRF(w, r) {
		return
	}
	var request struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	if decodePrivacyJSON(w, r, &request) != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.user_settings_update_invalid")
		return
	}
	if request.URL != "" || request.Type != "gravatar" && request.Type != "upload" {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "errors.avatar_action_invalid")
		return
	}
	if request.Type == "upload" {
		if _, err := os.Stat(filepath.Join(paths.DataDir(), "uploads", "avatars", avatarFileName(user.ID, "original"))); err != nil {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "errors.avatar_upload_invalid")
			return
		}
	}
	avatarPath := ""
	if request.Type == "upload" {
		avatarPath = s.userAvatarFilePath(user.ID)
	}
	if err := s.saveAvatarSetting(r.Context(), user.ID, request.Type, avatarPath); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_settings_update_rejected")
		return
	}
	if request.Type != "upload" {
		s.removeUserAvatarFiles(user.ID)
	}
	if request.Type == "gravatar" {
		apiresponse.Success(w, avatarResponse{Type: "gravatar", URL: gravatarAvatarURL(user.Email)})
		return
	}
	apiresponse.Success(w, avatarResponse{Type: "upload", URLs: prefixAvatarURLs(baseURLFromRequest(r, configuredBaseURL(s)), avatarURLs(user.ID))})
}

func (s *Server) handleAvatarUpload(w http.ResponseWriter, r *http.Request, user *users.User) {
	webRequest := !strings.HasPrefix(r.URL.Path, "/api/")
	if !webRequest && !s.validatePrivacyCSRF(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, avatarMaximumBytes+(64<<10))
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	var parseErr error
	if webRequest && strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
		parseErr = r.ParseForm()
	} else {
		parseErr = r.ParseMultipartForm(avatarMaximumBytes)
	}
	if parseErr != nil {
		if webRequest {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.avatar_upload_invalid")
		} else {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.avatar_upload_invalid")
		}
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	if webRequest {
		if !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		switch r.FormValue("action") {
		case "reset":
			if err := s.saveAvatarSetting(r.Context(), user.ID, "gravatar", ""); err != nil {
				s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_avatar_page.save_error"), err)
				return
			}
			s.removeUserAvatarFiles(user.ID)
			http.Redirect(w, r, "/users/avatar?saved=1", http.StatusSeeOther)
			return
		case "upload":
		default:
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.avatar_action_invalid")
			return
		}
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.avatar_upload_invalid")
		return
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, avatarMaximumBytes+1))
	if err != nil || len(data) == 0 || len(data) > avatarMaximumBytes {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.avatar_upload_invalid")
		return
	}
	mimeType, imageBytes := avatarPayload(data)
	if !allowedAvatarMIME(mimeType) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.avatar_upload_invalid")
		return
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(imageBytes))
	if err != nil || config.Width < 64 || config.Height < 64 || int64(config.Width)*int64(config.Height) > 16_000_000 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.avatar_upload_invalid")
		return
	}
	decoded, _, err := image.Decode(bytes.NewReader(imageBytes))
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.avatar_upload_invalid")
		return
	}
	square := squareAvatar(decoded)
	if err := s.storeAvatarVariants(user.ID, square); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
		return
	}
	if err := s.saveAvatarSetting(r.Context(), user.ID, "upload", s.userAvatarFilePath(user.ID)); err != nil {
		s.removeUserAvatarFiles(user.ID)
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_settings_update_rejected")
		return
	}
	if webRequest {
		http.Redirect(w, r, "/users/avatar?saved=1", http.StatusSeeOther)
		return
	}
	apiresponse.Write(w, http.StatusCreated, map[string]any{"type": "upload", "urls": prefixAvatarURLs(baseURLFromRequest(r, configuredBaseURL(s)), avatarURLs(user.ID))})
}

type userAvatarPageData struct {
	PageData
	Avatar avatarResponse
	Saved  bool
}

func (s *Server) renderUserAvatarPage(w http.ResponseWriter, r *http.Request, user *users.User, avatar avatarResponse) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	data := userAvatarPageData{
		PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_avatar_page.title"), Active: "profile", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}},
		Avatar:   avatar,
		Saved:    r.URL.Query().Get("saved") == "1",
	}
	if isOverlayRequest(s, r) && avatar.Type != "upload" {
		data.Avatar = avatarResponse{Type: "gravatar", URL: "/static/icons/icon-72.png"}
	}
	s.populatePageData(&data.PageData, r)
	data.Avatar = prefixAvatarResponse(data.BaseURL, data.Avatar)
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_avatar.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_avatar_page.render_error"), err)
	}
}

func avatarPayload(data []byte) (string, []byte) {
	mimeType := http.DetectContentType(data[:min(512, len(data))])
	if mimeType == "image/vnd.microsoft.icon" || mimeType == "image/x-icon" || strings.HasPrefix(mimeType, "application/octet-stream") && isICO(data) {
		payload, ok := convertICO(data)
		if !ok {
			return mimeType, nil
		}
		return "image/png", payload
	}
	return mimeType, data
}

func allowedAvatarMIME(mimeType string) bool {
	switch mimeType {
	case "image/png", "image/jpeg", "image/gif", "image/bmp", "image/webp":
		return true
	default:
		return false
	}
}

func isICO(data []byte) bool {
	return len(data) >= 22 && binary.LittleEndian.Uint16(data[0:2]) == 0 && binary.LittleEndian.Uint16(data[2:4]) == 1 && binary.LittleEndian.Uint16(data[4:6]) > 0
}

func convertICO(data []byte) ([]byte, bool) {
	if !isICO(data) {
		return nil, false
	}
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if len(data) < 6+count*16 {
		return nil, false
	}
	entry := data[6:22]
	length := int(binary.LittleEndian.Uint32(entry[8:12]))
	offset := int(binary.LittleEndian.Uint32(entry[12:16]))
	if length <= 0 || offset < 0 || offset+length > len(data) {
		return nil, false
	}
	payload := data[offset : offset+length]
	if bytes.HasPrefix(payload, []byte("\x89PNG\r\n\x1a\n")) {
		return payload, true
	}
	if len(payload) < 40 {
		return nil, false
	}
	bits := binary.LittleEndian.Uint16(payload[14:16])
	if bits != 24 && bits != 32 || binary.LittleEndian.Uint32(payload[16:20]) != 0 {
		return nil, false
	}
	height := int(binary.LittleEndian.Uint32(payload[8:12])) / 2
	if height < 1 || int(payload[4]) == 0 && int(payload[5]) == 0 && int(payload[6]) == 0 && int(payload[7]) == 0 {
		return nil, false
	}
	dib := append([]byte(nil), payload...)
	binary.LittleEndian.PutUint32(dib[8:12], uint32(height))
	bmpFile := make([]byte, 14+len(dib))
	copy(bmpFile[:2], "BM")
	binary.LittleEndian.PutUint32(bmpFile[2:6], uint32(len(bmpFile)))
	binary.LittleEndian.PutUint32(bmpFile[10:14], uint32(14+binary.LittleEndian.Uint32(dib[0:4])))
	copy(bmpFile[14:], dib)
	return bmpFile, true
}

func squareAvatar(src image.Image) image.Image {
	bounds := src.Bounds()
	size := min(bounds.Dx(), bounds.Dy())
	x := bounds.Min.X + (bounds.Dx()-size)/2
	y := bounds.Min.Y + (bounds.Dy()-size)/2
	crop := image.NewRGBA(image.Rect(0, 0, size, size))
	draw.Draw(crop, crop.Bounds(), src, image.Pt(x, y), draw.Src)
	if size <= 1024 {
		return crop
	}
	resized := image.NewRGBA(image.Rect(0, 0, 1024, 1024))
	draw.CatmullRom.Scale(resized, resized.Bounds(), crop, crop.Bounds(), draw.Over, nil)
	return resized
}

func (s *Server) storeAvatarVariants(userID int, original image.Image) error {
	dir := filepath.Join(paths.DataDir(), "uploads", "avatars")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if err := storeAvatarPNG(filepath.Join(dir, avatarFileName(userID, "original")), original); err != nil {
		return err
	}
	for _, size := range avatarVariantSizes {
		variant := image.NewRGBA(image.Rect(0, 0, size, size))
		draw.CatmullRom.Scale(variant, variant.Bounds(), original, original.Bounds(), draw.Over, nil)
		if err := storeAvatarPNG(filepath.Join(dir, avatarFileName(userID, strconv.Itoa(size))), variant); err != nil {
			return err
		}
	}
	return nil
}

func storeAvatarPNG(path string, src image.Image) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".avatar-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		_ = temp.Close()
		_ = os.Remove(temp.Name())
	}()
	if err := temp.Chmod(0o600); err != nil {
		return err
	}
	if err := png.Encode(temp, src); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

func avatarFileName(userID int, variant string) string {
	return fmt.Sprintf("user_%d_%s.png", userID, variant)
}

func avatarURLs(userID int) map[string]string {
	base := "/uploads/avatars/"
	urls := map[string]string{"original": base + avatarFileName(userID, "original")}
	for _, size := range avatarVariantSizes {
		urls[strconv.Itoa(size)] = base + avatarFileName(userID, strconv.Itoa(size))
	}
	return urls
}

func prefixAvatarURLs(prefix string, urls map[string]string) map[string]string {
	prefixed := make(map[string]string, len(urls))
	for name, value := range urls {
		prefixed[name] = prefixedPath(prefix, value)
	}
	return prefixed
}

func prefixAvatarResponse(prefix string, avatar avatarResponse) avatarResponse {
	if strings.HasPrefix(avatar.URL, "/") {
		avatar.URL = prefixedPath(prefix, avatar.URL)
	}
	if avatar.URLs != nil {
		avatar.URLs = prefixAvatarURLs(prefix, avatar.URLs)
	}
	return avatar
}

func (s *Server) getUserAvatar(ctx context.Context, user *users.User) (avatarResponse, error) {
	if s == nil || s.db == nil {
		return avatarResponse{}, fmt.Errorf("user avatar database is unavailable")
	}
	var kind, value string
	query, err := resolveServerSQL("SELECT avatar_type, avatar_url FROM user_avatar_settings WHERE user_id = ?", s.db.GetType())
	if err != nil {
		return avatarResponse{}, err
	}
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, user.ID).Scan(&kind, &value)
	})
	if err != nil && err != sql.ErrNoRows {
		return avatarResponse{}, err
	}
	if kind == "upload" {
		return avatarResponse{Type: kind, URLs: avatarURLs(user.ID)}, nil
	}
	return avatarResponse{Type: "gravatar", URL: gravatarAvatarURL(user.Email)}, nil
}

type avatarResponse struct {
	Type string            `json:"type"`
	URL  string            `json:"url,omitempty"`
	URLs map[string]string `json:"urls,omitempty"`
}

func gravatarAvatarURL(email string) string {
	address, err := mail.ParseAddress(email)
	if err != nil {
		return "/static/icons/icon-72.png"
	}
	hash := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(address.Address))))
	return fmt.Sprintf("https://www.gravatar.com/avatar/%s?s=256&d=identicon", hex.EncodeToString(hash[:]))
}

func (s *Server) saveAvatarSetting(ctx context.Context, userID int, kind, value string) error {
	query := "INSERT INTO user_avatar_settings (user_id, avatar_type, avatar_url, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET avatar_type = excluded.avatar_type, avatar_url = excluded.avatar_url, updated_at = excluded.updated_at"
	if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
		query = "INSERT INTO user_avatar_settings (user_id, avatar_type, avatar_url, updated_at) VALUES ($1, $2, $3, $4) ON CONFLICT(user_id) DO UPDATE SET avatar_type = EXCLUDED.avatar_type, avatar_url = EXCLUDED.avatar_url, updated_at = EXCLUDED.updated_at"
	} else if s.db.GetType() == "mysql" || s.db.GetType() == "mariadb" {
		query = "INSERT INTO user_avatar_settings (user_id, avatar_type, avatar_url, updated_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE avatar_type = VALUES(avatar_type), avatar_url = VALUES(avatar_url), updated_at = VALUES(updated_at)"
	}
	resolved, err := resolveServerSQL(query, s.db.GetType())
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "user_avatar_settings", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, resolved, userID, kind, value, time.Now().UTC().Unix())
		return err
	})
}

func (s *Server) removeUserAvatarFiles(userID int) {
	dir := filepath.Join(paths.DataDir(), "uploads", "avatars")
	for _, variant := range append([]string{"original"}, []string{"256", "128", "64", "32"}...) {
		_ = os.Remove(filepath.Join(dir, avatarFileName(userID, variant)))
	}
}

func (s *Server) userAvatarFilePath(userID int) string {
	return filepath.Join(paths.DataDir(), "uploads", "avatars", avatarFileName(userID, "original"))
}

func isOverlayRequest(s *Server, r *http.Request) bool {
	host := strings.ToLower(s.requestHost(r))
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func (s *Server) handleAvatarAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.NotFound(w, r)
		return
	}
	filename := r.PathValue("filename")
	if filename == "" {
		filename = filepath.Base(r.URL.Path)
	}
	if filepath.Base(filename) != filename || !strings.HasPrefix(filename, "user_") || !strings.HasSuffix(filename, ".png") {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(filename, "user_"), ".png"), "_")
	if len(parts) != 2 || parts[1] != "original" && parts[1] != "256" && parts[1] != "128" && parts[1] != "64" && parts[1] != "32" {
		http.NotFound(w, r)
		return
	}
	userID, err := strconv.Atoi(parts[0])
	if err != nil || userID < 1 {
		http.NotFound(w, r)
		return
	}
	owner, err := s.userService.GetByID(r.Context(), userID)
	if err != nil || owner == nil || owner.IsAdmin {
		http.NotFound(w, r)
		return
	}
	settings, err := s.userService.GetSettings(r.Context(), userID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	viewer := users.GetUserFromContext(r.Context())
	if settings.Visibility == "private" && (viewer == nil || viewer.ID != userID) {
		http.NotFound(w, r)
		return
	}
	kind := ""
	query, err := resolveServerSQL("SELECT avatar_type FROM user_avatar_settings WHERE user_id = ?", s.db.GetType())
	if err != nil || s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		return read.QueryRow(query, userID).Scan(&kind)
	}) != nil || kind != "upload" {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(paths.DataDir(), "uploads", "avatars", filename)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	hash := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(hash[:]) + `"`
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("ETag", etag)
	if settings.Visibility == "private" {
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(data)
}
