package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/graphql"
	users "github.com/webappsgo/tachyonci/src/user"
)

func (s *Server) lookupGraphQLPublicUser(ctx context.Context, username string) (*graphql.PublicUser, error) {
	profile, err := s.userService.GetByUsername(ctx, username)
	if err != nil || profile.IsAdmin {
		return nil, nil
	}
	settings, err := s.userService.GetSettings(ctx, profile.ID)
	if err != nil {
		return nil, err
	}
	viewer := users.GetUserFromContext(ctx)
	if settings.Visibility == "private" && (viewer == nil || viewer.ID != profile.ID) {
		return nil, nil
	}
	publicProfile, err := s.userService.GetPublicProfile(ctx, profile.ID)
	if err != nil {
		return nil, err
	}
	avatar, err := s.getUserAvatar(ctx, profile)
	if err != nil {
		return nil, err
	}
	request, _ := graphql.HTTPRequest(ctx)
	overlay := request != nil && isOverlayRequest(s, request)
	if overlay && avatar.Type != "upload" {
		avatar = avatarResponse{Type: "gravatar", URL: "/static/icons/icon-72.png"}
	}
	avatar = prefixAvatarResponse(baseURLFromRequest(request, configuredBaseURL(s)), avatar)
	result := &graphql.PublicUser{
		Username: profile.Username, DisplayName: publicProfile.DisplayName, Bio: publicProfile.Bio,
		Location: publicProfile.Location, Avatar: &graphql.PublicAvatar{Type: avatar.Type, Variants: []*graphql.PublicAvatarVariant{}},
		CreatedAt: profile.CreatedAt.UTC().Format(time.RFC3339),
	}
	if publicProfile.Website != "" && !overlay {
		result.Website = &publicProfile.Website
	}
	if settings.ShowEmail && !overlay {
		result.Email = &profile.Email
	}
	if avatar.URL != "" {
		result.Avatar.URL = &avatar.URL
	}
	for size, url := range avatar.URLs {
		result.Avatar.Variants = append(result.Avatar.Variants, &graphql.PublicAvatarVariant{Size: size, URL: url})
	}
	sort.Slice(result.Avatar.Variants, func(i, j int) bool { return result.Avatar.Variants[i].Size < result.Avatar.Variants[j].Size })
	return result, nil
}

func (s *Server) handlePublicUserProfile(w http.ResponseWriter, r *http.Request) {
	notFound := func() {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.user_not_found")
			return
		}
		s.handle404(w, r)
	}
	username := r.PathValue("username")
	if username == "" {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) > 0 {
			username = parts[len(parts)-1]
		}
	}
	profile, err := s.userService.GetByUsername(r.Context(), username)
	if err != nil || profile.IsAdmin {
		notFound()
		return
	}
	settings, err := s.userService.GetSettings(r.Context(), profile.ID)
	if err != nil {
		notFound()
		return
	}
	viewer := users.GetUserFromContext(r.Context())
	if settings.Visibility == "private" && (viewer == nil || viewer.ID != profile.ID) {
		notFound()
		return
	}
	publicProfile, err := s.userService.GetPublicProfile(r.Context(), profile.ID)
	if err != nil {
		notFound()
		return
	}
	avatar, err := s.getUserAvatar(r.Context(), profile)
	if err != nil {
		notFound()
		return
	}
	overlay := isOverlayRequest(s, r)
	if overlay && avatar.Type != "upload" {
		avatar = avatarResponse{Type: "gravatar", URL: "/static/icons/icon-72.png"}
	}
	avatar = prefixAvatarResponse(baseURLFromRequest(r, configuredBaseURL(s)), avatar)
	createdAt := profile.CreatedAt.UTC().Format(time.RFC3339)
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		data := publicUserProfilePageData{
			PageData: PageData{Title: profile.Username + " | Profile", Active: "", User: nil},
			Username: profile.Username, DisplayName: publicProfile.DisplayName, Bio: publicProfile.Bio,
			Location: publicProfile.Location, Website: publicProfile.Website, WebsiteLink: !overlay, Avatar: avatar, CreatedAt: createdAt,
		}
		if settings.ShowEmail && !overlay {
			data.Email = profile.Email
		}
		s.populatePageData(&data.PageData, r)
		data.Avatar = prefixAvatarResponse(data.BaseURL, data.Avatar)
		data.NoIndex = settings.Visibility == "private"
		if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/public_user_profile.tmpl", data); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Failed to render public profile", err)
		}
		return
	}
	result := map[string]any{
		"username": profile.Username, "display_name": publicProfile.DisplayName, "bio": publicProfile.Bio,
		"location": publicProfile.Location, "avatar": avatar,
		"created_at": createdAt,
	}
	if !overlay {
		result["website"] = publicProfile.Website
	}
	if settings.ShowEmail && !overlay {
		result["email"] = profile.Email
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		apiresponse.Success(w, result)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintf(w, "User: %s\n", profile.Username)
}

type publicUserProfilePageData struct {
	PageData
	Username    string
	DisplayName string
	Bio         string
	Location    string
	Website     string
	WebsiteLink bool
	Avatar      avatarResponse
	Email       string
	CreatedAt   string
}

func (s *Server) createUserDataRequest(r *http.Request, userID int, kind string) (string, error) {
	id, _, err := s.createUserDataRequestWithStatus(r, userID, kind)
	return id, err
}

func (s *Server) createUserDataRequestWithStatus(r *http.Request, userID int, kind string) (string, string, error) {
	if kind == "deletion" {
		kind = "delete"
	}
	if kind != "delete" && kind != "export" {
		return "", "", fmt.Errorf("unsupported privacy request kind")
	}
	var id string
	created := false
	states := "'queued', 'processing'"
	if kind == "export" {
		states += ", 'ready'"
	}
	query, err := resolveServerSQL("SELECT id FROM privacy_requests WHERE user_id = ? AND kind = ? AND status IN ("+states+") ORDER BY created_at LIMIT 1", s.db.GetType())
	if err != nil {
		return "", "", err
	}
	err = s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		return read.QueryRow(query, userID, kind).Scan(&id)
	})
	if err != nil && err != sql.ErrNoRows {
		return "", "", err
	}
	if id == "" {
		idBytes := make([]byte, 16)
		if _, err := rand.Read(idBytes); err != nil {
			return "", "", err
		}
		idBytes[6] = (idBytes[6] & 0x0f) | 0x40
		idBytes[8] = (idBytes[8] & 0x3f) | 0x80
		id = fmt.Sprintf("%x-%x-%x-%x-%x", idBytes[0:4], idBytes[4:6], idBytes[6:8], idBytes[8:10], idBytes[10:16])
		now := time.Now().UTC().Unix()
		runAfter := now
		if kind == "delete" {
			runAfter += int64((24 * time.Hour).Seconds())
		}
		subjectRef, err := s.privacySubjectRef(r.Context(), userID, now)
		if err != nil {
			return "", "", err
		}
		activeKey := subjectRef + ":" + kind
		query, err := resolveServerSQL("INSERT INTO privacy_requests (id, kind, user_id, subject_ref, status, active_key, run_after, created_at, updated_at) VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?)", s.db.GetType())
		if err != nil {
			return "", "", err
		}
		if err := s.db.WriteForTable(r.Context(), "privacy_requests", func(tx *sql.Tx) error {
			_, err := tx.ExecContext(r.Context(), query, id, kind, userID, subjectRef, activeKey, runAfter, now, now)
			return err
		}); err != nil {
			return "", "", err
		}
		created = true
	}
	if kind != "delete" {
		return id, "", nil
	}
	if !created {
		return id, "", nil
	}
	capabilityBytes := make([]byte, 32)
	if _, err := rand.Read(capabilityBytes); err != nil {
		return "", "", err
	}
	capability := base64.RawURLEncoding.EncodeToString(capabilityBytes)
	digest := sha256.Sum256([]byte(capability))
	query, err = resolveServerSQL("UPDATE privacy_requests SET status_hash = ? WHERE id = ? AND kind = 'delete' AND status_hash IS NULL", s.db.GetType())
	if err != nil {
		return "", "", err
	}
	err = s.db.WriteForTable(r.Context(), "privacy_requests", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(r.Context(), query, hex.EncodeToString(digest[:]), id)
		return err
	})
	if err != nil {
		return "", "", err
	}
	return id, capability, nil
}

func (s *Server) privacySubjectRef(ctx context.Context, userID int, now int64) (string, error) {
	var subjectRef string
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	newSubjectRef := hex.EncodeToString(bytes)
	err := s.db.WriteForTable(ctx, "privacy_subjects", func(tx *sql.Tx) error {
		query, err := resolveServerSQL("SELECT subject_ref FROM privacy_subjects WHERE user_id = ?", s.db.GetType())
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, query, userID).Scan(&subjectRef); err == nil {
			return nil
		} else if err != sql.ErrNoRows {
			return err
		}
		query, err = resolveServerSQL("INSERT INTO privacy_subjects (subject_ref, user_id, created_at) VALUES (?, ?, ?)", s.db.GetType())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, query, newSubjectRef, userID, now); err != nil {
			return err
		}
		subjectRef = newSubjectRef
		return nil
	})
	if err != nil {
		// A concurrent remote transaction may have inserted the unique user mapping.
		query, resolveErr := resolveServerSQL("SELECT subject_ref FROM privacy_subjects WHERE user_id = ?", s.db.GetType())
		if resolveErr != nil {
			return "", resolveErr
		}
		if readErr := s.db.Read(ctx, func(read database.ReadQuerier) error {
			return read.QueryRow(query, userID).Scan(&subjectRef)
		}); readErr == nil {
			return subjectRef, nil
		}
		return "", err
	}
	return subjectRef, nil
}

func (s *Server) handleUserDataRequestState(w http.ResponseWriter, r *http.Request) {
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	id := r.PathValue("request_id")
	if id == "" {
		http.NotFound(w, r)
		return
	}
	var request struct {
		ID        string `json:"request_id"`
		Kind      string `json:"kind"`
		Status    string `json:"status"`
		ErrorCode string `json:"error_code,omitempty"`
		CreatedAt int64  `json:"created_at"`
		Download  string `json:"download_url,omitempty"`
	}
	query, err := resolveServerSQL("SELECT id, kind, status, COALESCE(error_code, ''), created_at FROM privacy_requests WHERE id = ? AND user_id = ?", s.db.GetType())
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
		return
	}
	err = s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		return read.QueryRow(query, id, user.ID).Scan(&request.ID, &request.Kind, &request.Status, &request.ErrorCode, &request.CreatedAt)
	})
	if err != nil {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
		} else {
			http.NotFound(w, r)
		}
		return
	}
	if request.Kind == "export" && request.Status == "ready" {
		request.Download = "/users/data/export/" + request.ID
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		apiresponse.Success(w, request)
		return
	}
	data := struct {
		PageData
		RequestID string
		Kind      string
		Status    string
		ErrorCode string
		Download  string
		CreatedAt time.Time
	}{
		PageData:  s.userPrivacyPageData(w, r, user, i18n.T(requestPageLanguage(r), "user_data_pages.data_status_title")),
		RequestID: request.ID, Kind: request.Kind, Status: request.Status,
		ErrorCode: request.ErrorCode, Download: request.Download, CreatedAt: time.Unix(request.CreatedAt, 0).UTC(),
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_data_request.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_data_pages.render_error"), err)
	}
}

func (s *Server) handleUserDataRequestStatusCapability(w http.ResponseWriter, r *http.Request) {
	setPrivacyResponseHeaders(w)
	requestID := r.PathValue("request_id")
	if requestID == "" {
		http.NotFound(w, r)
		return
	}
	data := struct {
		PageData
		RequestID string
		Status    string
		Kind      string
		Error     string
	}{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_data_pages.status_title"), Active: "privacy"}, RequestID: requestID}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if r.ParseForm() != nil || !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		capability := r.FormValue("status_capability")
		digest := sha256.Sum256([]byte(capability))
		now := time.Now().UTC().Unix()
		query, err := resolveServerSQL("UPDATE privacy_requests SET status_used_at = ? WHERE status_hash = ? AND id = ? AND status_expires_at > ? AND status_used_at IS NULL AND kind = 'delete' AND status IN ('completed', 'failed', 'cancelled', 'expired')", s.db.GetType())
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_data_pages.status_error"), err)
			return
		}
		var result sql.Result
		err = s.db.WriteForTable(r.Context(), "privacy_requests", func(tx *sql.Tx) error {
			var err error
			result, err = tx.ExecContext(r.Context(), query, now, hex.EncodeToString(digest[:]), requestID, now)
			return err
		})
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_data_pages.status_error"), err)
			return
		}
		if affected, rowsErr := result.RowsAffected(); rowsErr != nil || affected != 1 {
			data.Error = "user_data_pages.status_error"
			w.WriteHeader(http.StatusBadRequest)
		} else if err := s.db.Read(r.Context(), func(read database.ReadQuerier) error {
			query, err := resolveServerSQL("SELECT kind, status FROM privacy_requests WHERE id = ?", s.db.GetType())
			if err != nil {
				return err
			}
			return read.QueryRow(query, requestID).Scan(&data.Kind, &data.Status)
		}); err != nil {
			http.NotFound(w, r)
			return
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_data_request_status.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_data_pages.render_error"), err)
	}
}

func (s *Server) handleUserDataDeleteCancel(w http.ResponseWriter, r *http.Request) {
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var reauth userDataReauthentication
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if !s.validatePrivacyCSRF(w, r) {
			return
		}
		var body struct{}
		if decodePrivacyJSON(w, r, &body) != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.deletion_request_invalid")
			return
		}
	} else {
		if r.ParseForm() != nil || !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		reauth = userDataReauthentication{Password: r.FormValue("password"), TOTPCode: r.FormValue("totp_code")}
	}
	if !s.verifyUserDataReauthentication(w, r, user, reauth) {
		return
	}
	id := r.PathValue("request_id")
	now := time.Now().UTC().Unix()
	var result sql.Result
	err := s.db.WriteForTable(r.Context(), "privacy_requests", func(tx *sql.Tx) error {
		var subjectRef string
		query, err := resolveServerSQL("SELECT subject_ref FROM privacy_requests WHERE id = ? AND user_id = ? AND kind = 'delete' AND status = 'queued'", s.db.GetType())
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(r.Context(), query, id, user.ID).Scan(&subjectRef); err != nil {
			return err
		}
		query, err = resolveServerSQL("UPDATE privacy_requests SET status = 'cancelled', active_key = ?, status_expires_at = ?, finished_at = ?, updated_at = ? WHERE id = ? AND user_id = ? AND kind = 'delete' AND status = 'queued' AND created_at >= ?", s.db.GetType())
		if err != nil {
			return err
		}
		result, err = tx.ExecContext(r.Context(), query, subjectRef+":delete:"+id, now+int64((30*24*time.Hour).Seconds()), now, now, id, user.ID, now-int64((24*time.Hour).Seconds()))
		return err
	})
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.user_operation_failed")
		return
	}
	count, err := result.RowsAffected()
	if err != nil || count == 0 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.deletion_request_invalid")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		apiresponse.Success(w, map[string]string{"request_id": id, "status": "cancelled"})
		return
	}
	http.Redirect(w, r, "/users/data/requests/"+id, http.StatusSeeOther)
}
