package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

type userConsentRecord struct {
	ID            string `json:"id"`
	Category      string `json:"category"`
	Granted       bool   `json:"granted"`
	PolicyVersion string `json:"policy_version"`
	Source        string `json:"source"`
	OccurredAt    string `json:"occurred_at"`
}

type userDeletionRequest struct {
	Confirm  bool   `json:"confirm"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code"`
}

type userDataReauthentication struct {
	Password string `json:"password"`
	TOTPCode string `json:"totp_code"`
}

type userConsentsPageData struct {
	PageData
	State   consentState
	History []userConsentRecord
}

func regularUser(w http.ResponseWriter, r *http.Request) (*users.User, bool) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			localizedAPIError(w, r, http.StatusUnauthorized, "errors.authentication_required")
		} else {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		}
		return nil, false
	}
	return user, true
}

func (s *Server) verifyUserDataReauthentication(w http.ResponseWriter, r *http.Request, user *users.User, request userDataReauthentication) bool {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if !s.consumeUserReauthProof(r.Context(), user.ID, userSessionFingerprint(r), time.Now().UTC()) {
			reauthRequired(w)
			return false
		}
		return true
	}
	unauthorized := func(key string) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			localizedAPIError(w, r, http.StatusUnauthorized, key)
		} else {
			localizedHTTPError(w, r, http.StatusUnauthorized, key)
		}
	}
	if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, request.Password); err != nil {
		unauthorized("user_security.error_current_password")
		return false
	}
	if s.userTOTPService == nil {
		return true
	}
	if s.userTOTPService == nil {
		return true
	}
	status, err := s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
	if err != nil {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			localizedAPIError(w, r, http.StatusInternalServerError, "errors.second_factor_unavailable")
		} else {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.second_factor_unavailable")
		}
		return false
	}
	if status.TOTPEnabled && !s.userTOTPService.VerifyTOTP(r.Context(), user.ID, request.TOTPCode) && !s.userTOTPService.ConsumeRecoveryCode(r.Context(), user.ID, request.TOTPCode) {
		unauthorized("user_security.error_second_factor_invalid")
		return false
	}
	if !status.TOTPEnabled && len(status.Passkeys) > 0 {
		unauthorized("user_security.error_passkey_reauth")
		return false
	}
	return true
}

func (s *Server) handleUserConsents(w http.ResponseWriter, r *http.Request) {
	setPrivacyResponseHeaders(w)
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		state := readConsentState(r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			history, latest, err := s.loadUserConsentHistory(r.Context(), user.ID)
			if err != nil {
				localizedAPIError(w, r, http.StatusInternalServerError, "errors.consent_history_unavailable")
				return
			}
			apiresponse.Success(w, map[string]any{"latest": latest, "history": history, "browser_snapshot": state})
			return
		}
		history, _, err := s.loadUserConsentHistory(r.Context(), user.ID)
		if err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.consent_history_unavailable")
			return
		}
		data := userConsentsPageData{PageData: s.userPrivacyPageData(w, r, user, i18n.T(requestPageLanguage(r), "user_consents_page.title")), State: state, History: history}
		if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_consents.tmpl", data); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_consents_page.render_error"), err)
		}
	case http.MethodPatch:
		if !s.validatePrivacyCSRF(w, r) {
			return
		}
		values, ok := decodeAccountConsentUpdate(w, r)
		if !ok {
			return
		}
		previous := readConsentState(r)
		appended := make(map[string]bool, len(values))
		for category, granted := range values {
			appended[category] = *granted
		}
		if err := s.appendUserConsents(r.Context(), user.ID, appended, "account_update", time.Now().UTC()); err != nil {
			localizedAPIError(w, r, http.StatusInternalServerError, "errors.consent_history_append_failed")
			return
		}
		if (values["preferences"] != nil && !*values["preferences"] && previous.Preferences) || (values["analytics"] != nil && !*values["analytics"] && previous.Analytics) {
			w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
		}
		history, latest, err := s.loadUserConsentHistory(r.Context(), user.ID)
		if err != nil {
			localizedAPIError(w, r, http.StatusInternalServerError, "errors.consent_history_unavailable")
			return
		}
		s.logConsentUpdate(r, user, consentState{Essential: true, Preferences: latest["preferences"], Analytics: latest["analytics"], Timestamp: time.Now().UTC().Unix()})
		apiresponse.Success(w, map[string]any{"latest": latest, "history": history})
	case http.MethodPost:
		if err := r.ParseForm(); err != nil || !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		previous := readConsentState(r)
		state := consentState{Essential: true, Preferences: r.FormValue("consent_preferences") == "on", Analytics: r.FormValue("consent_analytics") == "on", Timestamp: time.Now().UTC().Unix()}
		if err := writeConsentState(w, state, s.requestScheme(r) == "https"); err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.consent_store_failed")
			return
		}
		if err := s.appendUserConsents(r.Context(), user.ID, map[string]bool{"preferences": state.Preferences, "analytics": state.Analytics}, "web_consent", time.Now().UTC()); err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.consent_history_append_failed")
			return
		}
		if (!state.Preferences && previous.Preferences) || (!state.Analytics && previous.Analytics) {
			w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
		}
		s.logConsentUpdate(r, user, state)
		http.Redirect(w, r, "/users/consents", http.StatusSeeOther)
	default:
		w.Header().Set("Allow", "GET, POST, PATCH")
		localizedAPIError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleUserConsentsImport(w http.ResponseWriter, r *http.Request) {
	setPrivacyResponseHeaders(w)
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedAPIError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	var request map[string]json.RawMessage
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF || len(request) != 1 {
		localizedAPIError(w, r, http.StatusBadRequest, "errors.cookie_consent_snapshot_invalid")
		return
	}
	var cookieValue string
	if raw, ok := request["cookie_consent"]; !ok || json.Unmarshal(raw, &cookieValue) != nil || cookieValue == "" {
		localizedAPIError(w, r, http.StatusBadRequest, "errors.cookie_consent_snapshot_invalid")
		return
	}
	decoded, err := url.PathUnescape(cookieValue)
	if err != nil || url.PathEscape(decoded) != cookieValue {
		localizedAPIError(w, r, http.StatusBadRequest, "errors.cookie_consent_encoding_invalid")
		return
	}
	var snapshot struct {
		Essential   *bool  `json:"essential"`
		Preferences *bool  `json:"preferences"`
		Analytics   *bool  `json:"analytics"`
		Timestamp   *int64 `json:"timestamp"`
	}
	decoder = json.NewDecoder(strings.NewReader(decoded))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&snapshot) != nil || decoder.Decode(&struct{}{}) != io.EOF || snapshot.Essential == nil || !*snapshot.Essential || snapshot.Preferences == nil || snapshot.Analytics == nil || snapshot.Timestamp == nil || *snapshot.Timestamp <= 0 {
		localizedAPIError(w, r, http.StatusBadRequest, "errors.cookie_consent_schema_invalid")
		return
	}
	canonical, err := json.Marshal(snapshot)
	if err != nil || string(canonical) != decoded {
		localizedAPIError(w, r, http.StatusBadRequest, "errors.cookie_consent_snapshot_not_compact")
		return
	}
	values := map[string]bool{"essential": *snapshot.Essential, "preferences": *snapshot.Preferences, "analytics": *snapshot.Analytics}
	if err := s.appendUserConsents(r.Context(), user.ID, values, "user_import", time.Unix(*snapshot.Timestamp, 0).UTC()); err != nil {
		localizedAPIError(w, r, http.StatusInternalServerError, "errors.consent_history_append_failed")
		return
	}
	s.logConsentUpdate(r, user, consentState{Essential: true, Preferences: *snapshot.Preferences, Analytics: *snapshot.Analytics, Timestamp: *snapshot.Timestamp})
	history, latest, err := s.loadUserConsentHistory(r.Context(), user.ID)
	if err != nil {
		localizedAPIError(w, r, http.StatusInternalServerError, "errors.consent_history_unavailable")
		return
	}
	apiresponse.Success(w, map[string]any{"latest": latest, "history": history})
}

func (s *Server) logConsentUpdate(r *http.Request, user *users.User, state consentState) {
	if s.auditService == nil {
		return
	}
	event := &audit.AuditEvent{
		Timestamp: time.Now().UTC(), UserID: int64(user.ID), Username: user.Username,
		ActorType: "user", ActorID: strconv.Itoa(user.ID), Action: "compliance.consent_updated",
		Category: "compliance", Severity: "info", Resource: "consent",
		Details:   fmt.Sprintf("essential=%t preferences=%t analytics=%t", state.Essential, state.Preferences, state.Analytics),
		IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true,
	}
	_ = s.auditService.Log(r.Context(), event)
}

func decodeAccountConsentUpdate(w http.ResponseWriter, r *http.Request) (map[string]*bool, bool) {
	decodeError := func() (map[string]*bool, bool) {
		localizedAPIError(w, r, http.StatusBadRequest, "errors.consent_update_invalid")
		return nil, false
	}
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	var body map[string]json.RawMessage
	if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF || len(body) != 1 {
		return decodeError()
	}
	raw, ok := body["consents"]
	if !ok {
		return decodeError()
	}
	var entries map[string]json.RawMessage
	if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
		return decodeError()
	}
	values := make(map[string]*bool, len(entries))
	for category, value := range entries {
		if category != "preferences" && category != "analytics" {
			return decodeError()
		}
		var granted bool
		if json.Unmarshal(value, &granted) != nil {
			return decodeError()
		}
		values[category] = &granted
	}
	return values, true
}

func (s *Server) appendUserConsents(ctx context.Context, userID int, values map[string]bool, source string, occurredAt time.Time) error {
	if len(values) == 0 || (source != "account_update" && source != "user_import" && source != "web_consent") {
		return fmt.Errorf("invalid consent history entry")
	}
	for category, granted := range values {
		if category != "essential" && category != "preferences" && category != "analytics" {
			return fmt.Errorf("invalid consent category")
		}
		if category == "essential" && !granted {
			return fmt.Errorf("essential consent cannot be disabled")
		}
		if category == "essential" && source != "user_import" {
			return fmt.Errorf("essential consent may only be imported")
		}
	}
	policyVersion := "v1"
	if s.config != nil && strings.TrimSpace(s.config.Privacy.ConsentPolicyVersion) != "" {
		policyVersion = strings.TrimSpace(s.config.Privacy.ConsentPolicyVersion)
	}
	if len(policyVersion) > 64 {
		return fmt.Errorf("consent policy version exceeds 64 characters")
	}
	return s.db.WriteForTable(ctx, "user_consents", func(tx *sql.Tx) error {
		for _, category := range []string{"essential", "preferences", "analytics"} {
			granted, exists := values[category]
			if category == "essential" && source != "user_import" {
				continue
			}
			if !exists {
				continue
			}
			var rawID [16]byte
			if _, err := rand.Read(rawID[:]); err != nil {
				return err
			}
			rawID[6] = (rawID[6] & 0x0f) | 0x40
			rawID[8] = (rawID[8] & 0x3f) | 0x80
			id := hex.EncodeToString(rawID[0:4]) + "-" + hex.EncodeToString(rawID[4:6]) + "-" + hex.EncodeToString(rawID[6:8]) + "-" + hex.EncodeToString(rawID[8:10]) + "-" + hex.EncodeToString(rawID[10:16])
			query := `INSERT INTO user_consents (id, user_id, category, granted, policy_version, source, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
			if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
				query = `INSERT INTO user_consents (id, user_id, category, granted, policy_version, source, occurred_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`
			}
			query, err := resolveServerSQL(query, s.db.GetType())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, query, id, userID, category, granted, policyVersion, source, occurredAt.UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Server) loadUserConsentHistory(ctx context.Context, userID int) ([]userConsentRecord, map[string]bool, error) {
	query := `SELECT id, category, granted, policy_version, source, occurred_at FROM user_consents WHERE user_id = ? ORDER BY occurred_at, id`
	if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
		query = `SELECT id, category, granted, policy_version, source, occurred_at FROM user_consents WHERE user_id = $1 ORDER BY occurred_at, id`
	}
	query, err := resolveServerSQL(query, s.db.GetType())
	if err != nil {
		return nil, nil, err
	}
	history := make([]userConsentRecord, 0)
	latest := map[string]bool{"essential": true}
	err = s.db.Read(ctx, func(q database.ReadQuerier) error {
		rows, err := q.Query(query, userID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var record userConsentRecord
			if err := rows.Scan(&record.ID, &record.Category, &record.Granted, &record.PolicyVersion, &record.Source, &record.OccurredAt); err != nil {
				return err
			}
			history = append(history, record)
			latest[record.Category] = record.Granted
		}
		return rows.Err()
	})
	if err != nil {
		return nil, nil, err
	}
	return history, latest, nil
}

func readConsentState(r *http.Request) consentState {
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return consentState{}
	}
	decoded, err := urlPathUnescape(cookie.Value)
	if err != nil {
		return consentState{}
	}
	var state consentState
	if json.Unmarshal([]byte(decoded), &state) != nil {
		return consentState{}
	}
	return state
}

func writeConsentState(w http.ResponseWriter, state consentState, secure bool) error {
	value, err := json.Marshal(state)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(value)), Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
	return nil
}

func urlPathUnescape(value string) (string, error) {
	return url.PathUnescape(value)
}

func (s *Server) handleUserDataExportPage(w http.ResponseWriter, r *http.Request) {
	setPrivacyResponseHeaders(w)
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !s.validatePrivacyFormCSRF(w, r) {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.form_expired")
			return
		}
		reauth := userDataReauthentication{Password: r.FormValue("password"), TOTPCode: r.FormValue("totp_code")}
		if !s.verifyUserDataReauthentication(w, r, user, reauth) {
			return
		}
		id, err := s.createUserDataRequest(r, user.ID, "export")
		if err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.export_request_create_failed")
			return
		}
		http.Redirect(w, r, "/users/data/requests/"+id, http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	data := struct{ PageData }{PageData: s.userPrivacyPageData(w, r, user, i18n.T(requestPageLanguage(r), "user_data_pages.export_title"))}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_data_export.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_data_pages.render_error"), err)
	}
}

func (s *Server) handleUserDataExportAPI(w http.ResponseWriter, r *http.Request) {
	setPrivacyResponseHeaders(w)
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedAPIError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if !s.validatePrivacyCSRF(w, r) {
		return
	}
	var request struct{}
	if decodePrivacyJSON(w, r, &request) != nil {
		localizedAPIError(w, r, http.StatusBadRequest, "errors.export_request_invalid")
		return
	}
	if !s.verifyUserDataReauthentication(w, r, user, userDataReauthentication{}) {
		return
	}
	id, err := s.createUserDataRequest(r, user.ID, "export")
	if err != nil {
		localizedAPIError(w, r, http.StatusInternalServerError, "errors.export_request_create_failed")
		return
	}
	apiresponse.Write(w, http.StatusAccepted, map[string]string{"request_id": id, "status": "queued", "status_url": "/api/" + s.config.Server.APIVersion + "/users/data/requests/" + id})
}

func (s *Server) handleUserDataExportDownload(w http.ResponseWriter, r *http.Request) {
	setPrivacyResponseHeaders(w)
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedAPIError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	id := r.PathValue("id")
	if id == "" {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		id = parts[len(parts)-1]
	}
	var status string
	query, err := resolveServerSQL("SELECT status FROM privacy_requests WHERE id = ? AND user_id = ? AND kind = 'export'", s.db.GetType())
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.data_export_read_failed")
		return
	}
	err = s.db.Read(r.Context(), func(q database.ReadQuerier) error {
		return q.QueryRow(query, id, user.ID).Scan(&status)
	})
	if err != nil || status != "ready" {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			localizedAPIError(w, r, http.StatusNotFound, "errors.export_not_found")
		} else {
			http.NotFound(w, r)
		}
		return
	}
	data, err := s.readUserExport(id, user.ID)
	if err != nil {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			localizedAPIError(w, r, http.StatusInternalServerError, "errors.data_export_generation_failed")
		} else {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.data_export_read_failed")
		}
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="tachyonci-data-export.json"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) userExportData(ctx context.Context, user *users.User) (map[string]any, error) {
	profile := *user
	profile.APIToken = ""
	publicProfile, err := s.userService.GetPublicProfile(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	settings, err := s.userService.GetSettings(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	avatar, err := s.getUserAvatar(ctx, user)
	if err != nil {
		return nil, err
	}
	ownedProjects, err := s.projectService.ListByUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	userCredentials, err := s.credentialService.ListUserCredentials(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	connections, err := s.infrastructureService.ListConnections(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	budgets, err := s.infrastructureService.GetBudgets(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	projectCredentials := make(map[int]any, len(ownedProjects))
	projectBuilds := make(map[int]any, len(ownedProjects))
	projectArtifacts := make(map[int]any)
	for _, project := range ownedProjects {
		items, err := s.credentialService.ListProjectCredentials(ctx, project.ID, user.ID)
		if err != nil {
			return nil, err
		}
		projectCredentials[project.ID] = items
		buildItems, err := s.buildService.ListByProject(ctx, project.ID, 0)
		if err != nil {
			return nil, err
		}
		projectBuilds[project.ID] = buildItems
		for _, build := range buildItems {
			artifacts, err := s.artifactService.ListByBuild(ctx, build.ID)
			if err != nil {
				return nil, err
			}
			projectArtifacts[build.ID] = artifacts
		}
	}
	notifications, err := s.userExportNotifications(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	notificationPreferences, err := s.readUserNotificationPreferences(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	consentHistory, _, err := s.loadUserConsentHistory(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	activity, err := s.userExportActivity(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	dailyCounts, err := s.userExportDailyCounts(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	avatarAssets, err := s.userExportAvatarAssets(user.ID, avatar.Type)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"format": 1, "generated_at": time.Now().UTC(), "profile": profile,
		"public_profile": publicProfile, "preferences": settings, "avatar": avatar,
		"projects": ownedProjects, "project_credentials": projectCredentials,
		"builds": projectBuilds, "artifacts": projectArtifacts,
		"user_credentials": userCredentials, "infrastructure_connections": connections,
		"infrastructure_budgets": budgets, "notifications": notifications,
		"notification_preferences": notificationPreferences, "consents": consentHistory, "activity": activity,
		"api_daily_counts": dailyCounts, "avatar_assets": avatarAssets,
	}, nil
}

type userExportActivityRecord struct {
	ID         int64     `json:"id"`
	EventType  string    `json:"event_type"`
	OccurredAt time.Time `json:"occurred_at"`
	Result     string    `json:"result"`
}

type userExportDailyCount struct {
	ActivityDate string `json:"activity_date"`
	RequestCount int64  `json:"request_count"`
}

func (s *Server) userExportActivity(ctx context.Context, userID int) ([]userExportActivityRecord, error) {
	query, err := resolveServerSQL("SELECT id, event_type, created_at, result FROM user_activity WHERE user_id = ? ORDER BY created_at, id", s.db.GetType())
	if err != nil {
		return nil, err
	}
	items := make([]userExportActivityRecord, 0)
	err = s.db.Read(ctx, func(q database.ReadQuerier) error {
		rows, err := q.Query(query, userID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item userExportActivityRecord
			var createdAt int64
			if err := rows.Scan(&item.ID, &item.EventType, &createdAt, &item.Result); err != nil {
				return err
			}
			item.OccurredAt = time.Unix(createdAt, 0).UTC()
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Server) userExportDailyCounts(ctx context.Context, userID int) ([]userExportDailyCount, error) {
	query := "SELECT activity_date, request_count FROM user_api_daily_counts WHERE user_id = ? ORDER BY activity_date"
	if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
		query = "SELECT TO_CHAR(activity_date, 'YYYY-MM-DD'), request_count FROM user_api_daily_counts WHERE user_id = $1 ORDER BY activity_date"
	}
	query, err := resolveServerSQL(query, s.db.GetType())
	if err != nil {
		return nil, err
	}
	items := make([]userExportDailyCount, 0)
	err = s.db.Read(ctx, func(q database.ReadQuerier) error {
		rows, err := q.Query(query, userID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item userExportDailyCount
			if err := rows.Scan(&item.ActivityDate, &item.RequestCount); err != nil {
				return err
			}
			if len(item.ActivityDate) >= len("2006-01-02") {
				item.ActivityDate = item.ActivityDate[:len("2006-01-02")]
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Server) userExportAvatarAssets(userID int, avatarType string) (map[string]string, error) {
	assets := make(map[string]string)
	if avatarType != "upload" {
		return assets, nil
	}
	dir := filepath.Join(paths.DataDir(), "uploads", "avatars")
	for _, variant := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(dir, avatarFileName(userID, variant))
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("avatar export asset is not a regular file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		assets[variant+".png"] = base64.StdEncoding.EncodeToString(data)
	}
	return assets, nil
}

func (s *Server) userExportNotifications(ctx context.Context, userID int) ([]userNotification, error) {
	query, err := resolveServerSQL("SELECT id, type, title, message, url, read_at, created_at FROM user_notifications WHERE user_id = ? ORDER BY created_at, id", s.db.GetType())
	if err != nil {
		return nil, err
	}
	items := make([]userNotification, 0)
	err = s.db.Read(ctx, func(q database.ReadQuerier) error {
		rows, err := q.Query(query, userID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item userNotification
			var readAt sql.NullTime
			if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.URL, &readAt, &item.CreatedAt); err != nil {
				return err
			}
			if readAt.Valid {
				item.ReadAt = &readAt.Time
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Server) handleUserDataDelete(w http.ResponseWriter, r *http.Request) {
	setPrivacyResponseHeaders(w)
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") && r.Method == http.MethodGet {
		data := struct{ PageData }{PageData: s.userPrivacyPageData(w, r, user, i18n.T(requestPageLanguage(r), "user_data_pages.delete_title"))}
		if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_data_delete.tmpl", data); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_data_pages.render_error"), err)
		}
		return
	}
	var request userDeletionRequest
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			localizedAPIError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		if !s.validatePrivacyCSRF(w, r) {
			return
		}
		var apiRequest struct {
			Confirm bool `json:"confirm"`
		}
		if decodePrivacyJSON(w, r, &apiRequest) != nil {
			localizedAPIError(w, r, http.StatusBadRequest, "errors.deletion_request_invalid")
			return
		}
		request.Confirm = apiRequest.Confirm
	} else {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		if r.ParseForm() != nil || !s.validatePrivacyFormCSRF(w, r) {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.deletion_request_invalid")
			return
		}
		request.Confirm = r.FormValue("confirm") == "yes"
		request.Password = r.FormValue("password")
		request.TOTPCode = r.FormValue("totp_code")
	}
	if !request.Confirm {
		localizedAPIError(w, r, http.StatusBadRequest, "errors.deletion_confirmation_required")
		return
	}
	if !s.verifyUserDataReauthentication(w, r, user, userDataReauthentication{Password: request.Password, TOTPCode: request.TOTPCode}) {
		return
	}
	requestID, statusCapability, err := s.createUserDataRequestWithStatus(r, user.ID, "deletion")
	if err != nil {
		localizedAPIError(w, r, http.StatusInternalServerError, "errors.deletion_request_create_failed")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Location", "/api/"+s.config.Server.APIVersion+"/users/data/requests/"+requestID)
		apiresponse.Write(w, http.StatusAccepted, map[string]string{"request_id": requestID, "status": "queued", "status_url": "/api/" + s.config.Server.APIVersion + "/users/data/requests/" + requestID, "status_capability": statusCapability})
		return
	}
	data := struct {
		PageData
		RequestID        string
		StatusCapability string
	}{PageData: s.userPrivacyPageData(w, r, user, i18n.T(requestPageLanguage(r), "user_data_pages.created_title")), RequestID: requestID, StatusCapability: statusCapability}
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_data_request_created.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_data_pages.render_error"), err)
	}
}

func decodePrivacyJSON(w http.ResponseWriter, r *http.Request, value any) error {
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return fmt.Errorf("request body must contain one JSON value")
	}
	return nil
}

func (s *Server) userPrivacyPageData(w http.ResponseWriter, r *http.Request, user *users.User, title string) PageData {
	data := PageData{Title: title, User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}}
	s.populatePageData(&data, r)
	data.Active = "privacy"
	data.NoIndex = true
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	setPrivacyResponseHeaders(w)
	return data
}

func setPrivacyResponseHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
}

func (s *Server) validatePrivacyCSRF(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookieName)
	token := r.Header.Get("X-CSRF-Token")
	if err != nil || token == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(token)) != 1 || !s.csrfManager.ValidateToken(sessionID(r), token) {
		localizedAPIError(w, r, http.StatusForbidden, "errors.csrf_invalid")
		return false
	}
	return true
}

func (s *Server) validatePrivacyFormCSRF(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookieName)
	token := r.FormValue("csrf_token")
	if err != nil || token == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(token)) != 1 || !s.csrfManager.ValidateToken(sessionID(r), token) {
		localizedHTTPError(w, r, http.StatusForbidden, "errors.csrf_invalid")
		return false
	}
	return true
}
