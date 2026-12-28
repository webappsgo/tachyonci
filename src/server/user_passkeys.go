package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

func (s *Server) handleUserPasskeysAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		status, err := s.userService.GetPasskeySecurityStatus(r.Context(), user.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.account_security_unavailable")
			return
		}
		apiresponse.Success(w, status)
	case http.MethodPost:
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	default:
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleUserPasskeyRegistrationStartAPI(w http.ResponseWriter, r *http.Request) {
	s.handleUserPasskeyRegistrationAPI(w, r, "start")
}

func (s *Server) handleUserPasskeyRegistrationCompleteAPI(w http.ResponseWriter, r *http.Request) {
	s.handleUserPasskeyRegistrationAPI(w, r, "complete")
}

func (s *Server) handleUserPasskeyRegistrationAPI(w http.ResponseWriter, r *http.Request, step string) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	s.handleUserPasskeyPost(w, r, user, step)
}

func (s *Server) handleUserPasskeyRegistrationWeb(w http.ResponseWriter, r *http.Request, step string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if !s.csrfManager.ValidateToken(sessionID(r), r.Header.Get("X-CSRF-Token")) {
		s.rejectCSRF(w, r)
		return
	}
	s.handleUserPasskeyRegistrationAPI(w, r, step)
}

func (s *Server) handleUserPasskeyPost(w http.ResponseWriter, r *http.Request, user *users.User, step string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024*1024))
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.passkey_request_invalid")
		return
	}
	var request struct {
		CurrentPassword string          `json:"current_password"`
		ChallengeID     string          `json:"challenge_id"`
		Credential      json.RawMessage `json:"credential"`
		Name            string          `json:"name"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.passkey_request_invalid")
		return
	}
	if step == "start" && (request.ChallengeID != "" || len(request.Credential) != 0 || request.Name != "") || step == "complete" && (request.ChallengeID == "" || len(request.Credential) == 0 || request.CurrentPassword != "" || strings.TrimSpace(request.Name) == "") {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "invalid passkey registration step")
		return
	}
	rp, rpID, origin, err := s.adminWebAuthn(r)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "passkeys are unavailable for this host")
		return
	}
	if step == "start" {
		if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, request.CurrentPassword); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "current password is invalid")
			return
		}
		webUser, err := s.userService.PasskeyRegistrationUser(r.Context(), user.ID, rpID)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "passkey setup is unavailable")
			return
		}
		options, session, err := rp.BeginRegistration(webUser, webauthn.WithRegistrationOrigin(origin))
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.passkey_registration_start_failed")
			return
		}
		challenge, err := s.userService.CreateWebAuthnChallenge(r.Context(), user.ID, "registration", rpID, origin, userSessionFingerprint(r), session)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.passkey_registration_start_failed")
			return
		}
		apiresponse.Success(w, map[string]any{"options": options, "challenge_id": challenge})
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	session, challengeUserID, err := s.userService.ConsumeWebAuthnChallenge(r.Context(), request.ChallengeID, "registration", rpID, origin, userSessionFingerprint(r))
	if err != nil || challengeUserID != user.ID {
		apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "passkey registration expired or invalid")
		return
	}
	webUser, err := s.userService.PasskeyRegistrationUser(r.Context(), user.ID, rpID)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "passkey registration is unavailable")
		return
	}
	registrationRequest := r.Clone(r.Context())
	registrationRequest.Body = io.NopCloser(bytes.NewReader(request.Credential))
	registrationRequest.Header.Set("Content-Type", "application/json")
	credential, err := rp.FinishRegistration(webUser, *session, registrationRequest)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "passkey could not be registered")
		return
	}
	codes, acknowledgementID, err := s.userService.SavePasskey(r.Context(), user.ID, rpID, request.Name, credential, webUser.Handle)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "passkey could not be stored")
		return
	}
	id := base64RawURL(credential.ID)
	apiresponse.Success(w, map[string]any{
		"passkey":            users.PasskeySummary{ID: id, Name: request.Name, Enabled: false},
		"recovery_keys":      codes,
		"acknowledgement_id": acknowledgementID,
	})
}

func (s *Server) handleUserPasskeySubroute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/users/security/passkeys/"
	id := strings.TrimPrefix(r.URL.Path, base)
	if id == "" || strings.Contains(id, "/") {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.passkey_not_found")
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if err := s.userService.RevokePasskey(r.Context(), user.ID, id); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.passkey_not_found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func base64RawURL(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}
