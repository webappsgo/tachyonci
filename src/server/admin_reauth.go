package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
)

func (s *Server) handleAdminReauthenticatePasskeyChallengeAPI(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account, ok := s.adminProfileFromRequest(w, r)
	if !ok {
		return
	}
	if account.Username != username {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.admin_profile_mismatch")
		return
	}
	binding := passkeyRequestBinding(r, admin.AdminCookieName)
	if binding == "" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	rp, rpID, origin, err := s.adminWebAuthn(r)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "passkey reauthentication is unavailable for this origin")
		return
	}
	user, err := s.adminService.PasskeyLoginUser(r.Context(), account.ID, rpID)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "passkey reauthentication is unavailable")
		return
	}
	options, session, err := rp.BeginLogin(user, webauthn.WithLoginOrigin(origin), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.passkey_challenge_issue_failed")
		return
	}
	challengeID, err := s.adminService.CreateWebAuthnChallenge(r.Context(), account.ID, "reauthentication", rpID, origin, binding, session)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.passkey_challenge_issue_failed")
		return
	}
	apiresponse.Success(w, map[string]any{"challenge_id": challengeID, "public_key": options})
}

func (s *Server) handleAdminReauthenticatePasskeyChallengeWeb(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if _, err := r.Cookie(admin.AdminCookieName); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if !s.validateAdminSessionCSRF(r) {
		s.rejectCSRF(w, r)
		return
	}
	s.handleAdminReauthenticatePasskeyChallengeAPI(w, r, username)
}

func (s *Server) verifyAdminReauthPasskey(r *http.Request, adminID int, challengeID string, assertion json.RawMessage) bool {
	if challengeID == "" || len(assertion) == 0 || !json.Valid(assertion) {
		return false
	}
	binding := passkeyRequestBinding(r, admin.AdminCookieName)
	if binding == "" {
		return false
	}
	rp, rpID, origin, err := s.adminWebAuthn(r)
	if err != nil {
		return false
	}
	session, challengeAdminID, err := s.adminService.ConsumeWebAuthnChallenge(r.Context(), challengeID, "reauthentication", rpID, origin, binding)
	if err != nil || challengeAdminID != adminID {
		return false
	}
	user, err := s.adminService.PasskeyLoginUser(r.Context(), adminID, rpID)
	if err != nil {
		return false
	}
	assertionRequest := r.Clone(r.Context())
	assertionRequest.Body = io.NopCloser(bytes.NewReader(assertion))
	assertionRequest.Header.Set("Content-Type", "application/json")
	credential, err := rp.FinishLogin(user, *session, assertionRequest)
	return err == nil && s.adminService.SavePasskeyCredential(r.Context(), credential, rpID) == nil
}

func (s *Server) verifyAdminTokenSecondFactor(r *http.Request, adminID int, status admin.SecurityStatus, totpCode, challengeID string, assertion json.RawMessage) bool {
	if !status.TOTPEnabled && !enabledAdminPasskey(status.Passkeys) {
		return true
	}
	if strings.TrimSpace(totpCode) != "" && status.TOTPEnabled && s.adminService.VerifyTOTP(r.Context(), adminID, strings.TrimSpace(totpCode)) {
		return true
	}
	return enabledAdminPasskey(status.Passkeys) && s.verifyAdminReauthPasskey(r, adminID, challengeID, assertion)
}

func enabledAdminPasskey(passkeys []admin.PasskeySummary) bool {
	for _, passkey := range passkeys {
		if passkey.Enabled {
			return true
		}
	}
	return false
}
