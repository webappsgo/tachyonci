package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

type userReauthChallenge struct {
	userID      int
	fingerprint string
	origin      string
	rpID        string
	expiresAt   time.Time
}

type userReauthRuntime struct {
	mu         sync.Mutex
	challenges map[string]userReauthChallenge
}

func newUserReauthRuntime() *userReauthRuntime {
	return &userReauthRuntime{challenges: make(map[string]userReauthChallenge)}
}

func tokenDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func userSessionFingerprint(r *http.Request) string {
	binding := passkeyRequestBinding(r, users.AuthCookieName)
	if binding == "" {
		return tokenDigest("anonymous")
	}
	return binding
}

func passkeyRequestBinding(r *http.Request, cookieName string) string {
	credential := strings.TrimSpace(r.Header.Get("Authorization"))
	if credential != "" {
		return tokenDigest("header:" + credential)
	}
	if cookie, err := r.Cookie(cookieName); err == nil && cookie.Value != "" {
		return tokenDigest("cookie:" + cookie.Value)
	}
	return ""
}

func (runtime *userReauthRuntime) saveChallenge(token string, challenge userReauthChallenge) {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	now := time.Now().UTC()
	for key, value := range runtime.challenges {
		if !now.Before(value.expiresAt) {
			delete(runtime.challenges, key)
		}
	}
	runtime.challenges[tokenDigest(token)] = challenge
}

func (runtime *userReauthRuntime) consumeChallenge(token string, userID int, fingerprint string, now time.Time) (userReauthChallenge, bool) {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	key := tokenDigest(token)
	challenge, ok := runtime.challenges[key]
	if !ok || challenge.userID != userID || challenge.fingerprint != fingerprint || !now.Before(challenge.expiresAt) {
		return userReauthChallenge{}, false
	}
	delete(runtime.challenges, key)
	return challenge, true
}

func (s *Server) handleUserReauthenticatePasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	setPrivacyResponseHeaders(w)
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if !s.validatePrivacyCSRF(w, r) {
		return
	}
	rp, rpID, origin, err := s.adminWebAuthn(r)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "passkey reauthentication is unavailable for this origin")
		return
	}
	account, err := s.userService.PasskeyLoginUser(r.Context(), user.ID, rpID)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusUnauthorized, "passkey reauthentication is unavailable")
		return
	}
	options, session, err := rp.BeginLogin(account, webauthn.WithLoginOrigin(origin), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.passkey_challenge_issue_failed")
		return
	}
	fingerprint := userSessionFingerprint(r)
	token, err := s.userService.CreateWebAuthnChallenge(r.Context(), user.ID, "reauthentication", rpID, origin, fingerprint, session)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.passkey_challenge_issue_failed")
		return
	}
	if s.userReauth == nil {
		s.userReauth = newUserReauthRuntime()
	}
	s.userReauth.saveChallenge(token, userReauthChallenge{userID: user.ID, fingerprint: fingerprint, origin: origin, rpID: rpID, expiresAt: time.Now().UTC().Add(5 * time.Minute)})
	apiresponse.Success(w, map[string]any{"challenge_id": token, "public_key": options})
}

func (s *Server) handleUserReauthenticate(w http.ResponseWriter, r *http.Request) {
	setPrivacyResponseHeaders(w)
	user, ok := regularUser(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var request struct {
		Password     string `json:"password"`
		SecondFactor *struct {
			Type        string          `json:"type"`
			Proof       json.RawMessage `json:"proof"`
			ChallengeID string          `json:"challenge_id"`
		} `json:"second_factor"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF || strings.TrimSpace(request.Password) == "" {
		reauthRequired(w)
		return
	}
	if _, err := s.userService.VerifyCurrentPassword(r.Context(), user.ID, request.Password); err != nil {
		reauthRequired(w)
		return
	}
	status := users.UserSecurityStatus{}
	var err error
	if s.userTOTPService != nil {
		status, err = s.userTOTPService.GetSecurityStatus(r.Context(), user.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.account_security_unavailable")
			return
		}
	}
	verifiedFactor := false
	if request.SecondFactor != nil {
		switch request.SecondFactor.Type {
		case "totp", "recovery_key":
			var proof string
			if request.SecondFactor.ChallengeID != "" || json.Unmarshal(request.SecondFactor.Proof, &proof) != nil || proof == "" || s.userTOTPService == nil {
				reauthRequired(w)
				return
			}
			if request.SecondFactor.Type == "totp" {
				verifiedFactor = status.TOTPEnabled && s.userTOTPService.VerifyTOTP(r.Context(), user.ID, proof)
			} else {
				verifiedFactor = status.TOTPEnabled && s.userTOTPService.ConsumeRecoveryCode(r.Context(), user.ID, proof)
			}
		case "passkey":
			verifiedFactor = s.verifyUserReauthPasskey(r, user.ID, request.SecondFactor.ChallengeID, request.SecondFactor.Proof)
		default:
			reauthRequired(w)
			return
		}
		if !verifiedFactor {
			reauthRequired(w)
			return
		}
	} else if status.TOTPEnabled || len(status.Passkeys) > 0 {
		reauthRequired(w)
		return
	}
	expires, err := s.issueUserReauthProof(r.Context(), user.ID, userSessionFingerprint(r), time.Now().UTC())
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not issue reauthentication proof")
		return
	}
	apiresponse.Success(w, map[string]any{"verified": true, "expires_at": expires.Format(time.RFC3339)})
}

func (s *Server) verifyUserReauthPasskey(r *http.Request, userID int, challengeID string, assertion json.RawMessage) bool {
	if s.userReauth == nil || challengeID == "" || len(assertion) == 0 || !json.Valid(assertion) {
		return false
	}
	fingerprint := userSessionFingerprint(r)
	challenge, ok := s.userReauth.consumeChallenge(challengeID, userID, fingerprint, time.Now().UTC())
	if !ok {
		return false
	}
	rp, rpID, origin, err := s.adminWebAuthn(r)
	if err != nil || rpID != challenge.rpID || origin != challenge.origin {
		return false
	}
	session, challengeUserID, err := s.userService.ConsumeWebAuthnChallenge(r.Context(), challengeID, "reauthentication", rpID, origin, fingerprint)
	if err != nil || challengeUserID != userID {
		return false
	}
	account, err := s.userService.PasskeyLoginUser(r.Context(), userID, rpID)
	if err != nil {
		return false
	}
	request := r.Clone(r.Context())
	request.Body = io.NopCloser(bytes.NewReader(assertion))
	request.Header.Set("Content-Type", "application/json")
	credential, err := rp.FinishLogin(account, *session, request)
	if err != nil {
		return false
	}
	return s.userService.SavePasskeyCredential(r.Context(), credential, rpID) == nil
}

func reauthRequired(w http.ResponseWriter) {
	apiresponse.ErrorWithStatus(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "fresh identity verification is required")
}
