package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

const emailVerificationTokenTTL = 48 * time.Hour

func (s *Server) handleUserRegisterAPI(w http.ResponseWriter, r *http.Request) {
	if s.userService == nil && s.userHandler != nil {
		if r.Method == http.MethodPost && s.rejectRateLimitedRegistration(w, r) {
			return
		}
		s.userHandler.Register(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if s.rejectRateLimitedRegistration(w, r) {
		return
	}
	var request users.CreateUserRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}
	if err := request.Validate(); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.user_details_invalid")
		return
	}
	user, err := s.userService.Register(r.Context(), &request)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, users.ErrUserExists) || errors.Is(err, users.ErrEmailExists) {
			status = http.StatusConflict
		} else if errors.Is(err, users.ErrInvalidUsername) || errors.Is(err, users.ErrInvalidEmail) || errors.Is(err, users.ErrPasswordTooShort) || errors.Is(err, users.ErrPasswordPolicy) {
			status = http.StatusBadRequest
		}
		key := "errors.user_operation_failed"
		switch status {
		case http.StatusConflict:
			key = "errors.user_already_exists"
		case http.StatusBadRequest:
			key = "errors.user_details_invalid"
		}
		apiresponse.ErrorForStatusKey(w, r, status, key)
		return
	}
	if err := s.sendWelcomeEmail(r.Context(), "user_welcome", user.Email, user.Username, r); err != nil {
		log.Printf("user welcome email delivery failed: %v", err)
	}
	if s.requiresEmailVerification() {
		if err := s.sendUserEmailVerification(r, user); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.email_verification_unavailable")
			return
		}
		apiresponse.Write(w, http.StatusAccepted, map[string]any{"requires_email_verification": true, "email": users.MaskEmailAddress(user.Email)})
		return
	}
	token, err := s.userService.CreateLoginAPIToken(r.Context(), user.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.token_generation_failed")
		return
	}
	apiresponse.Write(w, http.StatusCreated, map[string]any{"user": user, "token": token.Token, "type": "user"})
}

func (s *Server) rejectRateLimitedRegistration(w http.ResponseWriter, r *http.Request) bool {
	if s.isAllowlistedRequest(r) {
		return false
	}
	allowed, retry := s.allowAuthAbuseRequest(r, "registration", 5, time.Hour)
	if allowed {
		return false
	}
	setRateLimitRetryAfter(w, retry)
	apiresponse.ErrorWithStatusKey(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "errors.rate_limit_exceeded")
	return true
}

func (s *Server) requiresEmailVerification() bool {
	return s != nil && s.config != nil && s.config.Server.Email.Enabled && s.config.Server.RequireEmailVerification
}

func (s *Server) sendUserEmailVerification(r *http.Request, user *users.User) error {
	if s.authLifecycle == nil || user == nil {
		return errors.New("email verification is unavailable")
	}
	token, err := s.authLifecycle.CreateEmailVerificationToken(r.Context(), user.ID, emailVerificationTokenTTL)
	if err != nil {
		return err
	}
	baseURL := s.authLifecycleBaseURL(r)
	if baseURL == "" {
		return errors.New("public server URL is unavailable")
	}
	link := baseURL + "/server/auth/verify/" + token
	return s.sendAuthLifecycleTemplate(r.Context(), "email_verify", user.Email, map[string]string{
		"recipient_username": user.Username, "verify_link": link, "expires": "48 hours",
	}, r)
}

func (s *Server) userEmailVerified(r *http.Request, user *users.User) (bool, error) {
	if !s.requiresEmailVerification() {
		return true, nil
	}
	if user == nil || s.authLifecycle == nil {
		return false, errors.New("email verification status is unavailable")
	}
	return s.authLifecycle.IsEmailVerified(r.Context(), user.ID)
}
