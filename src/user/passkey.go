package user

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

type PasskeySummary struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Created  int64  `json:"created_at"`
	LastUsed int64  `json:"last_used,omitempty"`
	Enabled  bool   `json:"enabled"`
}

type PasskeySecurityStatus struct {
	Passkeys              []PasskeySummary `json:"passkeys"`
	RecoveryKeysRemaining int              `json:"recovery_keys_remaining"`
	RecoveryAcknowledged  bool             `json:"recovery_keys_acknowledged"`
}

type WebAuthnUser struct {
	Account     *User
	Handle      []byte
	Credentials []webauthn.Credential
}

func (u *WebAuthnUser) WebAuthnID() []byte                         { return u.Handle }
func (u *WebAuthnUser) WebAuthnName() string                       { return u.Account.Username }
func (u *WebAuthnUser) WebAuthnDisplayName() string                { return u.Account.Username }
func (u *WebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

func (s *Service) VerifyCurrentPassword(ctx context.Context, userID int, password string) (*User, error) {
	user, err := s.repo.GetByID(ctx, userID)
	if err != nil || user.IsAdmin || s.VerifyPassword(user.PasswordHash, password) != nil {
		return nil, ErrInvalidCredentials
	}
	return user, nil
}

func (s *Service) PasskeyRegistrationUser(ctx context.Context, userID int, rpID string) (*WebAuthnUser, error) {
	user, err := s.repo.GetByID(ctx, userID)
	if err != nil || user.IsAdmin {
		return nil, ErrInvalidCredentials
	}
	handle, err := s.repo.ensureWebAuthnHandle(ctx, userID, rpID)
	if err != nil {
		return nil, err
	}
	return s.repo.webAuthnUser(ctx, user, rpID, handle)
}

func (s *Service) PasskeyLoginUser(ctx context.Context, userID int, rpID string) (*WebAuthnUser, error) {
	user, err := s.repo.GetByID(ctx, userID)
	if err != nil || user.IsAdmin {
		return nil, ErrInvalidCredentials
	}
	webUser, err := s.repo.webAuthnUser(ctx, user, rpID, nil)
	if err != nil || len(webUser.Handle) == 0 || len(webUser.Credentials) == 0 {
		return nil, ErrInvalidCredentials
	}
	return webUser, nil
}

func (s *Service) ResolvePasskeyUser(ctx context.Context, credentialID, userHandle []byte, rpID string) (*User, *WebAuthnUser, error) {
	user, webUser, err := s.repo.loadPasskey(ctx, credentialID, rpID)
	if err != nil || webUser == nil || len(webUser.Handle) == 0 || subtle.ConstantTimeCompare(webUser.Handle, userHandle) != 1 {
		return nil, nil, ErrInvalidCredentials
	}
	return user, webUser, nil
}

func (s *Service) SavePasskey(ctx context.Context, userID int, rpID, name string, credential *webauthn.Credential, handle []byte) ([]string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return nil, "", fmt.Errorf("passkey name must contain 1 to 100 characters")
	}
	codes, hashes, err := generateUserRecoveryCodes()
	if err != nil {
		return nil, "", err
	}
	acknowledgementID, err := randomUserPasskeyAcknowledgementID()
	if err != nil {
		return nil, "", err
	}
	if err := s.repo.savePendingPasskey(ctx, userID, rpID, name, handle, credential, hashes, userPasskeyAcknowledgementDigest(acknowledgementID), time.Now().UTC().Add(15*time.Minute).Unix()); err != nil {
		return nil, "", err
	}
	return codes, acknowledgementID, nil
}

func (s *Service) GeneratePasskeyRecoveryCodes(ctx context.Context, userID int) ([]string, error) {
	acknowledged, err := s.repo.recoveryAcknowledged(ctx, userID)
	if err != nil {
		return nil, err
	}
	if acknowledged {
		return nil, nil
	}
	codes, hashes, err := generateUserRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := s.repo.storeRecoveryCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *Service) AcknowledgePasskeyRecoveryCodes(ctx context.Context, userID int, acknowledgementID string) error {
	return s.repo.enablePasskeyAfterRecoveryAck(ctx, userID, userPasskeyAcknowledgementDigest(acknowledgementID))
}

func randomUserPasskeyAcknowledgementID() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func userPasskeyAcknowledgementDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (s *Service) RegeneratePasskeyRecoveryCodes(ctx context.Context, userID int) ([]string, error) {
	status, err := s.GetPasskeySecurityStatus(ctx, userID)
	if err != nil {
		return nil, err
	}
	active := false
	for _, item := range status.Passkeys {
		active = active || item.Enabled
	}
	if !active {
		return nil, fmt.Errorf("an enabled passkey is required to regenerate recovery codes")
	}
	codes, hashes, err := generateUserRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := s.repo.replaceRecoveryCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *Service) GetPasskeySecurityStatus(ctx context.Context, userID int) (PasskeySecurityStatus, error) {
	items, err := s.repo.listPasskeys(ctx, userID)
	if err != nil {
		return PasskeySecurityStatus{}, err
	}
	remaining, err := s.repo.countRecoveryCodes(ctx, userID)
	if err != nil {
		return PasskeySecurityStatus{}, err
	}
	acknowledged, err := s.repo.recoveryAcknowledged(ctx, userID)
	if err != nil {
		return PasskeySecurityStatus{}, err
	}
	status := PasskeySecurityStatus{Passkeys: make([]PasskeySummary, 0, len(items)), RecoveryKeysRemaining: remaining, RecoveryAcknowledged: acknowledged}
	for _, item := range items {
		status.Passkeys = append(status.Passkeys, PasskeySummary(item))
	}
	return status, nil
}

func (s *Service) PasskeysEnabled(ctx context.Context, userID int) (bool, error) {
	status, err := s.GetPasskeySecurityStatus(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, item := range status.Passkeys {
		if item.Enabled {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) ConsumePasskeyRecoveryCode(ctx context.Context, userID int, code string) bool {
	return s.consumePasskeyRecoveryCode(ctx, userID, code)
}

func (s *Service) consumePasskeyRecoveryCode(ctx context.Context, userID int, code string) bool {
	consumed, err := s.repo.consumeRecoveryCode(ctx, userID, userRecoveryCodeHash(code))
	return err == nil && consumed
}

func (s *Service) RenamePasskey(ctx context.Context, userID int, id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return fmt.Errorf("passkey name must contain 1 to 100 characters")
	}
	return s.repo.renamePasskey(ctx, userID, id, name)
}

func (s *Service) RevokePasskey(ctx context.Context, userID int, id string) error {
	return s.repo.deletePasskey(ctx, userID, id)
}

func (s *Service) SavePasskeyCredential(ctx context.Context, credential *webauthn.Credential, rpID string) error {
	return s.repo.updatePasskey(ctx, credential, rpID)
}

func (s *Service) CreateWebAuthnChallenge(ctx context.Context, userID int, purpose, rpID, origin, binding string, session *webauthn.SessionData) (string, error) {
	if session == nil || purpose == "" || rpID == "" || origin == "" || (purpose == "registration" || purpose == "reauthentication") && binding == "" {
		return "", fmt.Errorf("invalid WebAuthn challenge")
	}
	if purpose == "registration" {
		if err := s.repo.invalidatePendingUserMFA(ctx, userID); err != nil {
			return "", err
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	data, err := json.Marshal(session)
	if err != nil {
		return "", err
	}
	expires := time.Now().UTC().Add(5 * time.Minute)
	if !session.Expires.IsZero() && session.Expires.Before(expires) {
		expires = session.Expires
	}
	if err := s.repo.saveChallenge(ctx, token, userID, purpose, rpID, origin, binding, data, expires); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Service) ConsumeWebAuthnChallenge(ctx context.Context, token, purpose, rpID, origin, binding string) (*webauthn.SessionData, int, error) {
	challenge, err := s.repo.consumeChallenge(ctx, token, purpose, rpID, origin, binding)
	if err != nil {
		return nil, 0, err
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.Data), &session); err != nil {
		return nil, 0, ErrInvalidCredentials
	}
	return &session, challenge.UserID, nil
}

func generateUserRecoveryCodes() ([]string, []string, error) {
	codes := make([]string, 10)
	hashes := make([]string, 0, len(codes))
	for index := range codes {
		random := make([]byte, 6)
		if _, err := rand.Read(random); err != nil {
			return nil, nil, fmt.Errorf("generate recovery code: %w", err)
		}
		encoded := hex.EncodeToString(random)
		codes[index] = encoded[:8] + "-" + encoded[8:]
		hashes = append(hashes, userRecoveryCodeHash(codes[index]))
	}
	return codes, hashes, nil
}

func userRecoveryCodeHash(code string) string {
	return hashAPIToken(strings.ToLower(strings.TrimSpace(code)))
}
