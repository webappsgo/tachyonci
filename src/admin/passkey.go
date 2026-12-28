package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func (s *Service) VerifyCurrentPassword(ctx context.Context, adminID int, password string) (*Account, error) {
	account, err := s.repo.GetByID(ctx, adminID)
	if err != nil || s.password.VerifyPassword(account.PasswordHash, password) != nil {
		return nil, ErrInvalidCredentials
	}
	return account, nil
}

func (s *Service) PasskeyRegistrationUser(ctx context.Context, adminID int, rpID string) (*WebAuthnUser, error) {
	account, err := s.repo.GetByID(ctx, adminID)
	if err != nil || !account.Enabled {
		return nil, ErrInvalidCredentials
	}
	handle, err := s.repo.ensureWebAuthnHandle(ctx, adminID, rpID)
	if err != nil {
		return nil, err
	}
	return s.repo.passkeyUser(ctx, account, rpID, handle)
}

func (s *Service) PasskeyLoginUser(ctx context.Context, adminID int, rpID string) (*WebAuthnUser, error) {
	account, err := s.repo.GetByID(ctx, adminID)
	if err != nil || !account.Enabled {
		return nil, ErrInvalidCredentials
	}
	user, err := s.repo.passkeyUser(ctx, account, rpID, nil)
	if err != nil || len(user.Credentials) == 0 || len(user.Handle) == 0 {
		return nil, ErrInvalidCredentials
	}
	return user, nil
}

func (s *Service) ResolvePasskeyUser(ctx context.Context, credentialID, userHandle []byte, rpID string) (*Account, *WebAuthnUser, error) {
	account, user, err := s.repo.loadPasskey(ctx, credentialID, rpID)
	if err != nil || len(user.Handle) == 0 || subtle.ConstantTimeCompare(user.Handle, userHandle) != 1 {
		return nil, nil, ErrInvalidCredentials
	}
	return account, user, nil
}

func (s *Service) SavePasskey(ctx context.Context, adminID int, rpID, name string, credential *webauthn.Credential, handle []byte) ([]string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return nil, "", fmt.Errorf("passkey name must contain 1 to 100 characters")
	}
	codes := make([]string, 10)
	hashes := make([]string, 0, len(codes))
	for index := range codes {
		codeBytes := make([]byte, 10)
		if _, err := rand.Read(codeBytes); err != nil {
			return nil, "", fmt.Errorf("generate recovery key: %w", err)
		}
		raw := strings.ToUpper(hex.EncodeToString(codeBytes))
		codes[index] = raw[:5] + "-" + raw[5:10] + "-" + raw[10:15] + "-" + raw[15:]
		hashes = append(hashes, recoveryCodeHash(codes[index]))
	}
	acknowledgementID, err := newAdminMFAID()
	if err != nil {
		return nil, "", err
	}
	acknowledgementHash := sha256.Sum256([]byte(acknowledgementID))
	if err := s.repo.savePasskey(ctx, adminID, rpID, name, handle, credential, hashes, hex.EncodeToString(acknowledgementHash[:]), time.Now().UTC().Add(15*time.Minute).Unix()); err != nil {
		return nil, "", err
	}
	return codes, acknowledgementID, nil
}

func (s *Service) GeneratePasskeyRecoveryCodes(ctx context.Context, adminID int) ([]string, error) {
	status, err := s.GetSecurityStatus(ctx, adminID)
	if err != nil {
		return nil, err
	}
	if status.RecoveryAcknowledged {
		return nil, nil
	}
	codes := make([]string, 10)
	hashes := make([]string, 0, len(codes))
	for index := range codes {
		codeBytes := make([]byte, 10)
		if _, err := rand.Read(codeBytes); err != nil {
			return nil, fmt.Errorf("generate recovery code: %w", err)
		}
		raw := strings.ToUpper(hex.EncodeToString(codeBytes))
		codes[index] = raw[:5] + "-" + raw[5:10] + "-" + raw[10:15] + "-" + raw[15:]
		hashes = append(hashes, recoveryCodeHash(codes[index]))
	}
	if err := s.repo.storePasskeyRecoveryCodes(ctx, adminID, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *Service) AcknowledgePasskeyRecoveryCodesWithID(ctx context.Context, adminID int, acknowledgementID string) error {
	decoded, err := base64.RawURLEncoding.DecodeString(acknowledgementID)
	if err != nil || len(decoded) != 32 {
		return ErrInvalidCredentials
	}
	hash := sha256.Sum256([]byte(acknowledgementID))
	return s.repo.activatePasskeyAfterRecoveryAck(ctx, adminID, hex.EncodeToString(hash[:]), time.Now().UTC().Unix())
}

func adminRecoveryKeySetHash(hashes []string) string {
	ordered := append([]string(nil), hashes...)
	sort.Strings(ordered)
	digest := sha256.Sum256([]byte(strings.Join(ordered, "\n")))
	return hex.EncodeToString(digest[:])
}

func (s *Service) PasskeysEnabled(ctx context.Context, adminID int, rpID string) (bool, error) {
	count, err := s.repo.countPasskeys(ctx, adminID, rpID)
	return count > 0, err
}

func (s *Service) ListPasskeys(ctx context.Context, adminID int) ([]PasskeySummary, error) {
	items, err := s.repo.listPasskeys(ctx, adminID, "")
	if err != nil {
		return nil, err
	}
	result := make([]PasskeySummary, 0, len(items))
	for _, item := range items {
		result = append(result, PasskeySummary(item))
	}
	return result, nil
}

func (s *Service) RenamePasskey(ctx context.Context, adminID int, rpID, id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return fmt.Errorf("passkey name must contain 1 to 100 characters")
	}
	return s.repo.renamePasskey(ctx, adminID, rpID, id, name)
}

func (s *Service) RevokePasskey(ctx context.Context, adminID int, rpID, id string) error {
	return s.repo.deletePasskey(ctx, adminID, rpID, id)
}

func (s *Service) SavePasskeyCredential(ctx context.Context, credential *webauthn.Credential, rpID string) error {
	return s.repo.updatePasskey(ctx, credential, rpID)
}

func (s *Service) CreateWebAuthnChallenge(ctx context.Context, adminID int, purpose, rpID, origin, binding string, session *webauthn.SessionData) (string, error) {
	if session == nil || purpose == "" || rpID == "" || origin == "" || (purpose == "registration" || purpose == "reauthentication") && binding == "" {
		return "", fmt.Errorf("invalid WebAuthn challenge")
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	data, err := json.Marshal(session)
	if err != nil {
		return "", err
	}
	expires := time.Now().UTC().Add(5 * time.Minute)
	if session.Expires.Before(expires) && !session.Expires.IsZero() {
		expires = session.Expires
	}
	if err := s.repo.saveWebAuthnChallenge(ctx, token, adminID, purpose, rpID, origin, binding, data, expires); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Service) ConsumeWebAuthnChallenge(ctx context.Context, token, purpose, rpID, origin, binding string) (*webauthn.SessionData, int, error) {
	challenge, err := s.repo.consumeWebAuthnChallenge(ctx, token, purpose, rpID, origin, binding)
	if err != nil {
		return nil, 0, err
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.Data), &session); err != nil {
		return nil, 0, ErrInvalidCredentials
	}
	return &session, challenge.AdminID, nil
}

func hasEnabledPasskey(passkeys []PasskeySummary) bool {
	for _, passkey := range passkeys {
		if passkey.Enabled {
			return true
		}
	}
	return false
}
