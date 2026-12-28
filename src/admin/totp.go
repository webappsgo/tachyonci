package admin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var ErrTOTPUnavailable = fmt.Errorf("administrator TOTP encryption is unavailable")

type TOTPSetup struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"qr_payload"`
}

type SecurityStatus struct {
	TOTPEnabled           bool             `json:"totp_enabled"`
	RecoveryKeysRemaining int              `json:"recovery_keys_remaining"`
	RecoveryAcknowledged  bool             `json:"recovery_keys_acknowledged"`
	Passkeys              []PasskeySummary `json:"passkeys"`
}

func (s *Service) StartTOTPSetup(ctx context.Context, adminID int, password string) (TOTPSetup, error) {
	account, err := s.repo.GetByID(ctx, adminID)
	if err != nil {
		return TOTPSetup{}, ErrInvalidCredentials
	}
	if err := s.password.VerifyPassword(account.PasswordHash, password); err != nil {
		return TOTPSetup{}, ErrInvalidCredentials
	}
	return s.startTOTPSetup(ctx, account)
}

// StartTOTPSetupForSetup begins enrollment when the still-valid one-time
// setup token has authorized the request before setup completion.
func (s *Service) StartTOTPSetupForSetup(ctx context.Context, adminID int) (TOTPSetup, error) {
	account, err := s.repo.GetByID(ctx, adminID)
	if err != nil {
		return TOTPSetup{}, ErrInvalidCredentials
	}
	return s.startTOTPSetup(ctx, account)
}

func (s *Service) startTOTPSetup(ctx context.Context, account *Account) (TOTPSetup, error) {
	if s.credentialEncryptor == nil {
		return TOTPSetup{}, ErrTOTPUnavailable
	}
	record, err := s.repo.getTOTP(ctx, account.ID)
	if err == nil && record.Enabled {
		return TOTPSetup{}, fmt.Errorf("TOTP is already enabled")
	}
	secretBytes := make([]byte, 20)
	if _, err := rand.Read(secretBytes); err != nil {
		return TOTPSetup{}, fmt.Errorf("generate TOTP secret: %w", err)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secretBytes)
	encrypted, err := s.credentialEncryptor.Encrypt(secret)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("encrypt TOTP secret: %w", err)
	}
	if err := s.repo.savePendingTOTP(ctx, account.ID, encrypted); err != nil {
		return TOTPSetup{}, err
	}
	label := url.QueryEscape("TachyonCI:" + account.Username)
	issuer := url.QueryEscape("TachyonCI")
	uri := "otpauth://totp/" + label + "?secret=" + secret + "&issuer=" + issuer + "&algorithm=SHA1&digits=6&period=30"
	return TOTPSetup{Secret: secret, ProvisioningURI: uri}, nil
}

func (s *Service) ConfirmTOTPSetup(ctx context.Context, adminID int, code string) ([]string, error) {
	if s.credentialEncryptor == nil {
		return nil, ErrTOTPUnavailable
	}
	record, err := s.repo.getTOTP(ctx, adminID)
	if err != nil || record.PendingSecret == "" {
		return nil, fmt.Errorf("no pending TOTP enrollment")
	}
	secret, err := s.credentialEncryptor.Decrypt(record.PendingSecret)
	if err != nil {
		return nil, fmt.Errorf("decrypt pending TOTP secret: %w", err)
	}
	if !verifyTOTP(secret, code, time.Now()) {
		return nil, fmt.Errorf("invalid authenticator code")
	}
	codes := make([]string, 10)
	hashes := make([]string, 0, len(codes))
	for i := range codes {
		bytes := make([]byte, 10)
		if _, err := rand.Read(bytes); err != nil {
			return nil, fmt.Errorf("generate recovery code: %w", err)
		}
		raw := strings.ToUpper(hex.EncodeToString(bytes))
		codes[i] = raw[:5] + "-" + raw[5:10] + "-" + raw[10:15] + "-" + raw[15:]
		hashes = append(hashes, recoveryCodeHash(codes[i]))
	}
	if err := s.repo.storeUnconfirmedTOTP(ctx, adminID, record.PendingSecret, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *Service) ConfirmTOTPSetupWithAcknowledgement(ctx context.Context, adminID int, code string) ([]string, string, error) {
	codes, err := s.ConfirmTOTPSetup(ctx, adminID, code)
	if err != nil {
		return nil, "", err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, "", fmt.Errorf("generate recovery-key acknowledgment: %w", err)
	}
	acknowledgementID := base64.RawURLEncoding.EncodeToString(secret)
	hash := sha256.Sum256([]byte(acknowledgementID))
	hashes := make([]string, 0, len(codes))
	for _, code := range codes {
		hashes = append(hashes, recoveryCodeHash(code))
	}
	if err := s.repo.storeTOTPSetupAcknowledgement(ctx, adminID, hex.EncodeToString(hash[:]), adminRecoveryKeySetHash(hashes), time.Now().Add(15*time.Minute).Unix()); err != nil {
		return nil, "", err
	}
	return codes, acknowledgementID, nil
}

func (s *Service) AcknowledgeTOTPRecoveryCodesWithID(ctx context.Context, adminID int, acknowledgementID string) error {
	decoded, err := base64.RawURLEncoding.DecodeString(acknowledgementID)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("TOTP recovery-key acknowledgment is invalid or expired")
	}
	hash := sha256.Sum256([]byte(acknowledgementID))
	return s.repo.acknowledgeTOTPRecoveryCodesWithID(ctx, adminID, hex.EncodeToString(hash[:]), time.Now().Unix())
}

func (s *Service) AcknowledgeTOTPRecoveryCodes(ctx context.Context, adminID int) error {
	return s.repo.acknowledgeTOTPRecoveryCodes(ctx, adminID)
}

func (s *Service) GetSecurityStatus(ctx context.Context, adminID int) (SecurityStatus, error) {
	record, err := s.repo.getTOTP(ctx, adminID)
	if err != nil {
		return SecurityStatus{}, err
	}
	remaining, err := s.repo.countTOTPRecoveryCodes(ctx, adminID)
	if err != nil {
		return SecurityStatus{}, err
	}
	passkeys, err := s.repo.listPasskeys(ctx, adminID, "")
	if err != nil {
		return SecurityStatus{}, err
	}
	statusPasskeys := make([]PasskeySummary, 0, len(passkeys))
	for _, passkey := range passkeys {
		statusPasskeys = append(statusPasskeys, PasskeySummary(passkey))
	}
	return SecurityStatus{TOTPEnabled: record.Enabled, RecoveryKeysRemaining: remaining, RecoveryAcknowledged: record.RecoveryAcknowledged, Passkeys: statusPasskeys}, nil
}

func (s *Service) TOTPEnabled(ctx context.Context, adminID int) (bool, error) {
	status, err := s.GetSecurityStatus(ctx, adminID)
	if err != nil {
		return false, err
	}
	return status.TOTPEnabled || hasEnabledPasskey(status.Passkeys), nil
}

func (s *Service) VerifyTOTP(ctx context.Context, adminID int, code string) bool {
	if s.credentialEncryptor == nil {
		return false
	}
	record, err := s.repo.getTOTP(ctx, adminID)
	if err != nil || !record.Enabled || record.Secret == "" {
		return false
	}
	secret, err := s.credentialEncryptor.Decrypt(record.Secret)
	return err == nil && verifyTOTP(secret, code, time.Now())
}

func (s *Service) ConsumeRecoveryCode(ctx context.Context, adminID int, code string) bool {
	consumed, err := s.repo.consumeTOTPRecoveryCode(ctx, adminID, recoveryCodeHash(code))
	return err == nil && consumed
}

func (s *Service) RegenerateRecoveryCodes(ctx context.Context, adminID int) ([]string, error) {
	codes := make([]string, 10)
	hashes := make([]string, 0, len(codes))
	for index := range codes {
		bytes := make([]byte, 10)
		if _, err := rand.Read(bytes); err != nil {
			return nil, fmt.Errorf("generate recovery key: %w", err)
		}
		raw := strings.ToUpper(hex.EncodeToString(bytes))
		codes[index] = raw[:5] + "-" + raw[5:10] + "-" + raw[10:15] + "-" + raw[15:]
		hashes = append(hashes, recoveryCodeHash(codes[index]))
	}
	if err := s.repo.replaceRecoveryKeySet(ctx, adminID, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *Service) DisableTOTP(ctx context.Context, adminID int, code string) error {
	if !s.VerifyTOTP(ctx, adminID, code) && !s.ConsumeRecoveryCode(ctx, adminID, code) {
		return ErrInvalidCredentials
	}
	return s.repo.deleteTOTP(ctx, adminID)
}

func verifyTOTP(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	if _, err := strconv.Atoi(code); err != nil {
		return false
	}
	secretBytes, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimSpace(secret))
	if err != nil {
		return false
	}
	step := now.Unix() / 30
	for _, offset := range []int64{-1, 0, 1} {
		counter := step + offset
		if counter < 0 {
			continue
		}
		candidate := totpCode(secretBytes, counter)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func totpCode(secret []byte, counter int64) string {
	var message [8]byte
	for index := 7; index >= 0; index-- {
		message[index] = byte(counter)
		counter >>= 8
	}
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(message[:])
	digest := mac.Sum(nil)
	index := digest[len(digest)-1] & 0x0f
	binaryCode := (uint32(digest[index])&0x7f)<<24 | (uint32(digest[index+1])&0xff)<<16 | (uint32(digest[index+2])&0xff)<<8 | uint32(digest[index+3])&0xff
	return fmt.Sprintf("%06d", binaryCode%1000000)
}

func recoveryCodeHash(code string) string {
	canonical := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	hash := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(hash[:])
}
