package user

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

var ErrUserTOTPEncryptionUnavailable = errors.New("user TOTP encryption is unavailable")
var ErrInvalidTOTPRecoveryAcknowledgement = errors.New("TOTP recovery-key acknowledgment is invalid or expired")
var ErrUserMFANotEnabled = errors.New("user MFA is not enabled")

type UserTOTPSetup struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"qr_payload"`
}

type UserSecurityStatus struct {
	TOTPEnabled           bool             `json:"totp_enabled"`
	RecoveryKeysRemaining int              `json:"recovery_keys_remaining"`
	RecoveryAcknowledged  bool             `json:"recovery_keys_acknowledged"`
	Passkeys              []PasskeySummary `json:"passkeys"`
}

// TOTPService owns user TOTP state and uses the server's configured key for
// encrypting secrets at rest.
type TOTPService struct {
	repo        *Repository
	users       *Service
	key         []byte
	previousKey []byte
}

// SetEncryptionKeys activates the new key while retaining the prior key for grace reads.
func (s *TOTPService) SetEncryptionKeys(current, previous string) error {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(current))
	if err != nil || len(key) != 32 {
		return ErrUserTOTPEncryptionUnavailable
	}
	prior, err := base64.StdEncoding.DecodeString(strings.TrimSpace(previous))
	if err != nil || len(prior) != 32 {
		return ErrUserTOTPEncryptionUnavailable
	}
	s.key, s.previousKey = key, prior
	return nil
}

// ReencryptAtRest migrates user TOTP ciphertext in bounded idempotent batches.
func (s *TOTPService) ReencryptAtRest(ctx context.Context, oldKey, newKey string) error {
	oldBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(oldKey))
	if err != nil || len(oldBytes) != 32 {
		return ErrUserTOTPEncryptionUnavailable
	}
	newBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(newKey))
	if err != nil || len(newBytes) != 32 {
		return ErrUserTOTPEncryptionUnavailable
	}
	oldService := &TOTPService{key: oldBytes}
	newService := &TOTPService{key: newBytes}
	cursor := int64(0)
	for {
		count := 0
		err := s.repo.db.WriteForTable(ctx, "totp_secrets", func(tx *sql.Tx) error {
			query, err := userTxSQL(s.repo.db.GetType(), `SELECT id, secret FROM totp_secrets WHERE user_type = 'user' AND id > ? ORDER BY id LIMIT 100`)
			if err != nil {
				return err
			}
			query = database.BindSQLPlaceholders(s.repo.db.Dialect(), query)
			rows, err := tx.QueryContext(ctx, query, cursor)
			if err != nil {
				return err
			}
			type item struct {
				id    int64
				value string
			}
			batch := make([]item, 0, 100)
			for rows.Next() {
				var entry item
				if err := rows.Scan(&entry.id, &entry.value); err != nil {
					_ = rows.Close()
					return err
				}
				batch = append(batch, entry)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			count = len(batch)
			for _, entry := range batch {
				plaintext, err := oldService.decryptTOTPSecret(entry.value)
				if err != nil {
					if _, currentErr := newService.decryptTOTPSecret(entry.value); currentErr == nil {
						cursor = entry.id
						continue
					}
					return fmt.Errorf("decrypt user TOTP row %d during key rotation: %w", entry.id, err)
				}
				ciphertext, err := newService.encryptTOTPSecret(plaintext)
				if err != nil {
					return err
				}
				update, err := userTxSQL(s.repo.db.GetType(), `UPDATE totp_secrets SET secret = ? WHERE id = ? AND user_type = 'user'`)
				if err != nil {
					return err
				}
				update = database.BindSQLPlaceholders(s.repo.db.Dialect(), update)
				if _, err := tx.ExecContext(ctx, update, ciphertext, entry.id); err != nil {
					return err
				}
				cursor = entry.id
			}
			return nil
		})
		if err != nil {
			return err
		}
		if count == 0 {
			return nil
		}
	}
}

func NewTOTPService(db *database.Database, encryptionKey string) (*TOTPService, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encryptionKey))
	if err != nil || len(key) != 32 {
		return nil, ErrUserTOTPEncryptionUnavailable
	}
	return &TOTPService{
		repo:  NewRepository(db),
		users: NewService(db),
		key:   key,
	}, nil
}

func (s *TOTPService) VerifyCurrentPassword(ctx context.Context, userID int, password string) (*User, error) {
	return s.users.VerifyCurrentPassword(ctx, userID, password)
}

func (s *TOTPService) StartTOTPSetup(ctx context.Context, userID int, password string) (UserTOTPSetup, error) {
	user, err := s.VerifyCurrentPassword(ctx, userID, password)
	if err != nil {
		return UserTOTPSetup{}, err
	}
	record, err := s.repo.getUserTOTP(ctx, userID)
	if err != nil {
		return UserTOTPSetup{}, err
	}
	if record.Enabled {
		return UserTOTPSetup{}, fmt.Errorf("TOTP is already enabled")
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return UserTOTPSetup{}, fmt.Errorf("generate TOTP secret: %w", err)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	encrypted, err := s.encryptTOTPSecret(secret)
	if err != nil {
		return UserTOTPSetup{}, fmt.Errorf("encrypt TOTP secret: %w", err)
	}
	if err := s.repo.savePendingUserTOTP(ctx, userID, encrypted); err != nil {
		return UserTOTPSetup{}, err
	}
	label := url.QueryEscape("TachyonCI:" + user.Username)
	issuer := url.QueryEscape("TachyonCI")
	uri := "otpauth://totp/" + label + "?secret=" + secret + "&issuer=" + issuer + "&algorithm=SHA1&digits=6&period=30"
	return UserTOTPSetup{Secret: secret, ProvisioningURI: uri}, nil
}

// ConfirmTOTPSetup verifies the pending secret. Recovery keys are only returned
// once, and TOTP remains disabled until their explicit acknowledgment.
func (s *TOTPService) ConfirmTOTPSetup(ctx context.Context, userID int, code string) ([]string, error) {
	record, err := s.repo.getUserTOTP(ctx, userID)
	if err != nil || record.PendingSecret == "" {
		return nil, fmt.Errorf("no pending TOTP enrollment")
	}
	secret, err := s.decryptTOTPSecret(record.PendingSecret)
	if err != nil {
		return nil, fmt.Errorf("decrypt pending user TOTP secret: %w", err)
	}
	if !verifyUserTOTP(secret, code, time.Now()) {
		return nil, fmt.Errorf("invalid authenticator code")
	}
	var codes, hashes []string
	if !record.RecoveryAcknowledged {
		codes, hashes, err = generateUserRecoveryCodes()
		if err != nil {
			return nil, err
		}
	}
	if err := s.repo.storeVerifiedUserTOTP(ctx, userID, record.PendingSecret, record.RecoveryAcknowledged, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *TOTPService) ConfirmTOTPSetupWithAcknowledgement(ctx context.Context, userID int, code string) ([]string, string, error) {
	record, err := s.repo.getUserTOTP(ctx, userID)
	if err != nil || record.PendingSecret == "" {
		return nil, "", fmt.Errorf("no pending TOTP enrollment")
	}
	secret, err := s.decryptTOTPSecret(record.PendingSecret)
	if err != nil {
		return nil, "", fmt.Errorf("decrypt pending user TOTP secret: %w", err)
	}
	if !verifyUserTOTP(secret, code, time.Now()) {
		return nil, "", fmt.Errorf("invalid authenticator code")
	}
	codes, hashes, err := generateUserRecoveryCodes()
	if err != nil {
		return nil, "", err
	}
	acknowledgementID, err := randomUserPasskeyAcknowledgementID()
	if err != nil {
		return nil, "", err
	}
	secretHash := sha256.Sum256([]byte(record.PendingSecret))
	if err := s.repo.storeVerifiedUserTOTPWithAcknowledgement(ctx, userID, record.PendingSecret, hashes, userPasskeyAcknowledgementDigest(acknowledgementID), hex.EncodeToString(secretHash[:]), time.Now().UTC().Add(15*time.Minute).Unix()); err != nil {
		return nil, "", err
	}
	return codes, acknowledgementID, nil
}

func (s *TOTPService) AcknowledgeTOTPRecoveryCodes(ctx context.Context, userID int) error {
	return s.repo.acknowledgeUserTOTPRecoveryCodes(ctx, userID)
}

func (s *TOTPService) AcknowledgeTOTPRecoveryCodesWithID(ctx context.Context, userID int, acknowledgementID string) error {
	decoded, err := base64.RawURLEncoding.DecodeString(acknowledgementID)
	if err != nil || len(decoded) != 32 {
		return ErrInvalidTOTPRecoveryAcknowledgement
	}
	return s.repo.acknowledgeUserTOTPRecoveryCodesWithID(ctx, userID, userPasskeyAcknowledgementDigest(acknowledgementID), time.Now().UTC().Unix())
}

func (s *TOTPService) GetSecurityStatus(ctx context.Context, userID int) (UserSecurityStatus, error) {
	record, err := s.repo.getUserTOTP(ctx, userID)
	if err != nil {
		return UserSecurityStatus{}, err
	}
	passkeys, err := s.users.GetPasskeySecurityStatus(ctx, userID)
	if err != nil {
		return UserSecurityStatus{}, err
	}
	return UserSecurityStatus{
		TOTPEnabled:           record.Enabled && record.Secret != "" && record.RecoveryAcknowledged,
		RecoveryKeysRemaining: passkeys.RecoveryKeysRemaining,
		RecoveryAcknowledged:  record.RecoveryAcknowledged,
		Passkeys:              passkeys.Passkeys,
	}, nil
}

func (s *TOTPService) TOTPEnabled(ctx context.Context, userID int) (bool, error) {
	record, err := s.repo.getUserTOTP(ctx, userID)
	return record.Enabled && record.Secret != "" && record.RecoveryAcknowledged, err
}

func (s *TOTPService) MFAEnabled(ctx context.Context, userID int) (bool, error) {
	totp, err := s.TOTPEnabled(ctx, userID)
	if err != nil || totp {
		return totp, err
	}
	return s.users.PasskeysEnabled(ctx, userID)
}

func (s *TOTPService) VerifyTOTP(ctx context.Context, userID int, code string) bool {
	record, err := s.repo.getUserTOTP(ctx, userID)
	if err != nil || !record.Enabled || record.Secret == "" || !record.RecoveryAcknowledged {
		return false
	}
	secret, err := s.decryptTOTPSecret(record.Secret)
	return err == nil && verifyUserTOTP(secret, code, time.Now())
}

func (s *TOTPService) ConsumeRecoveryCode(ctx context.Context, userID int, code string) bool {
	consumed, err := s.repo.consumeUserRecoveryCode(ctx, userID, userRecoveryCodeHash(code))
	return err == nil && consumed
}

func (s *TOTPService) DisableTOTP(ctx context.Context, userID int, code string) error {
	if s.VerifyTOTP(ctx, userID, code) {
		return s.repo.disableUserTOTP(ctx, userID, "")
	}
	return s.repo.disableUserTOTP(ctx, userID, userRecoveryCodeHash(code))
}

func (s *TOTPService) DisableMFAByAdmin(ctx context.Context, userID int) (int64, error) {
	return s.repo.disableUserMFAByAdmin(ctx, userID, time.Now().UTC().Unix())
}

func (s *TOTPService) RegenerateRecoveryCodes(ctx context.Context, userID int) ([]string, error) {
	codes, hashes, err := generateUserRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := s.repo.replaceUserRecoveryCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

func verifyUserTOTP(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	if _, err := strconv.Atoi(code); err != nil {
		return false
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimSpace(secret))
	if err != nil {
		return false
	}
	step := now.Unix() / 30
	for _, offset := range []int64{-1, 0, 1} {
		counter := step + offset
		if counter < 0 {
			continue
		}
		candidate := userTOTPCode(key, counter)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func userTOTPCode(secret []byte, counter int64) string {
	var message [8]byte
	for index := len(message) - 1; index >= 0; index-- {
		message[index] = byte(counter)
		counter >>= 8
	}
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(message[:])
	digest := mac.Sum(nil)
	index := digest[len(digest)-1] & 0x0f
	value := (uint32(digest[index])&0x7f)<<24 | (uint32(digest[index+1])&0xff)<<16 | (uint32(digest[index+2])&0xff)<<8 | uint32(digest[index+3])&0xff
	return fmt.Sprintf("%06d", value%1000000)
}

func (s *TOTPService) encryptTOTPSecret(secret string) (string, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return "enc:v1:" + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(secret), nil)), nil
}

func (s *TOTPService) decryptTOTPSecret(encoded string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(data) < gcm.NonceSize() {
		return "", fmt.Errorf("invalid encrypted TOTP secret")
	}
	nonce, ciphertext := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err == nil || len(s.previousKey) != 32 {
		return string(plaintext), err
	}
	previousBlock, err := aes.NewCipher(s.previousKey)
	if err != nil {
		return "", err
	}
	previousGCM, err := cipher.NewGCM(previousBlock)
	if err != nil {
		return "", err
	}
	plaintext, err = previousGCM.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}
