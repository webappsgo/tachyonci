package credential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strconv"

	"golang.org/x/crypto/pbkdf2"
)

const (
	// Encryption parameters
	saltSize   = 32
	keySize    = 32 // AES-256
	iterations = 100000
)

// Encryptor handles credential encryption and decryption
type Encryptor struct {
	masterKey         []byte
	previousMasterKey []byte
	valid             bool
}

// SetPreviousKey retains the former master key for bounded grace-period reads.
func (e *Encryptor) SetPreviousKey(masterKey string) error {
	decoded, err := base64.StdEncoding.DecodeString(masterKey)
	if err != nil || len(decoded) != keySize {
		return errors.New("previous encryption key is invalid")
	}
	e.previousMasterKey = pbkdf2.Key([]byte(masterKey), []byte("casci-credentials"), iterations, keySize, sha256.New)
	return nil
}

// NewEncryptor creates a new encryptor with a master key
func NewEncryptor(masterKey string) *Encryptor {
	decoded, err := base64.StdEncoding.DecodeString(masterKey)
	valid := err == nil && len(decoded) == keySize
	if !valid {
		return &Encryptor{}
	}
	// Derive a proper key from the master key
	derived := pbkdf2.Key([]byte(masterKey), []byte("casci-credentials"), iterations, keySize, sha256.New)
	return &Encryptor{
		masterKey: derived,
		valid:     true,
	}
}

// Encrypt encrypts plaintext using AES-256-GCM
func (e *Encryptor) Encrypt(plaintext string) (string, error) {
	if e == nil || !e.valid {
		return "", errors.New("credential encryption key is unavailable or invalid")
	}
	if plaintext == "" {
		return "", nil
	}

	// Create cipher
	block, err := aes.NewCipher(e.masterKey)
	if err != nil {
		return "", err
	}

	// Use GCM mode
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// Generate nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	// Encrypt and append nonce
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)

	// Encode to base64
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Decrypt decrypts ciphertext using AES-256-GCM
func (e *Encryptor) Decrypt(ciphertext string) (string, error) {
	if e == nil || !e.valid {
		return "", errors.New("credential encryption key is unavailable or invalid")
	}
	if ciphertext == "" {
		return "", nil
	}

	// Decode from base64
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	// Create cipher
	block, err := aes.NewCipher(e.masterKey)
	if err != nil {
		return "", err
	}

	// Use GCM mode
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// Extract nonce
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", errors.New("ciphertext too short")
	}

	nonce, encryptedData := data[:nonceSize], data[nonceSize:]

	// Decrypt
	plaintext, err := gcm.Open(nil, nonce, encryptedData, nil)
	if err != nil {
		if len(e.previousMasterKey) == keySize {
			return (&Encryptor{masterKey: e.previousMasterKey, valid: true}).Decrypt(ciphertext)
		}
		return "", err
	}

	return string(plaintext), nil
}

// EncryptWithUserKey encrypts data with a user-specific key
func (e *Encryptor) EncryptWithUserKey(plaintext string, userID int) (string, error) {
	if e == nil || !e.valid {
		return "", errors.New("credential encryption key is unavailable or invalid")
	}
	// Derive user-specific key
	userKey := e.deriveUserKey(userID)
	userEncryptor := &Encryptor{masterKey: userKey, valid: true}
	return userEncryptor.Encrypt(plaintext)
}

// DecryptWithUserKey decrypts data with a user-specific key
func (e *Encryptor) DecryptWithUserKey(ciphertext string, userID int) (string, error) {
	if e == nil || !e.valid {
		return "", errors.New("credential encryption key is unavailable or invalid")
	}
	// Derive user-specific key
	userKey := e.deriveUserKey(userID)
	userEncryptor := &Encryptor{masterKey: userKey, valid: true}
	plaintext, err := userEncryptor.Decrypt(ciphertext)
	if err == nil || len(e.previousMasterKey) == 0 {
		return plaintext, err
	}
	previousUserKey := pbkdf2.Key(e.previousMasterKey, []byte("user-"+strconv.Itoa(userID)), iterations, keySize, sha256.New)
	return (&Encryptor{masterKey: previousUserKey, valid: true}).Decrypt(ciphertext)
}

// deriveUserKey derives a user-specific encryption key
func (e *Encryptor) deriveUserKey(userID int) []byte {
	// Combine master key with the user ID. The ID must be rendered as its
	// decimal string: string(rune(id)) UTF-8-encodes the ID as a code point,
	// which collapses every value in the surrogate range or above 0x10FFFF to
	// U+FFFD and so hands distinct users the same derived key.
	userSalt := []byte("user-" + strconv.Itoa(userID))
	return pbkdf2.Key(e.masterKey, userSalt, iterations, keySize, sha256.New)
}

// GenerateMasterKey generates a random master key
func GenerateMasterKey() (string, error) {
	key := make([]byte, keySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key), nil
}
