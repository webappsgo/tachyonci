package node

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	bootstrapWireVersion  = byte(1)
	bootstrapArgonTime    = 3
	bootstrapArgonMemory  = 64 * 1024
	bootstrapArgonThreads = 4
	bootstrapKeySize      = 32
)

var errInvalidBootstrapField = errors.New("invalid cluster bootstrap field")

// BootstrapCipher encrypts and decrypts cluster bootstrap fields using the
// token-derived key and field-bound associated data from AI.md PART 34.
type BootstrapCipher struct {
	aead      cipher.AEAD
	clusterID string
	hostname  string
}

// NewBootstrapCipher derives the AES-256-GCM key for one cluster join.
func NewBootstrapCipher(token, clusterID, hostname string) (*BootstrapCipher, error) {
	if strings.TrimSpace(token) == "" || len(token) > 512 || !validBootstrapBindingPart(clusterID) || !validBootstrapBindingPart(hostname) {
		return nil, errInvalidBootstrapField
	}
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	saltHash := sha256.Sum256([]byte("cluster_join_" + token))
	key := argon2.IDKey([]byte(token), saltHash[:16], bootstrapArgonTime, bootstrapArgonMemory, bootstrapArgonThreads, bootstrapKeySize)
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, fmt.Errorf("initialize cluster bootstrap cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize cluster bootstrap cipher: %w", err)
	}
	return &BootstrapCipher{aead: aead, clusterID: clusterID, hostname: hostname}, nil
}

// Encrypt binds a plaintext value to its cluster, hostname, and JSON field.
func (c *BootstrapCipher) Encrypt(field string, plaintext []byte) (string, error) {
	if c == nil || c.aead == nil || !validBootstrapField(field) {
		return "", errInvalidBootstrapField
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate cluster bootstrap nonce: %w", err)
	}
	sealed := c.aead.Seal(nil, nonce, plaintext, c.associatedData(field))
	payload := make([]byte, 1, 1+len(nonce)+len(sealed))
	payload[0] = bootstrapWireVersion
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)
	return base64.StdEncoding.EncodeToString(payload), nil
}

// Decrypt verifies the wire version and field binding before returning data.
func (c *BootstrapCipher) Decrypt(field, encoded string) ([]byte, error) {
	if c == nil || c.aead == nil || !validBootstrapField(field) {
		return nil, errInvalidBootstrapField
	}
	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode cluster bootstrap field: %w", err)
	}
	minimum := 1 + c.aead.NonceSize() + c.aead.Overhead()
	if len(payload) < minimum || payload[0] != bootstrapWireVersion {
		return nil, errInvalidBootstrapField
	}
	nonceEnd := 1 + c.aead.NonceSize()
	plaintext, err := c.aead.Open(nil, payload[1:nonceEnd], payload[nonceEnd:], c.associatedData(field))
	if err != nil {
		return nil, errors.New("cluster bootstrap field authentication failed")
	}
	return plaintext, nil
}

func (c *BootstrapCipher) associatedData(field string) []byte {
	return []byte("cluster_join_v1|" + c.clusterID + "|" + c.hostname + "|" + field)
}

func validBootstrapField(field string) bool {
	if field == "" || len(field) > 128 {
		return false
	}
	for _, value := range field {
		if (value < 'a' || value > 'z') && (value < '0' || value > '9') && value != '.' && value != '_' {
			return false
		}
	}
	return true
}

func validBootstrapBindingPart(value string) bool {
	if value == "" || len(value) > 253 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < '!' || character > '~' || character == '|' {
			return false
		}
	}
	return true
}
