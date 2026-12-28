package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const setupTokenFile = "setup_token.txt"

// SetupTokenStore persists only a hash of the one-use first-run token.
type SetupTokenStore struct {
	path string
	mu   sync.Mutex
}

func NewSetupTokenStore(configDir string) *SetupTokenStore {
	return &SetupTokenStore{path: filepath.Join(configDir, setupTokenFile)}
}

// Ensure creates and returns a plaintext token only on the invocation that
// creates it. Existing tokens remain verifiable without being displayed again.
func (s *SetupTokenStore) Ensure(adminCount int) (token string, created bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if adminCount > 0 {
		if s.RecoveryScope() != "" {
			return "", false, nil
		}
		if err := s.remove(); err != nil {
			return "", false, err
		}
		return "", false, nil
	}
	if _, err := os.Stat(s.path); err == nil {
		stored, readErr := os.ReadFile(s.path)
		if readErr != nil {
			return "", false, fmt.Errorf("read setup token hash: %w", readErr)
		}
		hash := strings.TrimSpace(string(stored))
		decoded, decodeErr := hex.DecodeString(hash)
		if decodeErr != nil || len(decoded) != sha256.Size {
			return "", false, fmt.Errorf("setup token file contains an invalid hash")
		}
		return "", false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, fmt.Errorf("inspect setup token: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return "", false, fmt.Errorf("create setup token directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(s.path), 0o700); err != nil {
		return "", false, fmt.Errorf("secure setup token directory: %w", err)
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", false, fmt.Errorf("generate setup token: %w", err)
	}
	token = hex.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	if err := writePrivateFileExclusive(s.path, []byte(hex.EncodeToString(hash[:])+"\n")); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("write setup token hash: %w", err)
	}
	return token, true, nil
}

// Rotate atomically replaces the pending token hash and returns its plaintext once.
func (s *SetupTokenStore) Rotate() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotateLocked(s.scopeLocked())
}

func (s *SetupTokenStore) RotateForRecovery(scope string) (string, error) {
	if scope != "restore" && scope != "credentials" {
		return "", fmt.Errorf("unsupported setup recovery scope %q", scope)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotateLocked(scope)
}

func (s *SetupTokenStore) rotateLocked(scope string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return "", fmt.Errorf("create setup token directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(s.path), 0o700); err != nil {
		return "", fmt.Errorf("secure setup token directory: %w", err)
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generate setup token: %w", err)
	}
	token := hex.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	stored := hex.EncodeToString(hash[:]) + "\n"
	if scope != "" {
		stored = "recovery:" + scope + ":" + stored
	}
	if err := writePrivateAtomic(s.path, []byte(stored)); err != nil {
		return "", fmt.Errorf("rotate setup token hash: %w", err)
	}
	return token, nil
}

func writePrivateFileExclusive(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".setup-token-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer func() { _ = os.Remove(temp) }()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Link(temp, path); err != nil {
		return err
	}
	return nil
}

// Present reports whether an incomplete first-run setup token remains stored.
func (s *SetupTokenStore) Present() bool {
	_, err := os.Stat(s.path)
	return err == nil
}

func (s *SetupTokenStore) Verify(token string) bool {
	if len(token) != 32 {
		return false
	}
	if _, err := hex.DecodeString(token); err != nil {
		return false
	}
	stored, err := os.ReadFile(s.path)
	if err != nil {
		return false
	}
	provided := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare([]byte(s.storedHash(string(stored))), []byte(hex.EncodeToString(provided[:]))) == 1
}

func (s *SetupTokenStore) RecoveryScope() string {
	stored, err := os.ReadFile(s.path)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(stored))
	if strings.HasPrefix(line, "recovery:") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 && (parts[1] == "restore" || parts[1] == "credentials") && validSetupTokenHash(parts[2]) {
			return parts[1]
		}
	}
	if strings.HasPrefix(line, "recovery:") && strings.Count(line, ":") == 1 && validSetupTokenHash(strings.TrimPrefix(line, "recovery:")) {
		return "restore"
	}
	return ""
}

func (s *SetupTokenStore) scopeLocked() string {
	return s.RecoveryScope()
}

func (s *SetupTokenStore) storedHash(value string) string {
	line := strings.TrimSpace(value)
	if scope := s.RecoveryScope(); scope != "" {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 && parts[0] == "recovery" && parts[1] == scope {
			return parts[2]
		}
	}
	if strings.HasPrefix(line, "recovery:") && strings.Count(line, ":") == 1 {
		return strings.TrimPrefix(line, "recovery:")
	}
	return line
}

func validSetupTokenHash(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func (s *SetupTokenStore) Invalidate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.remove()
}

func (s *SetupTokenStore) remove() error {
	err := os.Remove(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove setup token: %w", err)
	}
	return nil
}
