package securitykey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/crypto/argon2"
)

const (
	argonVersion           = 19 // Argon2 v1.3
	argonMemory            = 64 * 1024
	argonTime              = 3
	argonThreads           = 4
	saltSize               = 16
	keySize                = 32
	nonceSize              = 12
	keyLifetime            = 2 * 365 * 24 * time.Hour
	privateName            = "pgp.priv.asc.enc"
	publicName             = "pgp.pub.asc"
	privateStage           = "pgp.priv.asc.enc.new"
	installationRekeyStage = "pgp.priv.asc.enc.installation-new"
	publicStage            = "pgp.pub.asc.new"
	signature              = "pgp.pub.asc.sig"
	signatureStage         = "pgp.pub.asc.new.sig"
	oldPrivate             = "pgp.priv.old.asc.enc"
	oldKeyAge              = 30 * 24 * time.Hour
)

// Manager manages one OpenPGP keypair in a private configuration directory.
type Manager struct {
	dir    string
	secret []byte
	mu     sync.Mutex
}

// KeyInfo describes the generated key without exposing private material.
type KeyInfo struct {
	Fingerprint string
	Identity    string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	PublicKey   []byte
}

// StagedKey describes an uncommitted keypair and its transition signature.
// Signature is empty when no active key existed at staging time.
type StagedKey struct {
	KeyInfo
	Signature []byte
}

// NewManager creates a manager. installationSecret must be the decoded
// 32-byte application installation secret.
func NewManager(configDir string, installationSecret []byte) (*Manager, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, errors.New("config directory is required")
	}
	if len(installationSecret) != keySize {
		return nil, fmt.Errorf("installation secret must be %d bytes", keySize)
	}
	return &Manager{
		dir:    filepath.Join(configDir, "security"),
		secret: append([]byte(nil), installationSecret...),
	}, nil
}

// NewManagerFromEncodedSecret creates a manager from the standard-base64
// application secret stored in the backup's app_secrets.json file.
func NewManagerFromEncodedSecret(configDir, encodedSecret string) (*Manager, error) {
	secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encodedSecret))
	if err != nil {
		return nil, fmt.Errorf("decode installation secret: %w", err)
	}
	return NewManager(configDir, secret)
}

// Generate creates and persists an Ed25519 signing key with a Curve25519
// encryption subkey. identity is an RFC 5322 mailbox string.
func (m *Manager) Generate(identity string) (KeyInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, encrypted, publicArmored, _, err := m.makeKey(identity)
	if err != nil {
		return KeyInfo{}, err
	}
	if err := m.ensureDirectory(); err != nil {
		return KeyInfo{}, err
	}
	if err := atomicWrite(filepath.Join(m.dir, privateName), encrypted, 0600); err != nil {
		return KeyInfo{}, fmt.Errorf("write encrypted private key: %w", err)
	}
	if err := atomicWrite(filepath.Join(m.dir, publicName), publicArmored, 0644); err != nil {
		return KeyInfo{}, fmt.Errorf("write public key: %w", err)
	}
	return info, nil
}

func (m *Manager) makeKey(identity string) (KeyInfo, []byte, []byte, []byte, error) {
	address, err := mail.ParseAddress(strings.TrimSpace(identity))
	if err != nil || address.Address == "" || address.Name == "" {
		return KeyInfo{}, nil, nil, nil, errors.New("identity must include a display name and email address")
	}
	created := time.Now().UTC().Truncate(time.Second)
	expires := created.Add(keyLifetime)
	config := &packet.Config{
		Algorithm:       packet.PubKeyAlgoEdDSA,
		Curve:           packet.Curve25519,
		KeyLifetimeSecs: uint32(keyLifetime / time.Second),
		Time:            func() time.Time { return created },
	}
	entity, err := openpgp.NewEntity(address.Name, "", address.Address, config)
	if err != nil {
		return KeyInfo{}, nil, nil, nil, fmt.Errorf("generate OpenPGP key: %w", err)
	}
	var privateRaw, publicRaw bytes.Buffer
	if err := entity.SerializePrivateWithoutSigning(&privateRaw, config); err != nil {
		return KeyInfo{}, nil, nil, nil, fmt.Errorf("serialize private key: %w", err)
	}
	if err := entity.Serialize(&publicRaw); err != nil {
		return KeyInfo{}, nil, nil, nil, fmt.Errorf("serialize public key: %w", err)
	}
	privateArmored, err := armorBytes(openpgp.PrivateKeyType, privateRaw.Bytes())
	if err != nil {
		return KeyInfo{}, nil, nil, nil, err
	}
	publicArmored, err := armorBytes(openpgp.PublicKeyType, publicRaw.Bytes())
	if err != nil {
		return KeyInfo{}, nil, nil, nil, err
	}
	encrypted, err := m.encrypt(privateArmored)
	if err != nil {
		return KeyInfo{}, nil, nil, nil, err
	}
	info := KeyInfo{
		Fingerprint: strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:])),
		Identity:    address.Name + " <" + address.Address + ">",
		CreatedAt:   created,
		ExpiresAt:   expires,
		PublicKey:   append([]byte(nil), publicArmored...),
	}
	return info, encrypted, publicArmored, privateArmored, nil
}

// StageRotation creates a replacement keypair without changing active files.
// If a valid active key exists, its signing key makes a detached transition
// signature over the exact staged public-key bytes. The signature is staged
// beside the public key and promoted as pgp.pub.asc.sig.
func (m *Manager) StageRotation(identity string) (StagedKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, encrypted, publicArmored, _, err := m.makeKey(identity)
	if err != nil {
		return StagedKey{}, err
	}
	if err := m.ensureDirectory(); err != nil {
		return StagedKey{}, err
	}
	var signed []byte
	activePrivate, privateErr := os.ReadFile(filepath.Join(m.dir, privateName))
	activePublic, publicErr := os.ReadFile(filepath.Join(m.dir, publicName))
	if errors.Is(privateErr, os.ErrNotExist) && errors.Is(publicErr, os.ErrNotExist) {
		// Initial key creation has no predecessor to sign the new key.
	} else if privateErr != nil || publicErr != nil {
		return StagedKey{}, errors.New("active keypair is incomplete; refusing to stage rotation")
	} else {
		oldPrivate, err := m.decrypt(activePrivate)
		if err != nil {
			return StagedKey{}, fmt.Errorf("decrypt active private key for transition signature: %w", err)
		}
		oldEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(oldPrivate))
		if err != nil || len(oldEntities) != 1 {
			return StagedKey{}, errors.New("active private key must contain exactly one entity")
		}
		oldPublicEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(activePublic))
		if err != nil || len(oldPublicEntities) != 1 || subtle.ConstantTimeCompare(oldEntities[0].PrimaryKey.Fingerprint, oldPublicEntities[0].PrimaryKey.Fingerprint) != 1 {
			return StagedKey{}, errors.New("active public and private key fingerprints do not match")
		}
		var signatureBytes bytes.Buffer
		if err := openpgp.ArmoredDetachSign(&signatureBytes, oldEntities[0], bytes.NewReader(publicArmored), nil); err != nil {
			return StagedKey{}, fmt.Errorf("sign staged public key: %w", err)
		}
		signed = signatureBytes.Bytes()
	}
	for _, item := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{privateStage, encrypted, 0600}, {publicStage, publicArmored, 0644}} {
		if err := atomicWrite(filepath.Join(m.dir, item.name), item.data, item.mode); err != nil {
			return StagedKey{}, fmt.Errorf("write staged %s: %w", item.name, err)
		}
	}
	if len(signed) > 0 {
		if err := atomicWrite(filepath.Join(m.dir, signatureStage), signed, 0644); err != nil {
			return StagedKey{}, fmt.Errorf("write staged transition signature: %w", err)
		}
	} else if err := removeIfExists(filepath.Join(m.dir, signatureStage)); err != nil {
		return StagedKey{}, err
	}
	return StagedKey{KeyInfo: info, Signature: append([]byte(nil), signed...)}, nil
}

// PromoteStaged activates staged key files after the caller commits its
// database transaction. Existing active private material is retained for 30
// days. The staged files remain available until both active files are written.
func (m *Manager) PromoteStaged() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.promoteStaged()
}

// RecoverStaged completes promotion only when the staged key fingerprint
// matches the database commit marker. Otherwise, it discards the uncommitted
// staged key files. It reports true when staged files were promoted.
func (m *Manager) RecoverStaged(committedFingerprint string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	privatePath := filepath.Join(m.dir, privateStage)
	publicPath := filepath.Join(m.dir, publicStage)
	_, privateErr := os.Stat(privatePath)
	_, publicErr := os.Stat(publicPath)
	_, signatureErr := os.Stat(filepath.Join(m.dir, signatureStage))
	if errors.Is(privateErr, os.ErrNotExist) && errors.Is(publicErr, os.ErrNotExist) && errors.Is(signatureErr, os.ErrNotExist) {
		return false, nil
	}
	if privateErr != nil || publicErr != nil {
		if err := m.discardStaged(); err != nil {
			return false, err
		}
		return false, errors.New("incomplete staged keypair was discarded")
	}
	stagedFingerprint, err := fingerprintFile(publicPath)
	if err != nil {
		if cleanupErr := m.discardStaged(); cleanupErr != nil {
			return false, errors.Join(err, cleanupErr)
		}
		return false, err
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToUpper(strings.TrimSpace(committedFingerprint))), []byte(stagedFingerprint)) != 1 {
		if err := m.discardStaged(); err != nil {
			return false, err
		}
		return false, nil
	}
	if err := m.promoteStaged(); err != nil {
		return false, err
	}
	return true, nil
}

// CleanupExpiredOldKey deletes the retired private key once it is at least 30
// days old. The bool is true only when a file was removed.
func (m *Manager) CleanupExpiredOldKey(now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	path := filepath.Join(m.dir, oldPrivate)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if now.Sub(info.ModTime()) < oldKeyAge {
		return false, nil
	}
	if err := os.Remove(path); err != nil {
		return false, err
	}
	return true, nil
}

func (m *Manager) ensureDirectory() error {
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return fmt.Errorf("create key directory: %w", err)
	}
	if err := os.Chmod(m.dir, 0700); err != nil {
		return fmt.Errorf("secure key directory: %w", err)
	}
	return nil
}

func (m *Manager) promoteStaged() error {
	stagedPrivate := filepath.Join(m.dir, privateStage)
	stagedPublic := filepath.Join(m.dir, publicStage)
	privateData, err := os.ReadFile(stagedPrivate)
	if err != nil {
		return fmt.Errorf("read staged private key: %w", err)
	}
	publicData, err := os.ReadFile(stagedPublic)
	if err != nil {
		return fmt.Errorf("read staged public key: %w", err)
	}
	privatePlain, err := m.decrypt(privateData)
	if err != nil {
		return fmt.Errorf("validate staged private key: %w", err)
	}
	if _, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(publicData)); err != nil {
		return fmt.Errorf("validate staged public key: %w", err)
	}
	privateFingerprint, err := fingerprintPrivate(privatePlain)
	if err != nil {
		return err
	}
	publicFingerprint, err := fingerprintFile(stagedPublic)
	if err != nil || privateFingerprint != publicFingerprint {
		return errors.New("staged public and private key fingerprints do not match")
	}
	activePrivate := filepath.Join(m.dir, privateName)
	if _, err := os.Stat(activePrivate); err == nil {
		activeData, err := os.ReadFile(activePrivate)
		if err != nil {
			return fmt.Errorf("read active private key: %w", err)
		}
		activePlain, err := m.decrypt(activeData)
		if err != nil {
			return fmt.Errorf("validate active private key: %w", err)
		}
		activeFingerprint, err := fingerprintPrivate(activePlain)
		if err != nil {
			return err
		}
		stagedFingerprint, err := fingerprintFile(stagedPublic)
		if err != nil {
			return err
		}
		if activeFingerprint != stagedFingerprint {
			if err := os.Rename(activePrivate, filepath.Join(m.dir, oldPrivate)); err != nil {
				return fmt.Errorf("retain previous private key: %w", err)
			}
			if err := os.Chmod(filepath.Join(m.dir, oldPrivate), 0600); err != nil {
				return fmt.Errorf("secure previous private key: %w", err)
			}
			if err := os.Chtimes(filepath.Join(m.dir, oldPrivate), time.Now(), time.Now()); err != nil {
				return fmt.Errorf("timestamp previous private key: %w", err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect active private key: %w", err)
	}
	if err := atomicWrite(activePrivate, privateData, 0600); err != nil {
		return fmt.Errorf("activate staged private key: %w", err)
	}
	if err := atomicWrite(filepath.Join(m.dir, publicName), publicData, 0644); err != nil {
		return fmt.Errorf("activate staged public key: %w", err)
	}
	stagedSignature := filepath.Join(m.dir, signatureStage)
	if _, err := os.Stat(stagedSignature); err == nil {
		signatureData, err := os.ReadFile(stagedSignature)
		if err != nil {
			return fmt.Errorf("read staged transition signature: %w", err)
		}
		if err := atomicWrite(filepath.Join(m.dir, signature), signatureData, 0644); err != nil {
			return fmt.Errorf("activate transition signature: %w", err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := removeIfExists(filepath.Join(m.dir, signature)); err != nil {
			return err
		}
	} else {
		return fmt.Errorf("inspect staged transition signature: %w", err)
	}
	return m.discardStaged()
}

func (m *Manager) discardStaged() error {
	var errs []error
	for _, name := range []string{privateStage, publicStage, signatureStage} {
		if err := removeIfExists(filepath.Join(m.dir, name)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func fingerprintFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) != 1 || entities[0].PrimaryKey == nil {
		return "", errors.New("staged public key must contain exactly one entity")
	}
	return strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint[:])), nil
}

func fingerprintPrivate(data []byte) (string, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) != 1 || entities[0].PrimaryKey == nil {
		return "", errors.New("private key must contain exactly one entity")
	}
	return strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint[:])), nil
}

// PublicKey returns the armored public key bytes.
func (m *Manager) PublicKey() ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(m.dir, publicName))
	if err != nil {
		return nil, err
	}
	if _, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data)); err != nil {
		return nil, fmt.Errorf("invalid stored public key: %w", err)
	}
	return data, nil
}

// DecryptPrivateKey returns the ASCII-armored private key after validating its
// authenticated encryption envelope.
func (m *Manager) DecryptPrivateKey() ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(m.dir, privateName))
	if err != nil {
		return nil, err
	}
	plain, err := m.decrypt(data)
	if err != nil {
		return nil, err
	}
	if _, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(plain)); err != nil {
		return nil, fmt.Errorf("decrypted private key is invalid: %w", err)
	}
	return plain, nil
}

// ExportBackupKeyMaterial returns the public key, installation-secret-encrypted
// private key, and non-secret key metadata for a verified backup.
func (m *Manager) ExportBackupKeyMaterial() (public, encryptedPrivate []byte, metadata KeyInfo, err error) {
	public, err = m.PublicKey()
	if err != nil {
		return nil, nil, KeyInfo{}, err
	}
	encryptedPrivate, err = os.ReadFile(filepath.Join(m.dir, privateName))
	if err != nil {
		return nil, nil, KeyInfo{}, err
	}
	private, err := m.decrypt(encryptedPrivate)
	if err != nil {
		return nil, nil, KeyInfo{}, fmt.Errorf("verify encrypted private key for backup: %w", err)
	}
	metadata, err = keyInfoFromMaterial(public, private)
	if err != nil {
		return nil, nil, KeyInfo{}, err
	}
	return public, encryptedPrivate, metadata, nil
}

// RestoreBackupKeyMaterial verifies matching key material and atomically
// installs it under the manager's current installation secret.
func (m *Manager) RestoreBackupKeyMaterial(public, encryptedPrivate []byte, metadata KeyInfo) error {
	if err := m.ValidateBackupKeyMaterial(public, encryptedPrivate, metadata); err != nil {
		return err
	}
	if err := m.ensureDirectory(); err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(m.dir, privateName), encryptedPrivate, 0600); err != nil {
		return fmt.Errorf("restore encrypted private key: %w", err)
	}
	if err := atomicWrite(filepath.Join(m.dir, publicName), public, 0644); err != nil {
		return fmt.Errorf("restore public key: %w", err)
	}
	return nil
}

// ValidateBackupKeyMaterial checks that the encrypted private key, public key,
// and metadata agree without changing active files.
func (m *Manager) ValidateBackupKeyMaterial(public, encryptedPrivate []byte, metadata KeyInfo) error {
	if len(public) == 0 || len(encryptedPrivate) == 0 || len(public) > 1<<20 || len(encryptedPrivate) > 1<<20 {
		return errors.New("backup key material is missing or exceeds the maximum size")
	}
	private, err := m.decrypt(encryptedPrivate)
	if err != nil {
		return fmt.Errorf("decrypt backup private key: %w", err)
	}
	verified, err := keyInfoFromMaterial(public, private)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(metadata.Fingerprint), verified.Fingerprint) || (!metadata.CreatedAt.IsZero() && !metadata.CreatedAt.Equal(verified.CreatedAt)) {
		return errors.New("backup key metadata does not match its key material")
	}
	return nil
}

func keyInfoFromMaterial(public, private []byte) (KeyInfo, error) {
	publicEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(public))
	if err != nil || len(publicEntities) != 1 || publicEntities[0].PrimaryKey == nil {
		return KeyInfo{}, errors.New("public key must contain exactly one entity")
	}
	privateEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(private))
	if err != nil || len(privateEntities) != 1 || privateEntities[0].PrimaryKey == nil || privateEntities[0].PrivateKey == nil {
		return KeyInfo{}, errors.New("private key must contain exactly one usable entity")
	}
	if subtle.ConstantTimeCompare(publicEntities[0].PrimaryKey.Fingerprint, privateEntities[0].PrimaryKey.Fingerprint) != 1 {
		return KeyInfo{}, errors.New("public and private key fingerprints do not match")
	}
	identity := ""
	for _, value := range publicEntities[0].Identities {
		if value != nil && value.UserId != nil {
			identity = value.UserId.Name + " <" + value.UserId.Email + ">"
			break
		}
	}
	created := publicEntities[0].PrimaryKey.CreationTime.UTC()
	return KeyInfo{
		Fingerprint: strings.ToUpper(hex.EncodeToString(publicEntities[0].PrimaryKey.Fingerprint[:])),
		Identity:    identity, CreatedAt: created, ExpiresAt: created.Add(keyLifetime),
		PublicKey: append([]byte(nil), public...),
	}, nil
}

// StagedPrivateKey returns the decrypted private key from an uncommitted
// rotation without changing the active key files.
func (m *Manager) StagedPrivateKey() ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(m.dir, privateStage))
	if err != nil {
		return nil, err
	}
	plain, err := m.decrypt(data)
	if err != nil {
		return nil, err
	}
	if _, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(plain)); err != nil {
		return nil, fmt.Errorf("staged private key is invalid: %w", err)
	}
	return plain, nil
}

// StagedEncryptedPrivateKey returns the staged private-key envelope without
// decrypting or activating it.
func (m *Manager) StagedEncryptedPrivateKey() ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(m.dir, privateStage))
	if err != nil {
		return nil, err
	}
	if _, err := m.decrypt(data); err != nil {
		return nil, fmt.Errorf("validate staged encrypted private key: %w", err)
	}
	return data, nil
}

// InstallSharedKeyMaterial replaces this node's key files from the cluster's
// versioned app_secrets rows after validating the public/private pair.
func (m *Manager) InstallSharedKeyMaterial(encryptedPrivate, public []byte, metadata KeyInfo) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	privatePath := filepath.Join(m.dir, privateName)
	publicPath := filepath.Join(m.dir, publicName)
	if len(encryptedPrivate) == 0 && len(public) == 0 {
		return errors.Join(removeIfExists(privatePath), removeIfExists(publicPath), removeIfExists(filepath.Join(m.dir, signature)))
	}
	if len(encryptedPrivate) == 0 || len(public) == 0 {
		return errors.New("shared PGP keypair is incomplete")
	}
	if err := m.ValidateBackupKeyMaterial(public, encryptedPrivate, metadata); err != nil {
		return fmt.Errorf("validate shared PGP keypair: %w", err)
	}
	if err := m.ensureDirectory(); err != nil {
		return err
	}
	if err := atomicWrite(privatePath, encryptedPrivate, 0600); err != nil {
		return fmt.Errorf("write shared encrypted private key: %w", err)
	}
	if err := atomicWrite(publicPath, public, 0644); err != nil {
		return fmt.Errorf("write shared public key: %w", err)
	}
	return nil
}

// StageInstallationSecretRekey writes a re-encrypted private key under a
// prospective installation secret without replacing the active key file.
func (m *Manager) StageInstallationSecretRekey(nextSecret []byte) error {
	if len(nextSecret) != keySize {
		return fmt.Errorf("installation secret must be %d bytes", keySize)
	}
	active, err := os.ReadFile(filepath.Join(m.dir, privateName))
	if err != nil {
		return err
	}
	plain, err := m.decrypt(active)
	if err != nil {
		return fmt.Errorf("decrypt active private key: %w", err)
	}
	next := &Manager{dir: m.dir, secret: append([]byte(nil), nextSecret...)}
	encrypted, err := next.encrypt(plain)
	if err != nil {
		return err
	}
	if err := m.ensureDirectory(); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(m.dir, installationRekeyStage), encrypted, 0600)
}

// PromoteInstallationSecretRekey installs the staged key only when it can be
// authenticated by the currently active installation secret.
func (m *Manager) PromoteInstallationSecretRekey() (bool, error) {
	path := filepath.Join(m.dir, installationRekeyStage)
	staged, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	plain, err := m.decrypt(staged)
	if err != nil {
		return false, fmt.Errorf("staged key does not match the active installation secret: %w", err)
	}
	public, err := os.ReadFile(filepath.Join(m.dir, publicName))
	if err != nil {
		return false, err
	}
	privateFingerprint, err := fingerprintPrivate(plain)
	if err != nil {
		return false, err
	}
	publicFingerprint, err := fingerprintFile(filepath.Join(m.dir, publicName))
	if err != nil || privateFingerprint != publicFingerprint {
		return false, errors.New("staged private key does not match the active public key")
	}
	if err := atomicWrite(filepath.Join(m.dir, privateName), staged, 0600); err != nil {
		return false, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	_ = public
	return true, nil
}

// DiscardInstallationSecretRekey removes an uncommitted staged envelope.
func (m *Manager) DiscardInstallationSecretRekey() error {
	err := os.Remove(filepath.Join(m.dir, installationRekeyStage))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ImportPrivateKey validates and encrypts an ASCII-armored private key using
// the manager's current installation-secret-derived envelope.
type IdentityMismatchError struct{ Expected, Found string }

func (e *IdentityMismatchError) Error() string {
	return "private key identity does not match the configured project identity"
}

func (m *Manager) ImportPrivateKey(privateArmored []byte, expectedIdentity string, overrideIdentity bool) (KeyInfo, error) {
	info, err := m.StageImportPrivateKey(privateArmored, expectedIdentity, overrideIdentity)
	if err != nil {
		return KeyInfo{}, err
	}
	if err := m.PromoteStaged(); err != nil {
		return KeyInfo{}, err
	}
	return info, nil
}

// StageImportPrivateKey validates and stages imported material without
// changing the active key files, allowing report data and metadata to commit first.
func (m *Manager) StageImportPrivateKey(privateArmored []byte, expectedIdentity string, overrideIdentity bool) (KeyInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(privateArmored))
	if err != nil || len(entities) != 1 || entities[0].PrimaryKey == nil || entities[0].PrivateKey == nil {
		return KeyInfo{}, errors.New("private key must contain exactly one usable entity")
	}
	identity := ""
	for _, value := range entities[0].Identities {
		if value != nil && value.UserId != nil {
			identity = value.UserId.Name + " <" + value.UserId.Email + ">"
			break
		}
	}
	if identity == "" {
		return KeyInfo{}, errors.New("private key has no identity")
	}
	if !overrideIdentity && !strings.EqualFold(identity, strings.TrimSpace(expectedIdentity)) {
		return KeyInfo{}, &IdentityMismatchError{Expected: strings.TrimSpace(expectedIdentity), Found: identity}
	}
	var publicRaw bytes.Buffer
	if err := entities[0].Serialize(&publicRaw); err != nil {
		return KeyInfo{}, fmt.Errorf("serialize imported public key: %w", err)
	}
	publicArmored, err := armorBytes(openpgp.PublicKeyType, publicRaw.Bytes())
	if err != nil {
		return KeyInfo{}, err
	}
	private := append([]byte(nil), privateArmored...)
	if _, err := fingerprintPrivate(private); err != nil {
		return KeyInfo{}, err
	}
	encrypted, err := m.encrypt(private)
	if err != nil {
		return KeyInfo{}, err
	}
	if err := m.ensureDirectory(); err != nil {
		return KeyInfo{}, err
	}
	if err := atomicWrite(filepath.Join(m.dir, privateStage), encrypted, 0600); err != nil {
		return KeyInfo{}, fmt.Errorf("stage imported encrypted private key: %w", err)
	}
	if err := atomicWrite(filepath.Join(m.dir, publicStage), publicArmored, 0644); err != nil {
		return KeyInfo{}, fmt.Errorf("stage imported public key: %w", err)
	}
	if err := removeIfExists(filepath.Join(m.dir, signatureStage)); err != nil {
		return KeyInfo{}, err
	}
	created := entities[0].PrimaryKey.CreationTime
	return KeyInfo{
		Fingerprint: strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint[:])),
		Identity:    identity,
		CreatedAt:   created.UTC(),
		ExpiresAt:   created.UTC().Add(keyLifetime),
		PublicKey:   publicArmored,
	}, nil
}

// Fingerprint returns the uppercase hexadecimal fingerprint of the stored
// public key's primary key.
func (m *Manager) Fingerprint() (string, error) {
	data, err := m.PublicKey()
	if err != nil {
		return "", err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) != 1 || entities[0].PrimaryKey == nil {
		return "", errors.New("stored public key must contain exactly one entity")
	}
	return strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint[:])), nil
}

// Delete removes both active key files.
func (m *Manager) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	for _, name := range []string{privateName, publicName, signature, oldPrivate, privateStage, publicStage, signatureStage} {
		path := filepath.Join(m.dir, name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

type envelope struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	KDF     struct {
		Name    string `json:"name"`
		Version int    `json:"version"`
		Memory  uint32 `json:"memory_kib"`
		Time    uint32 `json:"time"`
		Lanes   uint8  `json:"lanes"`
	} `json:"kdf"`
	Cipher  string `json:"cipher"`
	Salt    string `json:"salt"`
	Nonce   string `json:"nonce"`
	Payload string `json:"ciphertext"`
}

func (m *Manager) encrypt(plain []byte) ([]byte, error) {
	e := envelope{Format: "casci-pgp-private", Version: 1, Cipher: "AES-256-GCM"}
	e.KDF.Name, e.KDF.Version = "Argon2id", argonVersion
	e.KDF.Memory, e.KDF.Time, e.KDF.Lanes = argonMemory, argonTime, argonThreads
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate KDF salt: %w", err)
	}
	key := argon2.IDKey(m.secret, salt, argonTime, argonMemory, argonThreads, keySize)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate encryption nonce: %w", err)
	}
	metadata, _ := json.Marshal(e)
	ciphertext := gcm.Seal(nil, nonce, plain, metadata)
	e.Salt, e.Nonce, e.Payload = base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(ciphertext)
	data, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("encode private-key envelope: %w", err)
	}
	return append(data, '\n'), nil
}

func (m *Manager) decrypt(data []byte) ([]byte, error) {
	var e envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("decode private-key envelope: %w", err)
	}
	if e.Format != "casci-pgp-private" || e.Version != 1 || e.KDF.Name != "Argon2id" || e.KDF.Version != argonVersion || e.KDF.Memory != argonMemory || e.KDF.Time != argonTime || e.KDF.Lanes != argonThreads || e.Cipher != "AES-256-GCM" {
		return nil, errors.New("unsupported private-key encryption profile")
	}
	salt, err := base64.StdEncoding.DecodeString(e.Salt)
	if err != nil || len(salt) != saltSize {
		return nil, errors.New("invalid private-key KDF salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(e.Nonce)
	if err != nil || len(nonce) != nonceSize {
		return nil, errors.New("invalid private-key nonce")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return nil, errors.New("invalid private-key ciphertext")
	}
	metadata := e
	metadata.Salt, metadata.Nonce, metadata.Payload = "", "", ""
	aad, err := json.Marshal(metadata)
	if err != nil {
		return nil, err
	}
	key := argon2.IDKey(m.secret, salt, argonTime, argonMemory, argonThreads, keySize)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("private-key authentication failed")
	}
	return plain, nil
}

func armorBytes(kind string, raw []byte) ([]byte, error) {
	var out bytes.Buffer
	w, err := armor.Encode(&out, kind, nil)
	if err != nil {
		return nil, fmt.Errorf("armor OpenPGP key: %w", err)
	}
	if _, err := w.Write(raw); err != nil {
		return nil, fmt.Errorf("write armored OpenPGP key: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("finish armored OpenPGP key: %w", err)
	}
	return out.Bytes(), nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pgp-key-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
