package identity

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/webappsgo/tachyonci/src/paths"
)

// LoadOperatorSAMLKeypair reads the PEM files selected by an operator-managed
// SAML provider without moving the private key into persistent configuration.
func LoadOperatorSAMLKeypair(config *SAMLConfig) error {
	if config == nil || config.AutoGenerateCert == nil || *config.AutoGenerateCert {
		return nil
	}
	if config.SPCertificatePEM != "" || config.SPPrivateKeyPEM != "" {
		return fmt.Errorf("operator-managed SAML SP keypair must be loaded from sp_cert_path and sp_key_path")
	}
	if config.SPCertPath == "" || config.SPKeyPath == "" {
		return fmt.Errorf("operator-managed SAML SP keypair requires sp_cert_path and sp_key_path")
	}
	certificate, err := readOperatorSAMLFile(config.SPCertPath, false)
	if err != nil {
		return fmt.Errorf("read SAML SP certificate: %w", err)
	}
	privateKey, err := readOperatorSAMLFile(config.SPKeyPath, true)
	if err != nil {
		return fmt.Errorf("read SAML SP private key: %w", err)
	}
	config.SPCertificatePEM = string(certificate)
	config.SPPrivateKeyPEM = string(privateKey)
	return nil
}

func readOperatorSAMLFile(name string, private bool) (data []byte, resultErr error) {
	path := name
	if !filepath.IsAbs(path) {
		path = filepath.Join(paths.SSLDir(), path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := file.Close(); err != nil && resultErr == nil {
			data = nil
			resultErr = fmt.Errorf("close %q: %w", path, err)
		}
	}()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, fmt.Errorf("%q changed while opening", path)
	}
	if private {
		if err := file.Chmod(0o600); err != nil {
			return nil, fmt.Errorf("secure SAML SP private key permissions: %w", err)
		}
		if err := verifySAMLServiceFileOwner(file); err != nil {
			return nil, fmt.Errorf("SAML SP private key owner is not the service user: %w", err)
		}
	}
	return io.ReadAll(file)
}
