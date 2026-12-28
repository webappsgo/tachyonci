package paths

import (
	"log"
	"os"
	"path/filepath"
	"sync"
)

var configDropInWarning sync.Once

// ConfigDropInDir returns the active configuration drop-in directory and
// migrates the legacy yaml.d directory when the new directory is absent.
func ConfigDropInDir() string {
	configDir := ConfigDir()
	serverDir := filepath.Join(configDir, "server.d")
	legacyDir := filepath.Join(configDir, "yaml.d")
	_, serverErr := os.Lstat(serverDir)
	_, legacyErr := os.Lstat(legacyDir)
	serverExists := serverErr == nil
	legacyExists := legacyErr == nil
	if serverExists {
		if legacyExists {
			configDropInWarning.Do(func() {
				log.Printf("WARN: config: server.d/ is active; legacy yaml.d/ is ignored")
			})
		}
		return serverDir
	}
	if !legacyExists {
		return serverDir
	}
	if err := os.Rename(legacyDir, serverDir); err == nil {
		return serverDir
	}
	configDropInWarning.Do(func() {
		log.Printf("WARN: config: could not rename yaml.d/ to server.d/; reading legacy drop-ins read-only")
	})
	return legacyDir
}
