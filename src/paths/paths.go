package paths

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
)

const BrandAssetMaxSize int64 = 256 * 1024

// MigrateBrandAssets moves legacy configuration branding images into DataDir.
func MigrateBrandAssets() error {
	oldDir := filepath.Join(ConfigDir(), "assets")
	newDir := filepath.Join(DataDir(), "assets")
	if filepath.Clean(oldDir) == filepath.Clean(newDir) {
		return nil
	}
	oldInfo, err := os.Lstat(oldDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !oldInfo.IsDir() || oldInfo.Mode()&os.ModeSymlink != 0 || oldInfo.Mode().Perm() != 0o700 {
		return fmt.Errorf("legacy branding asset directory is unsafe")
	}
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		return err
	}
	newInfo, err := os.Lstat(newDir)
	if err != nil || !newInfo.IsDir() || newInfo.Mode()&os.ModeSymlink != 0 || newInfo.Mode().Perm() != 0o700 {
		return fmt.Errorf("branding asset directory is unsafe")
	}
	entries, err := os.ReadDir(oldDir)
	if err != nil {
		return err
	}
	conflict := false
	for _, entry := range entries {
		name := entry.Name()
		if name == "." || name == ".." || filepath.Base(name) != name {
			return fmt.Errorf("invalid legacy branding asset name")
		}
		source := filepath.Join(oldDir, name)
		sourceInfo, err := os.Lstat(source)
		if err != nil || !sourceInfo.Mode().IsRegular() || sourceInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("legacy branding asset %q is unsafe", name)
		}
		destination := filepath.Join(newDir, name)
		if _, err := os.Lstat(destination); err == nil {
			conflict = true
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		in, err := os.Open(source)
		if err != nil {
			return err
		}
		tmp, err := os.CreateTemp(newDir, ".branding-migration-*")
		if err != nil {
			_ = in.Close()
			return err
		}
		copyErr := func() error {
			if err := tmp.Chmod(sourceInfo.Mode().Perm()); err != nil {
				return err
			}
			h1 := sha256.New()
			n, err := io.Copy(io.MultiWriter(tmp, h1), in)
			if err != nil {
				return err
			}
			if n != sourceInfo.Size() {
				return fmt.Errorf("legacy branding asset %q changed during migration", name)
			}
			if err := tmp.Sync(); err != nil {
				return err
			}
			if err := tmp.Close(); err != nil {
				return err
			}
			if err := in.Close(); err != nil {
				return err
			}
			check, err := os.ReadFile(tmp.Name())
			if err != nil {
				return err
			}
			if sha256.Sum256(check) != [32]byte(h1.Sum(nil)) {
				return fmt.Errorf("legacy branding asset %q failed verification", name)
			}
			return os.Rename(tmp.Name(), destination)
		}()
		if copyErr != nil {
			_ = tmp.Close()
			_ = in.Close()
			if err := os.Remove(tmp.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errors.Join(copyErr, fmt.Errorf("remove temporary branding asset: %w", err))
			}
			return copyErr
		}
		if err := os.Remove(source); err != nil {
			return err
		}
	}
	if conflict {
		log.Printf("WARN: branding asset migration left legacy files in place because a destination name already exists")
		return nil
	}
	return os.Remove(oldDir)
}

// Organization and application identifiers used to build every OS path.
// These are the frozen internal_org/internal_name values from IDEA.md.
const (
	InternalOrg  = "casapps"
	InternalName = "tachyonci"
)

// Public repository coordinates, used to build the security.txt primary
// contact URL. These are the project_org/project_name values from IDEA.md.
const (
	ProjectOrg  = "webappsgo"
	ProjectName = "tachyonci"
)

// isPrivileged reports whether the process runs with administrative rights.
// Windows has no euid, so it is always treated as unprivileged and uses the
// per-user location unless an explicit environment override is supplied.
func isPrivileged() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	return os.Geteuid() == 0
}

// homeDir returns the current user's home directory, falling back to the
// working directory when the home cannot be determined.
func homeDir() string {
	if dir, err := os.UserHomeDir(); err == nil && dir != "" {
		return dir
	}
	return "."
}

// appPath joins the organization and application name onto a base directory.
func appPath(base string) string {
	return filepath.Join(base, InternalOrg, InternalName)
}

// MigrateLegacyInternalName moves default directories from the prior internal
// name before configuration is loaded. Explicit path overrides are left alone.
func MigrateLegacyInternalName(args ...string) error {
	type directory struct {
		env  string
		flag string
		path string
	}
	directories := []directory{
		{env: "CONFIG_DIR", flag: "--config", path: ConfigDir()},
		{env: "DATA_DIR", flag: "--data", path: DataDir()},
		{env: "CACHE_DIR", flag: "--cache", path: CacheDir()},
		{env: "LOG_DIR", flag: "--log", path: LogDir()},
		{env: "BACKUP_DIR", flag: "--backup", path: BackupDir()},
	}
	seen := make(map[string]struct{})
	for _, current := range directories {
		if os.Getenv(current.env) != "" || hasPathFlag(args, current.flag) || current.env == "DATA_DIR" && runtime.GOOS == "windows" && (os.Getenv("CONFIG_DIR") != "" || hasPathFlag(args, "--config")) {
			continue
		}
		destination := filepath.Clean(current.path)
		parent := filepath.Dir(destination)
		var source string
		if filepath.Base(destination) == InternalName {
			source = filepath.Join(parent, "casci")
		} else if filepath.Base(destination) == "data" && filepath.Base(parent) == InternalName {
			source = filepath.Join(filepath.Dir(parent), "casci", "data")
		} else {
			continue
		}
		if _, ok := seen[source]; ok {
			continue
		}
		seen[source] = struct{}{}
		if err := migrateInternalDirectory(source, destination); err != nil {
			return fmt.Errorf("migrate legacy application directory %s: %w", source, err)
		}
	}
	return nil
}

func hasPathFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == name || len(arg) > len(name) && arg[:len(name)] == name && arg[len(name)] == '=' {
			return true
		}
	}
	return false
}

func migrateInternalDirectory(source, destination string) error {
	sourceInfo, err := os.Lstat(source)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !sourceInfo.IsDir() || sourceInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("legacy path is not a real directory")
	}
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("destination already exists; refusing to merge data")
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Rename(source, destination)
}

// ConfigDir returns the directory holding server.yml.
// CONFIG_DIR overrides the OS default.
func ConfigDir() string {
	if dir := os.Getenv("CONFIG_DIR"); dir != "" {
		return dir
	}
	home := homeDir()
	switch runtime.GOOS {
	case "darwin":
		if isPrivileged() {
			return appPath("/Library/Application Support")
		}
		return appPath(filepath.Join(home, "Library", "Application Support"))
	case "windows":
		if data := os.Getenv("ProgramData"); data != "" && isPrivileged() {
			return appPath(data)
		}
		return appPath(os.Getenv("APPDATA"))
	case "freebsd", "openbsd", "netbsd":
		if isPrivileged() {
			return appPath("/usr/local/etc")
		}
		return appPath(filepath.Join(home, ".config"))
	default:
		if isPrivileged() {
			return appPath("/etc")
		}
		return appPath(filepath.Join(home, ".config"))
	}
}

// DataDir returns the directory holding persistent application state.
// DATA_DIR overrides the OS default.
func DataDir() string {
	if dir := os.Getenv("DATA_DIR"); dir != "" {
		return dir
	}
	home := homeDir()
	switch runtime.GOOS {
	case "darwin":
		if isPrivileged() {
			return filepath.Join(appPath("/Library/Application Support"), "data")
		}
		return appPath(filepath.Join(home, "Library", "Application Support"))
	case "windows":
		return ConfigDir()
	case "freebsd", "openbsd", "netbsd":
		if isPrivileged() {
			return appPath("/var/db")
		}
		return appPath(filepath.Join(home, ".local", "share"))
	default:
		if isPrivileged() {
			return appPath("/var/lib")
		}
		return appPath(filepath.Join(home, ".local", "share"))
	}
}

// CacheDir returns the directory holding regenerable cached artifacts.
// CACHE_DIR overrides the OS default.
func CacheDir() string {
	if dir := os.Getenv("CACHE_DIR"); dir != "" {
		return dir
	}
	home := homeDir()
	switch runtime.GOOS {
	case "darwin":
		if isPrivileged() {
			return appPath("/Library/Caches")
		}
		return appPath(filepath.Join(home, "Library", "Caches"))
	case "windows":
		return filepath.Join(DataDir(), "cache")
	default:
		if isPrivileged() {
			return appPath("/var/cache")
		}
		return appPath(filepath.Join(home, ".cache"))
	}
}

// LogDir returns the directory holding server.log and its subdirectories.
// LOG_DIR overrides the OS default.
func LogDir() string {
	if dir := os.Getenv("LOG_DIR"); dir != "" {
		return dir
	}
	home := homeDir()
	switch runtime.GOOS {
	case "darwin":
		if isPrivileged() {
			return appPath("/Library/Logs")
		}
		return appPath(filepath.Join(home, "Library", "Logs"))
	case "windows":
		return filepath.Join(DataDir(), "logs")
	default:
		if isPrivileged() {
			return appPath("/var/log")
		}
		return appPath(filepath.Join(home, ".local", "log"))
	}
}

// DatabaseDir returns the directory holding the SQLite databases.
// DATABASE_DIR overrides the OS default.
func DatabaseDir() string {
	if dir := os.Getenv("DATABASE_DIR"); dir != "" {
		return dir
	}
	return filepath.Join(DataDir(), "db")
}

// BackupDir returns the directory holding generated backups.
// BACKUP_DIR overrides the OS default.
func BackupDir() string {
	if dir := os.Getenv("BACKUP_DIR"); dir != "" {
		return dir
	}
	home := homeDir()
	switch runtime.GOOS {
	case "darwin":
		if isPrivileged() {
			return appPath("/Library/Backups")
		}
		return appPath(filepath.Join(home, "Library", "Backups"))
	case "windows":
		return filepath.Join(DataDir(), "backups")
	case "freebsd", "openbsd", "netbsd":
		if isPrivileged() {
			return appPath("/var/backups")
		}
		return appPath(filepath.Join(home, ".local", "share", "Backups"))
	default:
		if isPrivileged() {
			return appPath("/mnt/Backups")
		}
		return appPath(filepath.Join(home, ".local", "share", "Backups"))
	}
}

// SSLDir returns the directory holding TLS material.
func SSLDir() string {
	return filepath.Join(ConfigDir(), "ssl")
}

// SecurityDir returns the directory holding security feeds and scanner data.
func SecurityDir() string {
	return filepath.Join(DataDir(), "security")
}

// ConfigFile returns the absolute path of server.yml.
func ConfigFile() string {
	return filepath.Join(ConfigDir(), "server.yml")
}

// LogFile returns the absolute path of server.log.
func LogFile() string {
	return filepath.Join(LogDir(), "server.log")
}

// PIDFile returns the absolute path of the daemon PID file.
func PIDFile() string {
	if path := os.Getenv("PID_FILE"); path != "" {
		return path
	}
	if runtime.GOOS != "windows" && isPrivileged() {
		return filepath.Join("/var/run", InternalOrg, InternalName, InternalName+".pid")
	}
	return filepath.Join(DataDir(), InternalName+".pid")
}
