package paths

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDirectoryEnvironmentOverrides(t *testing.T) {
	overrides := map[string]func() string{
		"CONFIG_DIR":   ConfigDir,
		"DATA_DIR":     DataDir,
		"CACHE_DIR":    CacheDir,
		"LOG_DIR":      LogDir,
		"DATABASE_DIR": DatabaseDir,
		"BACKUP_DIR":   BackupDir,
	}
	for name, get := range overrides {
		t.Run(name, func(t *testing.T) {
			want := filepath.Join("override", name)
			t.Setenv(name, want)
			if got := get(); got != want {
				t.Fatalf("directory override = %q, want %q", got, want)
			}
		})
	}
}

func TestMigrateInternalDirectoryMovesLegacyData(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "casci")
	current := filepath.Join(root, "tachyonci")
	if err := os.Mkdir(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	content := filepath.Join(legacy, "server.db")
	if err := os.WriteFile(content, []byte("database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateInternalDirectory(legacy, current); err != nil {
		t.Fatalf("migrateInternalDirectory() error = %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(current, "server.db")); err != nil || string(got) != "database" {
		t.Fatalf("migrated data = %q, error = %v", got, err)
	}
	if _, err := os.Lstat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy directory still exists, error = %v", err)
	}
}

func TestHasPathFlagRecognizesSeparatedAndEqualsValues(t *testing.T) {
	for _, args := range [][]string{{"--data", "/custom/data"}, {"--data=/custom/data"}} {
		if !hasPathFlag(args, "--data") {
			t.Errorf("hasPathFlag(%q, --data) = false", args)
		}
	}
	if hasPathFlag([]string{"--database", "/custom/data"}, "--data") {
		t.Fatal("hasPathFlag() matched a longer unrelated flag")
	}
}

func TestMigrateInternalDirectoryRefusesConflictsAndSymlinks(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "casci")
	current := filepath.Join(root, "tachyonci")
	if err := os.Mkdir(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(current, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := migrateInternalDirectory(legacy, current); err == nil {
		t.Fatal("migrateInternalDirectory() accepted an existing destination")
	}
	if _, err := os.Lstat(legacy); err != nil {
		t.Fatalf("legacy directory was changed after conflict: %v", err)
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, legacy); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := migrateInternalDirectory(legacy, current); err == nil {
		t.Fatal("migrateInternalDirectory() accepted a symlink source")
	}
}

func TestConfigDropInDirMigratesLegacyDirectory(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	legacyDir := filepath.Join(configDir, "yaml.d")
	serverDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("server:\n  debug: false\n")
	if err := os.WriteFile(filepath.Join(legacyDir, "settings.yml"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ConfigDropInDir(); got != serverDir {
		t.Fatalf("ConfigDropInDir() = %q, want %q", got, serverDir)
	}
	if got, err := os.ReadFile(filepath.Join(serverDir, "settings.yml")); err != nil || string(got) != string(content) {
		t.Fatalf("migrated drop-in = %q, %v", got, err)
	}
	if _, err := os.Stat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("legacy drop-in directory remains after rename: %v", err)
	}
}

func TestConfigDropInDirPrefersServerDirectoryWhenBothExist(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	serverDir := filepath.Join(configDir, "server.d")
	legacyDir := filepath.Join(configDir, "yaml.d")
	for _, dir := range []string{serverDir, legacyDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if got := ConfigDropInDir(); got != serverDir {
		t.Fatalf("ConfigDropInDir() = %q, want %q", got, serverDir)
	}
	if _, err := os.Stat(legacyDir); err != nil {
		t.Fatalf("legacy directory was unexpectedly removed: %v", err)
	}
}

func TestMigrateBrandAssetsMovesVerifiedFilesAndKeepsDestinationConflicts(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DATA_DIR", dataDir)
	oldAssets := filepath.Join(configDir, "assets")
	newAssets := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(oldAssets, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldAssets, "logo.png"), []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(newAssets, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newAssets, "kept.png"), []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldAssets, "kept.png"), []byte("legacy copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateBrandAssets(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(newAssets, "logo.png")); err != nil || string(got) != "legacy" {
		t.Fatalf("migrated file = %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(newAssets, "kept.png")); err != nil || string(got) != "current" {
		t.Fatalf("conflicting destination = %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(oldAssets, "kept.png")); err != nil || string(got) != "legacy copy" {
		t.Fatalf("legacy conflict = %q, %v", got, err)
	}
	if _, err := os.Stat(oldAssets); err != nil {
		t.Fatalf("legacy directory with conflict should remain: %v", err)
	}
}

func TestDefaultDirectoryAndFilePaths(t *testing.T) {
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "DATABASE_DIR", "BACKUP_DIR", "PID_FILE"} {
		t.Setenv(name, "")
	}
	t.Setenv("HOME", filepath.Join(os.TempDir(), "casci-path-home"))
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	privileged := runtime.GOOS != "windows" && os.Geteuid() == 0
	base := func(path string) string { return filepath.Join(path, InternalOrg, InternalName) }

	var config, data, cache, logs, backup string
	switch runtime.GOOS {
	case "darwin":
		if privileged {
			config = base("/Library/Application Support")
			data = filepath.Join(config, "data")
			cache = base("/Library/Caches")
			logs = base("/Library/Logs")
			backup = base("/Library/Backups")
		} else {
			config = base(filepath.Join(home, "Library", "Application Support"))
			data = config
			cache = base(filepath.Join(home, "Library", "Caches"))
			logs = base(filepath.Join(home, "Library", "Logs"))
			backup = base(filepath.Join(home, "Library", "Backups"))
		}
	case "windows":
		config = base(os.Getenv("APPDATA"))
		data = config
		cache = filepath.Join(data, "cache")
		logs = filepath.Join(data, "logs")
		backup = filepath.Join(data, "backups")
	case "freebsd", "openbsd", "netbsd":
		if privileged {
			config = base("/usr/local/etc")
			data = base("/var/db")
			backup = base("/var/backups")
		} else {
			config = base(filepath.Join(home, ".config"))
			data = base(filepath.Join(home, ".local", "share"))
			backup = base(filepath.Join(home, ".local", "share", "Backups"))
		}
		cache = filepath.Join(data, "cache")
		logs = filepath.Join(data, "log")
	default:
		if privileged {
			config = base("/etc")
			data = base("/var/lib")
			cache = base("/var/cache")
			logs = base("/var/log")
			backup = base("/mnt/Backups")
		} else {
			config = base(filepath.Join(home, ".config"))
			data = base(filepath.Join(home, ".local", "share"))
			cache = base(filepath.Join(home, ".cache"))
			logs = base(filepath.Join(home, ".local", "log"))
			backup = base(filepath.Join(home, ".local", "share", "Backups"))
		}
	}
	if runtime.GOOS == "windows" && privileged {
		if value := os.Getenv("ProgramData"); value != "" {
			config = base(value)
			data = config
			cache = filepath.Join(data, "cache")
			logs = filepath.Join(data, "logs")
			backup = filepath.Join(data, "backups")
		}
	}

	checks := map[string]struct{ got, want string }{
		"config": {ConfigDir(), config}, "data": {DataDir(), data}, "cache": {CacheDir(), cache},
		"logs": {LogDir(), logs}, "database": {DatabaseDir(), filepath.Join(data, "db")},
		"backup": {BackupDir(), backup}, "ssl": {SSLDir(), filepath.Join(config, "ssl")},
		"security":    {SecurityDir(), filepath.Join(data, "security")},
		"config file": {ConfigFile(), filepath.Join(config, "server.yml")},
		"log file":    {LogFile(), filepath.Join(logs, "server.log")},
	}
	for name, check := range checks {
		if check.got != check.want {
			t.Errorf("%s path = %q, want %q", name, check.got, check.want)
		}
	}
	pid := filepath.Join(data, InternalName+".pid")
	if privileged && runtime.GOOS != "windows" {
		pid = filepath.Join("/var/run", InternalOrg, InternalName, InternalName+".pid")
	}
	if got := PIDFile(); got != pid {
		t.Errorf("PIDFile() = %q, want %q", got, pid)
	}
}

func TestDerivedPathsUseConfiguredDirectories(t *testing.T) {
	t.Setenv("CONFIG_DIR", "/tmp/casci-config")
	t.Setenv("DATA_DIR", "/tmp/casci-data")
	t.Setenv("LOG_DIR", "/tmp/casci-logs")
	t.Setenv("CACHE_DIR", "/tmp/casci-cache")
	t.Setenv("BACKUP_DIR", "/tmp/casci-backups")

	if got, want := SSLDir(), filepath.Join("/tmp/casci-config", "ssl"); got != want {
		t.Errorf("SSLDir() = %q, want %q", got, want)
	}
	if got, want := ConfigFile(), filepath.Join("/tmp/casci-config", "server.yml"); got != want {
		t.Errorf("ConfigFile() = %q, want %q", got, want)
	}
	if got, want := SecurityDir(), filepath.Join("/tmp/casci-data", "security"); got != want {
		t.Errorf("SecurityDir() = %q, want %q", got, want)
	}
	if got, want := DatabaseDir(), filepath.Join("/tmp/casci-data", "db"); got != want {
		t.Errorf("DatabaseDir() = %q, want %q", got, want)
	}
	if got, want := LogFile(), filepath.Join("/tmp/casci-logs", "server.log"); got != want {
		t.Errorf("LogFile() = %q, want %q", got, want)
	}
	if got := CacheDir(); got != "/tmp/casci-cache" {
		t.Errorf("CacheDir() = %q, want cache override", got)
	}
	if got := BackupDir(); got != "/tmp/casci-backups" {
		t.Errorf("BackupDir() = %q, want backup override", got)
	}
	if got := PIDFile(); got == "" {
		t.Error("PIDFile() returned an empty path")
	}
}

func TestPIDFilePathUsesServiceSpecificRootDirectoryAndOverride(t *testing.T) {
	t.Setenv("PID_FILE", "")
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		want := filepath.Join("/var/run", InternalOrg, InternalName, InternalName+".pid")
		if got := PIDFile(); got != want {
			t.Fatalf("root PIDFile() = %q, want %q", got, want)
		}
	}
	override := filepath.Join("custom", "server.pid")
	t.Setenv("PID_FILE", override)
	if got := PIDFile(); got != override {
		t.Fatalf("overridden PIDFile() = %q, want %q", got, override)
	}
}
