package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/securitykey"
	users "github.com/webappsgo/tachyonci/src/user"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

type maintenanceFlags struct {
	password    string
	includeSSL  bool
	includeData bool
}

// HandleMaintenance dispatches --maintenance subcommands.
func HandleMaintenance(command, arg string) error {
	switch command {
	case "help", "--help":
		showMaintenanceHelp()
		return nil
	case "backup":
		if arg == "test" {
			return verifyBackups(maintenanceCommandArgs(arg))
		}
		if strings.HasPrefix(arg, "--") {
			arg = ""
		}
		return runBackup(arg)
	case "restore":
		if strings.HasPrefix(arg, "--") {
			arg = ""
		}
		return runRestore(arg)
	case "update":
		if arg == "" {
			arg = "yes"
		}
		return HandleUpdate(arg, "")
	case "setup":
		return runAdminRecovery()
	case "setup-token":
		return runPendingSetupTokenRotation()
	case "pgp":
		return runMaintenancePGP(maintenanceCommandArgs(arg))
	case "secret":
		return runMaintenanceSecret(maintenanceCommandArgs(arg))
	case "security":
		return runMaintenanceSecurity(maintenanceCommandArgs(arg))
	case "mode":
		arg = strings.ToLower(strings.TrimSpace(arg))
		switch arg {
		case "":
			return NewUsageError(errors.New("mode required (production|development|debug)"))
		case "production", "development", "debug", "prod", "dev", "devel":
			return runMaintenanceMode(arg)
		default:
			return NewUsageError(fmt.Errorf("unknown mode: %s", arg))
		}
	default:
		return NewUsageError(fmt.Errorf("unknown maintenance command: %s", command))
	}
}

func runPendingSetupTokenRotation() error {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("setup-token rotation requires an interactive TTY")
	}
	if !isElevated() {
		return errors.New("setup-token rotation requires root or Administrator privileges")
	}
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load configuration for setup-token rotation: %w", err)
	}
	if err := PrepareServerRuntime(); err != nil {
		return fmt.Errorf("restore server-owned runtime files after configuration load: %w", err)
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		return fmt.Errorf("open database for setup-token rotation: %w", err)
	}
	defer func() { _ = db.Close() }()
	service := admin.NewService(db, users.NewService(db), admin.NewSetupTokenStore(paths.ConfigDir()))
	count, err := service.Count(context.Background())
	if err != nil {
		return fmt.Errorf("count server administrators: %w", err)
	}
	if count != 0 && !service.PrimaryRecoveryPending() {
		return NewUsageError(errors.New("setup is already complete"))
	}
	store := admin.NewSetupTokenStore(paths.ConfigDir())
	token, err := store.Rotate()
	if err != nil {
		return fmt.Errorf("rotate pending setup token: %w", err)
	}
	if runtime.GOOS != "windows" {
		serviceAccount, err := user.Lookup(strings.ToLower(paths.InternalName))
		if err != nil {
			return fmt.Errorf("lookup server service account: %w", err)
		}
		uid, err := strconv.Atoi(serviceAccount.Uid)
		if err != nil {
			return fmt.Errorf("parse server service account UID: %w", err)
		}
		gid, err := strconv.Atoi(serviceAccount.Gid)
		if err != nil {
			return fmt.Errorf("parse server service account GID: %w", err)
		}
		if err := os.Chown(filepath.Join(paths.ConfigDir(), "setup_token.txt"), uid, gid); err != nil {
			return fmt.Errorf("set setup-token hash ownership: %w", err)
		}
	}
	return writePendingSetupToken(os.Stdout, token)
}

func writePendingSetupToken(stdout io.Writer, token string) error {
	return writeCommandOutput(stdout, fmt.Sprintf("Setup token (shown once): %s\n", token), "write setup token to standard output")
}

func runBackup(filename string) error {
	flags, err := parseMaintenanceFlags()
	if err != nil {
		return err
	}
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load configuration for backup: %w", err)
	}
	if complianceModeEnabled(paths.ConfigFile()) && flags.password == "" {
		return errors.New("backup blocked: compliance mode requires encryption; set a password and pass --password")
	}
	if backupEncryptionEnabled(paths.ConfigFile()) && flags.password == "" {
		flags.password, err = readBackupPassword("Enter backup password: ")
		if err != nil {
			return err
		}
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		return fmt.Errorf("open database for keypair backup: %w", err)
	}
	defer func() { _ = db.Close() }()
	keyManager, err := newCLIKeyManager(context.Background(), db)
	if err != nil {
		return fmt.Errorf("initialize key manager for backup: %w", err)
	}
	auditService, err := newPGPAuditService(appConfig, db)
	if err != nil {
		return fmt.Errorf("initialize audit service for backup: %w", err)
	}
	defer func() { _ = auditService.Close() }()
	volumeBytes, err := backup.VolumeBytes(paths.BackupDir())
	if err != nil {
		return fmt.Errorf("determine backup filesystem capacity: %w", err)
	}
	retention := appConfig.Server.Backup.Retention
	backupOptions := backup.Options{
		ConfigDir: paths.ConfigDir(), DataDir: paths.DataDir(), DatabaseDir: paths.DatabaseDir(),
		BackupDir: paths.BackupDir(), AppVersion: config.Version(), Driver: appConfig.Database.Type,
		Filename: filename, Password: flags.password, IncludeSSL: flags.includeSSL, IncludeData: flags.includeData,
		MaxBackups: retention.MaxBackups, KeepWeekly: retention.KeepWeekly,
		KeepMonthly: retention.KeepMonthly, KeepYearly: retention.KeepYearly,
		MaxTotalSize: retention.MaxTotalSize, BackupVolumeBytes: volumeBytes,
		SecurityKeyManager: keyManager, KeyserverHosts: appConfig.Server.Security.Keyservers,
		AppSecretsProvider: db.ExportAppSecretsJSON,
		Audit: func(ctx context.Context, action, details string, success bool) error {
			severity := "info"
			if !success {
				severity = "error"
			}
			return auditService.Log(ctx, &audit.AuditEvent{
				Timestamp: time.Now().UTC(), ActorType: "system", ActorID: "cli", Action: action,
				Category: "backup", Severity: severity, Resource: "backup",
				Details: details, Success: success,
			})
		},
	}
	if db.SQLiteStoresAvailable() {
		backupOptions.SQLiteSnapshot = db.SnapshotSQLite
	}
	archive, err := backup.Create(backupOptions)
	if err != nil {
		return err
	}
	info, err := os.Stat(archive)
	if err != nil {
		return fmt.Errorf("stat verified backup: %w", err)
	}
	if err := auditService.Log(context.Background(), &audit.AuditEvent{
		Timestamp: time.Now().UTC(), ActorType: "system", ActorID: "cli", Action: "backup.created",
		Category: "backup", Severity: "info", Resource: "backup",
		Details: fmt.Sprintf("filename=%q size=%d encrypted=%t verified=true created_by=cli", filepath.Base(archive), info.Size(), flags.password != ""),
		Success: true,
	}); err != nil {
		return fmt.Errorf("record created backup audit: %w", err)
	}
	return writeBackupSummary(os.Stdout, archive, info.Size())
}

func writeBackupSummary(stdout io.Writer, archive string, size int64) error {
	return writeCommandOutput(stdout, fmt.Sprintf("Backup created and verified: %s (%d bytes)\n", archive, size), "write backup summary")
}

func runRestore(filename string) error {
	return runRestoreWithConfirmation(filename, confirmRestore)
}

func runRestoreWithConfirmation(filename string, confirm func() error) error {
	flags, err := parseMaintenanceFlags()
	if err != nil {
		return err
	}
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load restore configuration: %w", err)
	}
	if flags.password == "" {
		flags.password = config.Environment(backupPasswordEnvironmentName())
	}
	if filename == "" {
		filename, err = backup.NewestFull(paths.BackupDir())
		if err != nil {
			return fmt.Errorf("select newest full backup: %w", err)
		}
		if filename == "" {
			return errors.New("no full backup archives found")
		}
	} else if !filepath.IsAbs(filename) {
		filename = filepath.Join(paths.BackupDir(), filename)
	}
	archiveData, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("read backup: %w", err)
	}
	encrypted := bytes.HasPrefix(archiveData, []byte("BKUP1"))
	if encrypted && flags.password == "" {
		flags.password, err = readBackupPassword("Enter backup password: ")
		if err != nil {
			return err
		}
	}
	warnings, _, err := backup.VerifyWithOptionsAndWarnings(filename, flags.password, backup.Options{
		ConfigDir: paths.ConfigDir(), DatabaseDir: paths.DatabaseDir(), AppVersion: config.Version(),
		SecurityKeyManagerFactory: func(appSecrets []backup.AppSecretRecord) (*securitykey.Manager, error) {
			for _, secret := range appSecrets {
				if secret.Name == "installation_secret" {
					return securitykey.NewManagerFromEncodedSecret(paths.ConfigDir(), secret.Value)
				}
			}
			return nil, errors.New("backup application secrets are missing installation_secret")
		},
	})
	if err != nil {
		return fmt.Errorf("backup integrity check failed: %w", err)
	}
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "WARNING: %s\n", warning)
	}
	var scheduledPassword string
	if encrypted {
		scheduledPassword = config.Environment(backupPasswordNewEnvironmentName())
		if scheduledPassword == "" {
			scheduledPassword, err = readConfirmedBackupPassword()
			if err != nil {
				return err
			}
		}
	}
	if err := confirm(); err != nil {
		return err
	}
	if err := authorizeRestore(); err != nil {
		return err
	}
	adminsBeforeRestore, err := currentAdminCount()
	if err != nil {
		return fmt.Errorf("count administrators before restore: %w", err)
	}
	if err := backup.Restore(filename, flags.password, backup.Options{
		ConfigDir: paths.ConfigDir(), DataDir: paths.DataDir(), DatabaseDir: paths.DatabaseDir(),
		AppVersion: config.Version(),
		RestoreLimits: backup.RestoreLimits{
			MaxArchiveSize: appConfig.Server.Restore.MaxArchiveSize, MaxExpandedSize: appConfig.Server.Restore.MaxExpandedSize,
			MaxFiles: appConfig.Server.Restore.MaxFiles, MaxPathLength: appConfig.Server.Restore.MaxPathLength,
		},
		SecurityKeyManagerFactory: func(appSecrets []backup.AppSecretRecord) (*securitykey.Manager, error) {
			for _, secret := range appSecrets {
				if secret.Name == "installation_secret" {
					return securitykey.NewManagerFromEncodedSecret(paths.ConfigDir(), secret.Value)
				}
			}
			return nil, errors.New("backup application secrets are missing installation_secret")
		},
		AppSecretsRestorer: func(ctx context.Context, data []byte) error {
			var records []database.AppSecretBackupRecord
			if err := json.Unmarshal(data, &records); err != nil {
				return err
			}
			db, err := database.New(ctx, appConfig.Database)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			_, err = db.ImportAppSecretsIfEmpty(ctx, records)
			return err
		},
		KeyserverHosts:      appConfig.Server.Security.Keyservers,
		PrepareRestoreFiles: prepareRestoredBackupPassword(scheduledPassword, encrypted),
	}); err != nil {
		return err
	}
	adminsAfterRestore, err := currentAdminCount()
	if err != nil {
		return fmt.Errorf("count restored administrators: %w", err)
	}
	if adminsBeforeRestore == 0 && adminsAfterRestore > 0 {
		setupToken, err := admin.NewSetupTokenStore(paths.ConfigDir()).RotateForRecovery("restore")
		if err != nil {
			return fmt.Errorf("mark restored primary administrator for verification: %w", err)
		}
		if runtime.GOOS != "windows" && isElevated() {
			serviceAccount, err := user.Lookup(strings.ToLower(paths.InternalName))
			if err != nil {
				return fmt.Errorf("lookup server service account for restore token: %w", err)
			}
			uid, err := strconv.Atoi(serviceAccount.Uid)
			if err != nil {
				return fmt.Errorf("parse server service account UID: %w", err)
			}
			gid, err := strconv.Atoi(serviceAccount.Gid)
			if err != nil {
				return fmt.Errorf("parse server service account GID: %w", err)
			}
			if err := os.Chown(filepath.Join(paths.ConfigDir(), "setup_token.txt"), uid, gid); err != nil {
				return fmt.Errorf("set restore-token ownership: %w", err)
			}
		}
		if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
			fmt.Printf("Restore verification token (shown once): %s\n", setupToken)
		}
	}
	if err := RecordBackupRestore(filepath.Base(filename), 0, "system"); err != nil {
		log.Printf("WARN: backup restored but audit event could not be recorded: %v", err)
	}
	fmt.Printf("Backup restored: %s\n", filename)
	return nil
}

func backupPasswordEnvironmentName() string {
	return strings.ToUpper(paths.ProjectName) + "_BACKUP_PASSWORD"
}

func backupPasswordNewEnvironmentName() string {
	return strings.ToUpper(paths.ProjectName) + "_BACKUP_PASSWORD_NEW"
}

func prepareRestoredBackupPassword(password string, encrypted bool) func(map[string][]byte) error {
	if !encrypted {
		return nil
	}
	return func(files map[string][]byte) error {
		secrets, err := config.PrepareBackupRestoreSecrets(files["secrets.yml"], password)
		if err != nil {
			return err
		}
		files["secrets.yml"] = secrets
		return nil
	}
}

func readConfirmedBackupPassword() (string, error) {
	password, err := readBackupPassword("Enter new scheduled backup password: ")
	if err != nil {
		return "", err
	}
	confirmation, err := readBackupPassword("Confirm new scheduled backup password: ")
	if err != nil {
		return "", err
	}
	if password != confirmation {
		return "", errors.New("scheduled backup passwords do not match")
	}
	return password, nil
}

func confirmRestore() error {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("restore confirmation requires an interactive terminal")
	}
	fmt.Fprint(os.Stderr, "Type RESTORE to confirm: ")
	confirmation, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return fmt.Errorf("read restore confirmation: %w", err)
	}
	return validateRestoreConfirmation(confirmation)
}

func validateRestoreConfirmation(confirmation string) error {
	if strings.TrimSpace(confirmation) != "RESTORE" {
		return errors.New("restore cancelled")
	}
	return nil
}

// RecordBackupRestore writes the required restore audit event into the
// database that was restored from the archive.
func RecordBackupRestore(filename string, actorID int64, actorName string) error {
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load restored configuration for audit: %w", err)
	}
	if !appConfig.Server.Logs.Audit.Enabled {
		return nil
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		return fmt.Errorf("open restored database for audit: %w", err)
	}
	defer func() { _ = db.Close() }()
	service := audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: true})
	if err := service.LogAction(context.Background(), actorID, actorName, "backup.restored", "backup", 0, "filename="+filepath.Base(filename), true, nil); err != nil {
		return fmt.Errorf("write restored backup audit event: %w", err)
	}
	return nil
}

func parseMaintenanceFlags() (maintenanceFlags, error) {
	var flags maintenanceFlags
	args := os.Args
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--include-ssl":
			flags.includeSSL = true
		case arg == "--include-data":
			flags.includeData = true
		case arg == "--password":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return flags, errors.New("--password requires a value")
			}
			i++
			flags.password = args[i]
		case strings.HasPrefix(arg, "--password="):
			flags.password = strings.TrimPrefix(arg, "--password=")
		}
	}
	return flags, nil
}

func readBackupPassword(prompt string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("encrypted backup requires --password when stdin is not a terminal")
	}
	fmt.Fprint(os.Stderr, prompt)
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read backup password: %w", err)
	}
	return string(password), nil
}

func authorizeRestore() error {
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load configuration before restore authorization: %w", err)
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		return fmt.Errorf("open current database before restore authorization: %w", err)
	}
	service := admin.NewService(db, users.NewService(db), admin.NewSetupTokenStore(paths.ConfigDir()))
	adminCount, countErr := service.Count(ctx)
	_ = db.Close()
	if countErr != nil {
		return fmt.Errorf("count server administrators before restore: %w", countErr)
	}
	if adminCount == 0 {
		return nil
	}
	if isElevated() {
		return nil
	}
	if isServiceIdentity() {
		return authenticateMaintenanceAdmin()
	}
	return errors.New("restore requires administrator authorization; run as root or as the service identity with administrator credentials")
}

func currentAdminCount() (int, error) {
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return 0, fmt.Errorf("load configuration to count administrators: %w", err)
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		return 0, fmt.Errorf("open database to count administrators: %w", err)
	}
	defer func() { _ = db.Close() }()
	count, err := admin.NewService(db, users.NewService(db), admin.NewSetupTokenStore(paths.ConfigDir())).Count(context.Background())
	if err != nil {
		return 0, err
	}
	return count, nil
}

func verifyBackups(args []string) error {
	return verifyBackupsTo(args, os.Stdout, os.Stderr)
}

func verifyBackupsTo(args []string, stdout, stderr io.Writer) error {
	if len(args) > 2 || len(args) == 2 && strings.HasPrefix(args[1], "--") {
		return errors.New("usage: backup test [file]; backup test does not accept flags")
	}
	for _, arg := range os.Args {
		if arg == "--password" || strings.HasPrefix(arg, "--password=") {
			return errors.New("backup test does not accept a password flag; use the backup password environment variable or an interactive prompt")
		}
	}
	named := ""
	if len(args) == 2 {
		named = args[1]
	}
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load configuration for backup verification: %w", err)
	}
	files, err := backup.SelectVerificationSet(paths.BackupDir(), named)
	if err != nil {
		return err
	}
	password := config.Environment(backupPasswordEnvironmentName())
	encrypted := false
	for _, filename := range files {
		if strings.HasSuffix(filename, ".tar.gz.enc") {
			encrypted = true
			break
		}
	}
	if encrypted && password == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("encrypted backup requires the backup password environment variable when stdin is not a terminal")
		}
		password, err = readBackupPassword("Enter backup password: ")
		if err != nil {
			return err
		}
	}
	results, verificationErr := backup.VerifySet(paths.BackupDir(), named, password, backup.Options{
		ConfigDir: paths.ConfigDir(), DatabaseDir: paths.DatabaseDir(), AppVersion: config.Version(),
		SecurityKeyManagerFactory: func(appSecrets []backup.AppSecretRecord) (*securitykey.Manager, error) {
			for _, secret := range appSecrets {
				if secret.Name == "installation_secret" {
					return securitykey.NewManagerFromEncodedSecret(paths.ConfigDir(), secret.Value)
				}
			}
			return nil, errors.New("backup application secrets are missing installation_secret")
		},
	})
	if err := recordBackupVerificationFailures(appConfig, results); err != nil {
		return fmt.Errorf("record backup verification audit: %w", err)
	}
	for _, result := range results {
		for _, warning := range result.Warnings {
			if err := writeCommandDiagnostic(stderr, fmt.Sprintf("WARNING: %s\n", warning), "write backup verification warning"); err != nil {
				return err
			}
		}
		if result.Verified {
			if err := writeCommandOutput(stdout, fmt.Sprintf("Verified: %s\n", result.Filename), "write backup verification result"); err != nil {
				return err
			}
		} else {
			if err := writeCommandDiagnostic(stderr, fmt.Sprintf("Failed: %s: %s\n", result.Filename, result.Reason), "write backup verification failure"); err != nil {
				return err
			}
		}
	}
	if verificationErr != nil {
		return verificationErr
	}
	return writeCommandOutput(stdout, fmt.Sprintf("Verified %d backup archive(s)\n", len(results)), "write backup verification summary")
}

func recordBackupVerificationFailures(appConfig *config.ServerConfig, results []backup.VerificationResult) error {
	if appConfig == nil || !appConfig.Server.Logs.Audit.Enabled {
		return nil
	}
	var failures []backup.VerificationResult
	for _, result := range results {
		if !result.Verified {
			failures = append(failures, result)
		}
	}
	if len(failures) == 0 {
		return nil
	}
	db, err := database.New(context.Background(), appConfig.Database)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { _ = db.Close() }()
	service, err := newPGPAuditService(appConfig, db)
	if err != nil {
		return fmt.Errorf("initialize audit service: %w", err)
	}
	for _, result := range failures {
		if err := service.Log(context.Background(), &audit.AuditEvent{
			Timestamp: time.Now().UTC(), ActorType: "system", ActorID: "cli",
			Action: "backup.verification_failed", Category: "backup", Severity: "error", Resource: "backup",
			Details: fmt.Sprintf("filename=%q check=%q", filepath.Base(result.Filename), result.Reason), Success: false,
		}); err != nil {
			return err
		}
	}
	return nil
}

func complianceModeEnabled(filename string) bool {
	var document map[string]any
	data, err := os.ReadFile(filename)
	if err != nil || yaml.Unmarshal(data, &document) != nil {
		return false
	}
	server, _ := document["server"].(map[string]any)
	compliance, _ := server["compliance"].(map[string]any)
	for _, value := range compliance {
		if enabled, ok := value.(bool); ok && enabled {
			return true
		}
	}
	return false
}

func backupEncryptionEnabled(filename string) bool {
	var document map[string]any
	data, err := os.ReadFile(filename)
	if err != nil || yaml.Unmarshal(data, &document) != nil {
		return false
	}
	server, _ := document["server"].(map[string]any)
	backupConfig, _ := server["backup"].(map[string]any)
	encryption, _ := backupConfig["encryption"].(map[string]any)
	enabled, _ := encryption["enabled"].(bool)
	return enabled
}

// showMaintenanceHelp prints the --maintenance subcommand reference.
func showMaintenanceHelp() {
	fmt.Print(`Maintenance:
  backup [FILE]               Create and verify a backup archive
  restore [FILE]              Verify and restore an archive; defaults to the newest full backup
  update                      Apply pending maintenance updates
  mode {production|development|debug}
                              Change the persisted application mode
  setup                       Run first-time setup
  pgp export private          Export the encrypted-at-rest private key
  pgp import FILE             Import an ASCII-armored private key
  pgp delete                  Delete the PGP keypair
                              Each action requires --confirm, --reason, and root or server.token authorization
                              Use --token-file PATH (mode 0600 and caller-owned), or --token-file - for non-TTY stdin
                              export requires --output FILE; import accepts --override-identity after review
  secret rotate NAME          Rotate installation_secret or encryption_key
                              Requires root or server.token, exact typed confirmation, and --reason
  security export TRACKING_ID Export an encrypted security report
                              Requires root or server.token; output defaults to TRACKING_ID.asc (mode 0600)
                              Use --output FILE or --output -; use --token-file PATH for non-interactive authorization

Backup options:
  --password VALUE            Encrypt or decrypt a backup archive
  --include-ssl               Include the full SSL directory
  --include-data              Include application data files

Verify the default restore set or one named archive:
  --maintenance backup test [FILE]
                              Tests the default restore set; encrypted archives use the backup password environment variable or one prompt
`)
	fmt.Println("Exit codes: 0 success, 1 general error, 2 usage.")
}
