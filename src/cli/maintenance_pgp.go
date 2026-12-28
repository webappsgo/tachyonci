package cli

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/securitykey"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
	"golang.org/x/term"
	"os/user"
)

type pgpMaintenanceOptions struct {
	confirm          string
	reason           string
	tokenFile        string
	output           string
	input            string
	overrideIdentity bool
}

type pgpCLIActor struct{ id string }

func maintenanceCommandArgs(first string) []string {
	args := []string{first}
	for index, arg := range os.Args {
		if arg == "--maintenance" && index+2 < len(os.Args) {
			return append(args, os.Args[index+3:]...)
		}
	}
	return args
}

func validatePGPActionInputs(options pgpMaintenanceOptions, confirmation string) error {
	if options.confirm != confirmation {
		return fmt.Errorf("confirmation must exactly match %q", confirmation)
	}
	reasonLength := len([]rune(strings.TrimSpace(options.reason)))
	if reasonLength < 10 || reasonLength > 500 {
		return errors.New("--reason must contain 10 to 500 characters")
	}
	return nil
}

func newCLIKeyManager(ctx context.Context, db *database.Database) (*securitykey.Manager, error) {
	if db == nil {
		return nil, errors.New("application-secret database is unavailable")
	}
	secret, _, err := db.GetOrCreateAppSecret(ctx, "installation_secret", 32)
	if err != nil {
		return nil, err
	}
	return securitykey.NewManager(paths.ConfigDir(), secret)
}

func runMaintenancePGP(parts []string) error {
	if len(parts) < 1 {
		return NewUsageError(errors.New("usage: --maintenance pgp {export private|import FILE|delete}"))
	}
	action := parts[0]
	if action != "export" && action != "import" && action != "delete" {
		return NewUsageError(fmt.Errorf("unknown PGP maintenance action: %s", action))
	}
	if action == "export" && (len(parts) < 2 || parts[1] != "private") {
		return NewUsageError(errors.New("usage: --maintenance pgp export private"))
	}
	optionStart := 1
	if action == "export" || action == "import" {
		optionStart = 2
	}
	if len(parts) < optionStart {
		return NewUsageError(errors.New("incomplete PGP maintenance command"))
	}
	options, err := parsePGPMaintenanceOptions(parts[optionStart:])
	if err != nil {
		return NewUsageError(err)
	}
	if action == "export" && options.output == "" {
		return NewUsageError(errors.New("pgp export private requires --output FILE"))
	}
	if action == "import" {
		if len(parts) < 2 {
			return NewUsageError(errors.New("pgp import requires a file"))
		}
		options.input = parts[1]
	}
	phrases := map[string]string{"export": "EXPORT PGP KEY", "import": "IMPORT PGP KEY", "delete": "DELETE PGP KEY"}
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load configuration for PGP maintenance: %w", err)
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		return fmt.Errorf("open PGP maintenance database: %w", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureSecurityPGPKeyMetadata(ctx); err != nil {
		return fmt.Errorf("initialize PGP key metadata: %w", err)
	}
	auditService, err := newPGPAuditService(appConfig, db)
	if err != nil {
		return fmt.Errorf("initialize audit service for PGP maintenance: %w", err)
	}
	actor, err := authorizePGPCLI(appConfig, options.tokenFile)
	if err != nil {
		unknown := pgpCLIActor{id: "cli:unauthorized"}
		_ = recordPGPAction(ctx, auditService, unknown, action, options.reason, false, err)
		return err
	}
	if action == "delete" {
		fmt.Fprintln(os.Stderr, "Warning: stored and in-flight PGP-encrypted reports will become undecryptable.")
	}
	if err := validatePGPActionInputs(options, phrases[action]); err != nil {
		return recordPGPAction(ctx, auditService, actor, action, options.reason, false, NewUsageError(err))
	}
	secrets, _, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		return recordPGPAction(ctx, auditService, actor, action, options.reason, false, err)
	}
	manager, err := securitykey.NewManager(paths.ConfigDir(), secrets["installation_secret"])
	if err != nil {
		return recordPGPAction(ctx, auditService, actor, action, options.reason, false, err)
	}
	allowed, err := allowPGPAction(ctx, db, actor, action, time.Now().UTC())
	if err != nil || !allowed {
		if err == nil {
			err = errors.New("PGP sensitive-operation rate limit exceeded")
		}
		return recordPGPAction(ctx, auditService, actor, action, options.reason, false, err)
	}
	switch action {
	case "export":
		privateKey, err := manager.DecryptPrivateKey()
		if err == nil {
			err = writeSensitiveFile(options.output, privateKey)
		}
		if auditErr := recordPGPAction(ctx, auditService, actor, action, options.reason, err == nil, err); auditErr != nil {
			return auditErr
		}
		return err
	case "import":
		return importPGPPrivateKey(ctx, db, auditService, manager, appConfig, actor, options)
	case "delete":
		err := db.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE security_pgp_key_metadata SET revoked = TRUE WHERE id = 1`); err != nil {
				return err
			}
			if appConfig.Cluster.Enabled && db.Dialect() != "sqlite" {
				return db.SetAppSecretValuesTx(ctx, tx, map[string]string{"pgp_priv_enc": "", "pgp_pub": ""})
			}
			return nil
		})
		if err == nil {
			err = manager.Delete()
		}
		if auditErr := recordPGPAction(ctx, auditService, actor, action, options.reason, err == nil, err); auditErr != nil {
			return auditErr
		}
		if err != nil {
			return fmt.Errorf("mark PGP key metadata revoked: %w", err)
		}
		return nil
	}
	return nil
}

func newPGPAuditService(appConfig *config.ServerConfig, db *database.Database) (*audit.Service, error) {
	var ledger *audit.FileLedger
	if appConfig.Server.Logs.Audit.Enabled {
		var err error
		ledger, err = audit.NewFileLedgerWithPolicy(paths.LogDir(), appConfig.Server.Logs.Audit.Rotate, appConfig.Server.Logs.Audit.Keep, appConfig.Server.Logs.Audit.Compress)
		if err != nil {
			return nil, err
		}
	}
	return audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: appConfig.Server.Logs.Audit.Enabled, Ledger: ledger}), nil
}

func parsePGPMaintenanceOptions(args []string) (pgpMaintenanceOptions, error) {
	var options pgpMaintenanceOptions
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--override-identity" {
			options.overrideIdentity = true
			continue
		}
		if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
			return options, fmt.Errorf("%s requires a value", arg)
		}
		i++
		switch arg {
		case "--confirm":
			options.confirm = args[i]
		case "--reason":
			options.reason = args[i]
		case "--token-file":
			options.tokenFile = args[i]
		case "--output":
			options.output = args[i]
		default:
			return options, fmt.Errorf("unknown PGP maintenance option: %s", arg)
		}
	}
	return options, nil
}

func authorizePGPCLI(appConfig *config.ServerConfig, tokenFile string) (pgpCLIActor, error) {
	if isElevated() {
		return pgpCLIActor{id: "cli:root"}, nil
	}
	var token []byte
	switch tokenFile {
	case "":
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return pgpCLIActor{}, errors.New("non-interactive maintenance requires --token-file - or a protected token file")
		}
		fmt.Fprint(os.Stderr, "Server token: ")
		var err error
		token, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return pgpCLIActor{}, fmt.Errorf("read server token: %w", err)
		}
	case "-":
		if term.IsTerminal(int(os.Stdin.Fd())) {
			return pgpCLIActor{}, errors.New("--token-file - requires non-terminal standard input")
		}
		var err error
		token, err = io.ReadAll(io.LimitReader(os.Stdin, 4097))
		if err != nil || len(token) > 4096 {
			return pgpCLIActor{}, errors.New("could not read server token from standard input")
		}
	default:
		info, err := os.Stat(tokenFile)
		if err != nil {
			return pgpCLIActor{}, fmt.Errorf("stat token file: %w", err)
		}
		if info.Mode().Perm() != 0o600 {
			return pgpCLIActor{}, errors.New("token file must have mode 0600")
		}
		if err := validateTokenFileOwner(info); err != nil {
			return pgpCLIActor{}, err
		}
		token, err = os.ReadFile(tokenFile)
		if err != nil {
			return pgpCLIActor{}, fmt.Errorf("read token file: %w", err)
		}
	}
	value := strings.TrimSpace(string(token))
	digest := sha256.Sum256([]byte(value))
	if len(value) != 36 || subtle.ConstantTimeCompare(digest[:], appConfig.OperatorTokenHash[:]) != 1 {
		return pgpCLIActor{}, errors.New("server token authorization failed")
	}
	return pgpCLIActor{id: "cli:server.token"}, nil
}

func validateTokenFileOwner(info os.FileInfo) error {
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("identify token-file owner: %w", err)
	}
	owner := reflect.ValueOf(info.Sys())
	if !owner.IsValid() {
		return errors.New("cannot verify token-file ownership")
	}
	if owner.Kind() == reflect.Pointer {
		owner = owner.Elem()
	}
	field := owner.FieldByName("Uid")
	if !field.IsValid() {
		return errors.New("cannot verify token-file ownership on this platform")
	}
	var uid string
	switch field.Kind() {
	case reflect.String:
		uid = field.String()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		uid = strconv.FormatUint(field.Uint(), 10)
	default:
		return errors.New("cannot verify token-file ownership")
	}
	if uid != current.Uid {
		return errors.New("token file must be owned by the caller")
	}
	return nil
}

func allowPGPAction(ctx context.Context, db *database.Database, actor pgpCLIActor, action string, now time.Time) (bool, error) {
	if db == nil {
		return false, errors.New("rate-limit database is unavailable")
	}
	allowed, err := db.ConsumeActorRateLimit(ctx, actor.id, "pgp_sensitive", 5, now)
	if err != nil || !allowed {
		return allowed, err
	}
	if action == "export" {
		return db.ConsumeActorRateLimit(ctx, actor.id, "pgp_private_export", 1, now)
	}
	return true, nil
}

func recordPGPAction(ctx context.Context, service *audit.Service, actor pgpCLIActor, action, reason string, success bool, actionErr error) error {
	names := map[string]string{"export": "security.private_key_exported", "import": "security.keypair_imported", "delete": "security.keypair_deleted"}
	event := &audit.AuditEvent{Timestamp: time.Now().UTC(), Username: actor.id, ActorType: "system", ActorID: actor.id, Action: names[action], Category: "security", Resource: "security_pgp_key_metadata", ResourceID: 1, Details: "source=local reason=" + strings.NewReplacer("\n", " ", "\r", " ", "\x00", " ").Replace(strings.TrimSpace(reason)), IPAddress: "local", Success: success}
	if actionErr != nil {
		event.Error = actionErr.Error()
	}
	if err := service.Log(ctx, event); err != nil {
		return fmt.Errorf("record PGP security audit event: %w", err)
	}
	return actionErr
}

func writeSensitiveFile(filename string, data []byte) error {
	if filepath.Clean(filename) == "." {
		return errors.New("--output must name a file")
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create sensitive output: %w", err)
	}
	written, writeErr := f.Write(data)
	if writeErr != nil || written != len(data) {
		_ = f.Close()
		_ = os.Remove(filename)
		if writeErr == nil {
			writeErr = io.ErrShortWrite
		}
		return fmt.Errorf("write sensitive output: %w", writeErr)
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(filename)
		return fmt.Errorf("sync sensitive output: %w", err)
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(filename)
		return fmt.Errorf("close sensitive output: %w", err)
	}
	return nil
}

func importPGPPrivateKey(ctx context.Context, db *database.Database, service *audit.Service, manager *securitykey.Manager, appConfig *config.ServerConfig, actor pgpCLIActor, options pgpMaintenanceOptions) (resultErr error) {
	file, err := os.Open(options.input)
	if err != nil {
		return recordPGPAction(ctx, service, actor, "import", options.reason, false, fmt.Errorf("open private key: %w", err))
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close private key input: %w", closeErr))
		}
	}()
	privateKey, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil || len(privateKey) > 1<<20 {
		if err == nil {
			err = errors.New("private key exceeds 1 MiB")
		}
		return recordPGPAction(ctx, service, actor, "import", options.reason, false, err)
	}
	expected := fmt.Sprintf("%s Security <%s>", strings.TrimSpace(appConfig.Server.ApplicationName), strings.TrimSpace(appConfig.Server.Contact.Security.Email))
	info, err := manager.StageImportPrivateKey(privateKey, expected, options.overrideIdentity)
	if err != nil {
		var mismatch *securitykey.IdentityMismatchError
		if errors.As(err, &mismatch) {
			err = NewUsageError(fmt.Errorf("private key identity mismatch: expected %q, found %q; retry with --override-identity", mismatch.Expected, mismatch.Found))
		}
		return recordPGPAction(ctx, service, actor, "import", options.reason, false, err)
	}
	oldPrivate, err := manager.DecryptPrivateKey()
	if errors.Is(err, os.ErrNotExist) {
		oldPrivate = nil
	} else if err != nil {
		_, _ = manager.RecoverStaged("")
		return recordPGPAction(ctx, service, actor, "import", options.reason, false, err)
	}
	newPrivate, err := manager.StagedPrivateKey()
	if err != nil {
		_, _ = manager.RecoverStaged("")
		return recordPGPAction(ctx, service, actor, "import", options.reason, false, err)
	}
	encryptedPrivate, err := manager.StagedEncryptedPrivateKey()
	if err != nil {
		_, _ = manager.RecoverStaged("")
		return recordPGPAction(ctx, service, actor, "import", options.reason, false, err)
	}
	reportService, err := securityreports.NewService(securityreports.NewSQLRepositoryWithDatabase(db), appConfig.EncryptionKey)
	if err != nil {
		_, _ = manager.RecoverStaged("")
		return recordPGPAction(ctx, service, actor, "import", options.reason, false, err)
	}
	if err := reportService.RotateProjectPGPKey(ctx, db, oldPrivate, newPrivate, encryptedPrivate, info.PublicKey, info.Fingerprint, info.CreatedAt, info.ExpiresAt, time.Now().UTC()); err != nil {
		_, _ = manager.RecoverStaged("")
		return recordPGPAction(ctx, service, actor, "import", options.reason, false, err)
	}
	if err = manager.PromoteStaged(); err != nil {
		_, recoverErr := manager.RecoverStaged(info.Fingerprint)
		if recoverErr != nil {
			return recordPGPAction(ctx, service, actor, "import", options.reason, false, errors.Join(err, recoverErr))
		}
	}
	reason := options.reason
	if options.overrideIdentity {
		reason += " identity_override=true expected=" + expected + " found=" + info.Identity
	}
	if auditErr := recordPGPAction(ctx, service, actor, "import", reason, true, nil); auditErr != nil {
		return auditErr
	}
	return nil
}
