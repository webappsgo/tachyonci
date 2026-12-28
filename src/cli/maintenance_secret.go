package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	credentials "github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/infrastructure"
	"github.com/webappsgo/tachyonci/src/notification"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/privacy"
	"github.com/webappsgo/tachyonci/src/secretrotation"
	"github.com/webappsgo/tachyonci/src/securityreport"
	users "github.com/webappsgo/tachyonci/src/user"
	"golang.org/x/term"
)

func runMaintenanceSecret(args []string) error {
	if len(args) < 2 || args[0] != "rotate" {
		return NewUsageError(errors.New("usage: --maintenance secret rotate {installation_secret|encryption_key}"))
	}
	name := args[1]
	if name != "installation_secret" && name != "encryption_key" {
		return NewUsageError(fmt.Errorf("unsupported secret rotation: %s", name))
	}
	options, err := parsePGPMaintenanceOptions(args[2:])
	if err != nil {
		return NewUsageError(err)
	}
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load configuration for secret rotation: %w", err)
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		return fmt.Errorf("open database for secret rotation: %w", err)
	}
	defer func() { _ = db.Close() }()
	auditService, err := newPGPAuditService(appConfig, db)
	if err != nil {
		return fmt.Errorf("initialize audit service for secret rotation: %w", err)
	}
	if !appConfig.Server.Logs.Audit.Enabled {
		return errors.New("secret rotation requires enabled security audit logging")
	}
	actor, err := authorizePGPCLI(appConfig, options.tokenFile)
	if err != nil {
		_ = logCLIRotationAttempt(ctx, auditService, name, "cli:unauthorized", options.reason, false, err)
		return err
	}
	reason := strings.TrimSpace(options.reason)
	if len([]rune(reason)) < 10 || len([]rune(reason)) > 500 {
		return logCLIRotationAttempt(ctx, auditService, name, actor.id, reason, false, NewUsageError(errors.New("--reason must contain 10 to 500 characters")))
	}
	if err := confirmSecretRotation(name, options.confirm); err != nil {
		return logCLIRotationAttempt(ctx, auditService, name, actor.id, reason, false, err)
	}
	if err := checkCLIRotationHealth(ctx, db, appConfig); err != nil {
		return logCLIRotationAttempt(ctx, auditService, name, actor.id, reason, false, err)
	}
	allowed, err := db.ConsumeActorRateLimit(ctx, actor.id, "secret_rotation", 5, time.Now().UTC())
	if err != nil || !allowed {
		if err == nil {
			err = errors.New("secret rotation rate limit exceeded")
		}
		return logCLIRotationAttempt(ctx, auditService, name, actor.id, reason, false, err)
	}
	service, err := newCLIRotationService(appConfig, db, auditService)
	if err != nil {
		return logCLIRotationAttempt(ctx, auditService, name, actor.id, reason, false, err)
	}
	if err := service.RecoverInstallationSecretRotation(ctx); err != nil {
		return logCLIRotationAttempt(ctx, auditService, name, actor.id, reason, false, err)
	}
	if err := service.RecoverEncryptionKeyRotation(ctx); err != nil {
		return logCLIRotationAttempt(ctx, auditService, name, actor.id, reason, false, err)
	}
	if name == "installation_secret" {
		err = service.RotateInstallationSecret(ctx, actor.id, "local", reason)
	} else {
		err = service.RotateEncryptionKey(ctx, actor.id, "local", reason)
	}
	if err != nil {
		_ = logCLIRotationAttempt(ctx, auditService, name, actor.id, reason, false, err)
		return fmt.Errorf("rotate %s: %w", name, err)
	}
	fmt.Printf("Rotated %s successfully.\n", name)
	return nil
}

func confirmSecretRotation(name, supplied string) error {
	if supplied == name {
		return nil
	}
	if supplied != "" {
		return NewUsageError(fmt.Errorf("confirmation must exactly match %q", name))
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return NewUsageError(fmt.Errorf("non-interactive rotation requires --confirm %s", name))
	}
	fmt.Fprintf(os.Stderr, "Type %s to confirm: ", name)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return fmt.Errorf("read secret rotation confirmation: %w", err)
	}
	if strings.TrimSpace(line) != name {
		return errors.New("secret rotation cancelled")
	}
	return nil
}

func newCLIRotationService(appConfig *config.ServerConfig, db *database.Database, auditService *audit.Service) (*secretrotation.Service, error) {
	if appConfig == nil || db == nil || auditService == nil {
		return nil, errors.New("secret rotation dependencies are unavailable")
	}
	reports, err := securityreport.NewService(securityreport.NewSQLRepositoryWithDatabase(db), appConfig.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("initialize security report encryption for rotation: %w", err)
	}
	userTOTP, err := users.NewTOTPService(db, appConfig.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("initialize user TOTP encryption for rotation: %w", err)
	}
	credentialService := credentials.NewService(credentials.NewRepositoryWithDatabase(db), appConfig.EncryptionKey)
	infrastructureService := infrastructure.NewService(db, appConfig.EncryptionKey, db.Dialect())
	adminService := admin.NewService(db, users.NewService(db), admin.NewSetupTokenStore(paths.ConfigDir()))
	var service *secretrotation.Service
	service = &secretrotation.Service{
		DB:                db,
		ConfigDir:         paths.ConfigDir(),
		EncryptionKey:     appConfig.EncryptionKey,
		EncryptionVersion: appConfig.EncryptionKeyVersion,
		ClusterEnabled:    appConfig.Cluster.Enabled,
		NodeID:            appConfig.Cluster.NodeID,
		CheckHealthy:      func(ctx context.Context) error { return checkCLIRotationHealth(ctx, db, appConfig) },
		Audit: func(ctx context.Context, action string, fields map[string]any) error {
			actor, _ := fields["actor"].(string)
			source, _ := fields["source"].(string)
			reason, _ := fields["reason"].(string)
			details := "source=" + sanitizeRotationAuditText(source) + " reason=" + sanitizeRotationAuditText(reason)
			return auditService.LogAction(ctx, 0, actor, action, "app_secrets", 0, details, true, nil)
		},
		ApplyEncryptionKey: func(key string, version int) error {
			appConfig.EncryptionKey = key
			appConfig.EncryptionKeyVersion = version
			if err := credentialService.SetEncryptionKeys(key, service.EncryptionKey); err != nil {
				return err
			}
			if err := infrastructureService.SetEncryptionKeys(key, service.EncryptionKey); err != nil {
				return err
			}
			if err := adminService.SetEncryptionKeys(key, service.EncryptionKey); err != nil {
				return err
			}
			if err := userTOTP.SetEncryptionKeys(key, service.EncryptionKey); err != nil {
				return err
			}
			return reports.SetEncryptionKeys(key, service.EncryptionKey)
		},
		ReencryptDependents: func(ctx context.Context, oldKey, newKey string) error {
			if err := db.ReencryptPrivacyCleanupReferences(ctx, oldKey, newKey); err != nil {
				return err
			}
			if err := privacy.ReencryptExportFiles(ctx, db, filepath.Join(paths.DataDir(), "exports"), oldKey, newKey); err != nil {
				return err
			}
			if err := credentialService.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
				return err
			}
			if err := infrastructureService.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
				return err
			}
			if err := notification.NewDatabaseSQLRepository(db, oldKey).ReencryptAtRest(ctx, oldKey, newKey); err != nil {
				return err
			}
			if err := userTOTP.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
				return err
			}
			if err := adminService.ReencryptTOTPAtRest(ctx, oldKey, newKey); err != nil {
				return err
			}
			return reports.ReencryptAtRest(ctx, oldKey, newKey)
		},
	}
	return service, nil
}

func checkCLIRotationHealth(ctx context.Context, db *database.Database, appConfig *config.ServerConfig) error {
	if err := db.Ping(ctx); err != nil {
		return fmt.Errorf("secret rotation requires a reachable primary database: %w", err)
	}
	if appConfig == nil || !appConfig.Cluster.Enabled {
		return nil
	}
	if db.Dialect() == "sqlite" {
		return errors.New("secret rotation is unavailable in cluster mode without the shared remote database")
	}
	var degradedNode string
	err := db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(`SELECT id, status FROM nodes`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, status string
			if err := rows.Scan(&id, &status); err != nil {
				_ = rows.Close()
				return err
			}
			if status == "degraded" && degradedNode == "" {
				degradedNode = id
			}
		}
		rowsErr := rows.Err()
		if closeErr := rows.Close(); rowsErr == nil {
			rowsErr = closeErr
		}
		return rowsErr
	})
	if err != nil {
		return fmt.Errorf("read cluster node health before secret rotation: %w", err)
	}
	if degradedNode != "" {
		return fmt.Errorf("secret rotation is unavailable while cluster node %s is degraded", degradedNode)
	}
	return nil
}

func logCLIRotationAttempt(ctx context.Context, service *audit.Service, name, actor, reason string, success bool, operationErr error) error {
	if service == nil {
		return errors.New("security audit service unavailable")
	}
	action := "security." + name + "_rotated"
	details := "source=local reason=" + sanitizeRotationAuditText(reason)
	if operationErr != nil {
		details += " outcome=failed"
	}
	if err := service.LogAction(ctx, 0, actor, action, "app_secrets", 0, details, success, operationErr); err != nil {
		return fmt.Errorf("record secret rotation audit event: %w", err)
	}
	if operationErr != nil {
		return operationErr
	}
	return nil
}

func sanitizeRotationAuditText(value string) string {
	return strings.NewReplacer("\n", " ", "\r", " ", "\x00", " ").Replace(strings.TrimSpace(value))
}
