package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
	"golang.org/x/term"
)

func runAdminRecovery() error {
	interactiveTTY := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	return runAdminRecoveryWithTTY(interactiveTTY)
}

func runAdminRecoveryWithTTY(interactiveTTY bool) error {
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load configuration for administrator recovery: %w", err)
	}
	if err := PrepareServerRuntime(); err != nil {
		return fmt.Errorf("restore server-owned runtime files after configuration load: %w", err)
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		return fmt.Errorf("open database for administrator recovery: %w", err)
	}
	defer func() { _ = db.Close() }()

	tokenStore := admin.NewSetupTokenStore(paths.ConfigDir())
	service := admin.NewService(db, users.NewService(db), tokenStore)
	count, err := service.Count(ctx)
	if err != nil {
		return fmt.Errorf("count server administrators: %w", err)
	}
	var token string
	if count == 0 {
		if err := tokenStore.Invalidate(); err != nil {
			return fmt.Errorf("replace initial setup token: %w", err)
		}
		token, _, err = tokenStore.Ensure(0)
		if err != nil {
			return fmt.Errorf("generate initial setup token: %w", err)
		}
	} else {
		if !isElevated() {
			return errors.New("administrator recovery requires root or Administrator privileges")
		}
		if !interactiveTTY {
			return errors.New("administrator recovery requires an interactive operator TTY")
		}
		reader := bufio.NewReader(os.Stdin)
		scope, err := selectPrimaryRecoveryScope(reader)
		if err != nil {
			return err
		}
		switch scope {
		case "credentials":
			confirmed, err := confirmPrimaryRecovery(reader)
			if err != nil {
				return err
			}
			if !confirmed {
				return errors.New("administrator credentials recovery was not confirmed")
			}
			token, err = service.BeginPrimaryRecovery(ctx)
			if err != nil {
				return fmt.Errorf("begin primary administrator recovery: %w", err)
			}
		case "mfa":
			confirmed, err := confirmPrimaryMFAReset(reader)
			if err != nil {
				return err
			}
			if !confirmed {
				return errors.New("primary administrator MFA reset was not confirmed")
			}
			if err := service.ResetPrimaryMFA(ctx); err != nil {
				return fmt.Errorf("reset primary administrator MFA: %w", err)
			}
		default:
			return errors.New("administrator recovery scope was not selected")
		}
		if appConfig.Server.Logs.Audit.Enabled {
			auditService := audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: true})
			details := "scope=password_api"
			if scope == "mfa" {
				details = "scope=mfa"
			}
			if err := auditService.LogAction(ctx, 0, "cli:root", "security.admin_recovery", "admin", 0, details, true, nil); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "WARNING: administrator recovery audit event failed: %v\n", err)
			}
		}
		if scope == "mfa" {
			if _, err := fmt.Fprintln(os.Stdout, "Primary administrator MFA methods were reset. Sign in with the existing password and enroll MFA again."); err != nil {
				return fmt.Errorf("write MFA recovery confirmation: %w", err)
			}
			return nil
		}
	}
	if token == "" {
		return errors.New("setup token was not generated; stop the server and retry recovery")
	}
	setupURL := fmt.Sprintf("http://localhost:%d/server/%s/setup", appConfig.Server.Port, appConfig.Server.AdminPath)
	if appConfig.Server.TLSEnabled {
		host := appConfig.Server.Domain
		if host == "" {
			host = "localhost"
		}
		setupURL = fmt.Sprintf("https://%s/server/%s/setup", host, appConfig.Server.AdminPath)
	} else if appConfig.Server.Domain != "" {
		setupURL = fmt.Sprintf("http://%s:%d/server/%s/setup", appConfig.Server.Domain, appConfig.Server.Port, appConfig.Server.AdminPath)
	}
	if interactiveTTY {
		fmt.Printf("Setup token (shown once): %s\nOpen %s to restore administrator access.\n", token, setupURL)
	}
	return nil
}

func confirmPrimaryRecovery(reader *bufio.Reader) (bool, error) {
	if _, err := fmt.Fprint(os.Stdout, "This starts primary administrator credentials recovery and leaves the existing account intact. Type RECOVER PRIMARY ADMIN to continue: "); err != nil {
		return false, fmt.Errorf("write administrator recovery prompt: %w", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read administrator recovery confirmation: %w", err)
	}
	return strings.TrimSpace(line) == "RECOVER PRIMARY ADMIN", nil
}

func selectPrimaryRecoveryScope(reader *bufio.Reader) (string, error) {
	if _, err := fmt.Fprint(os.Stdout, "Select recovery scope (credentials or mfa): "); err != nil {
		return "", fmt.Errorf("write administrator recovery scope prompt: %w", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read administrator recovery scope: %w", err)
	}
	scope := strings.TrimSpace(line)
	if scope != "credentials" && scope != "mfa" {
		return "", errors.New("administrator recovery scope must be credentials or mfa")
	}
	return scope, nil
}

func confirmPrimaryMFAReset(reader *bufio.Reader) (bool, error) {
	const confirmation = "RESET PRIMARY ADMIN MFA"
	if _, err := fmt.Fprintf(os.Stdout, "This removes only the primary administrator's MFA methods. Type %s to continue: ", confirmation); err != nil {
		return false, fmt.Errorf("write administrator MFA reset prompt: %w", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read administrator MFA reset confirmation: %w", err)
	}
	return strings.TrimSpace(line) == confirmation, nil
}
