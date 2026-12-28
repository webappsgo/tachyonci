package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
	"golang.org/x/term"
)

func runMaintenanceMode(mode string) error {
	if isElevated() {
		fmt.Fprintln(os.Stderr, "Warning: a privileged mode change can alter server security behavior.")
	} else if isServiceIdentity() {
		if err := authenticateMaintenanceAdmin(); err != nil {
			return err
		}
	} else {
		return fmt.Errorf("mode changes require root or the service identity with administrator credentials")
	}
	if err := config.SetMode(mode); err != nil {
		return err
	}
	canonical := strings.ToLower(strings.TrimSpace(mode))
	switch canonical {
	case "dev", "devel":
		canonical = "development"
	case "prod":
		canonical = "production"
	}
	return writeMaintenanceModeResult(os.Stdout, canonical)
}

func writeMaintenanceModeResult(stdout io.Writer, mode string) error {
	return writeCommandOutput(stdout, fmt.Sprintf("Server mode set to %s. Restart the server for the change to take effect.\n", mode), "write server mode result")
}

func authenticateMaintenanceAdmin() error {
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load configuration for administrator authentication: %w", err)
	}
	reader := bufio.NewReader(os.Stdin)
	fmt.Fprint(os.Stderr, "Administrator username: ")
	username, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("read administrator username: %w", err)
	}
	fmt.Fprint(os.Stderr, "Administrator password: ")
	var password []byte
	if term.IsTerminal(int(os.Stdin.Fd())) {
		password, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
	} else {
		var line string
		line, err = reader.ReadString('\n')
		password = []byte(strings.TrimRight(line, "\r\n"))
	}
	if err != nil {
		return fmt.Errorf("read administrator password: %w", err)
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		return fmt.Errorf("open database for administrator authentication: %w", err)
	}
	defer func() { _ = db.Close() }()
	service := admin.NewService(db, users.NewService(db), admin.NewSetupTokenStore(paths.ConfigDir()))
	if _, err := service.Login(ctx, strings.TrimSpace(username), string(password)); err != nil {
		return fmt.Errorf("administrator authentication failed")
	}
	return nil
}
