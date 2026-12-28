package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/server"
)

func maintenanceEvent(cfg *config.Config, action, details string, success bool) {
	appendMaintenanceAuditEvent(cfg, &audit.AuditEvent{
		Timestamp: time.Now().UTC(), ActorType: "system", Action: action,
		Category: "system", Severity: "critical", Resource: "server",
		Details: details, Success: success,
	})
}

func backupMaintenanceEvent(cfg *config.Config, action, details string, success bool) {
	severity := "info"
	if !success {
		severity = "error"
	}
	appendMaintenanceAuditEvent(cfg, &audit.AuditEvent{
		Timestamp: time.Now().UTC(), ActorType: "system", Action: action,
		Category: "backup", Severity: severity, Resource: "backup",
		Details: details, Success: success,
	})
}

func appendMaintenanceAuditEvent(cfg *config.Config, event *audit.AuditEvent) {
	if cfg == nil || !cfg.Server.Logs.Audit.Enabled {
		return
	}
	ledger, err := audit.NewFileLedgerWithPolicy(paths.LogDir(), cfg.Server.Logs.Audit.Rotate, cfg.Server.Logs.Audit.Keep, cfg.Server.Logs.Audit.Compress)
	if err != nil {
		slog.Error("could not open audit ledger for maintenance event", "action", event.Action, "error", err)
		return
	}
	appendErr := ledger.Append(event)
	closeErr := ledger.Close()
	if appendErr != nil {
		slog.Error("could not record maintenance audit event", "action", event.Action, "error", appendErr)
	}
	if closeErr != nil {
		slog.Error("could not close maintenance audit ledger", "action", event.Action, "error", closeErr)
	}
}

func writeMaintenanceMarker() error {
	directory := paths.DataDir()
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".maintenance-active-*.tmp")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.WriteString(time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, filepath.Join(directory, "maintenance.active"))
}

func takeMaintenanceMarker() (bool, error) {
	err := os.Remove(filepath.Join(paths.DataDir(), "maintenance.active"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func notifyMaintenanceOperator(ctx context.Context, cfg *config.Config, template string, variables map[string]string) {
	if cfg == nil || !cfg.Server.Email.Enabled {
		return
	}
	recipient := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	if recipient == "" {
		slog.Error("maintenance email notification skipped because no administrator contact is configured", "template", template)
		return
	}
	if err := server.SendSystemEmailTemplate(ctx, cfg, template, recipient, variables); err != nil {
		slog.Error("maintenance email notification failed", "template", template, "error", err)
	}
}

func notifyMaintenanceRecovered(ctx context.Context, cfg *config.Config, recoveredAt time.Time, status, cause string) {
	if cfg == nil || !cfg.Server.Maintenance.NotifyOnExit || !cfg.Server.Email.Enabled {
		return
	}
	recipient := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	if recipient == "" {
		recipient = strings.TrimSpace(cfg.Server.Contact.General.Email)
	}
	if recipient == "" {
		slog.Warn("maintenance recovery email skipped because no operator contact is configured")
		return
	}
	if err := server.SendSystemEmailTemplate(ctx, cfg, "maintenance_recovered", recipient, map[string]string{
		"cause": cause, "recovered_at": recoveredAt.UTC().Format(time.RFC3339), "status": status,
	}); err != nil {
		slog.Error("maintenance recovery email notification failed", "error", err)
	}
}

func notifyLifecycleEmail(ctx context.Context, cfg *config.Config, name string, variables map[string]string) {
	if cfg == nil || !cfg.Server.Email.Enabled || !cfg.Server.Email.NotificationEmailDefaults[name] {
		return
	}
	recipient := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	if recipient == "" {
		recipient = strings.TrimSpace(cfg.Server.Contact.General.Email)
	}
	if recipient == "" {
		slog.Warn("lifecycle email skipped because no operator contact is configured", "template", name)
		return
	}
	if err := server.SendSystemEmailTemplate(ctx, cfg, name, recipient, variables); err != nil {
		slog.Error("lifecycle email delivery failed", "template", name, "error", err)
	}
}
