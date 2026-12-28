package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

type securityExportOptions struct {
	output    string
	tokenFile string
}

func runMaintenanceSecurity(parts []string) error {
	if len(parts) < 2 || parts[0] != "export" {
		return NewUsageError(errors.New("usage: --maintenance security export TRACKING_ID [--output FILE]"))
	}
	trackingID := parts[1]
	if !validSecurityReportTrackingID(trackingID) {
		return NewUsageError(errors.New("TRACKING_ID must be sec_ followed by 16 lowercase hexadecimal characters"))
	}
	options, err := parseSecurityExportOptions(parts[2:])
	if err != nil {
		return NewUsageError(err)
	}
	if options.output == "" {
		options.output = trackingID + ".asc"
	}
	appConfig, err := config.LoadRuntime()
	if err != nil {
		return fmt.Errorf("load configuration for security report export: %w", err)
	}
	actor, err := authorizePGPCLI(appConfig, options.tokenFile)
	if err != nil {
		return err
	}
	ctx := context.Background()
	db, err := database.New(ctx, appConfig.Database)
	if err != nil {
		return fmt.Errorf("open security report database: %w", err)
	}
	defer func() { _ = db.Close() }()
	auditService, err := newPGPAuditService(appConfig, db)
	if err != nil {
		return fmt.Errorf("initialize security report export audit: %w", err)
	}
	if !appConfig.Server.Logs.Audit.Enabled {
		auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(db), &audit.Config{Enabled: true})
	}
	defer func() { _ = auditService.Close() }()
	service, err := securityreports.NewService(securityreports.NewSQLRepositoryWithDatabase(db), appConfig.EncryptionKey)
	if err != nil {
		return fmt.Errorf("initialize security report export: %w", err)
	}
	report, err := service.GetEncrypted(ctx, trackingID)
	if err != nil {
		return recordSecurityReportExport(ctx, auditService, actor, trackingID, false, err)
	}
	if len(report.BodyEncrypted) == 0 || (report.BodyAlgorithm != "pgp" && report.BodyAlgorithm != "aes-256-gcm") {
		err := errors.New("security report has no encrypted body")
		return recordSecurityReportExport(ctx, auditService, actor, trackingID, false, err)
	}
	if err := writeSecurityExport(options.output, report.BodyEncrypted, os.Stdout); err != nil {
		return recordSecurityReportExport(ctx, auditService, actor, trackingID, false, err)
	}
	return recordSecurityReportExport(ctx, auditService, actor, trackingID, true, nil)
}

func parseSecurityExportOptions(args []string) (securityExportOptions, error) {
	var options securityExportOptions
	seen := make(map[string]bool, 2)
	for index := 0; index < len(args); index++ {
		name := args[index]
		if name != "--output" && name != "--token-file" {
			return options, fmt.Errorf("unknown security export option: %s", name)
		}
		if seen[name] {
			return options, fmt.Errorf("%s may be supplied once", name)
		}
		if index+1 >= len(args) || args[index+1] == "" || strings.HasPrefix(args[index+1], "--") {
			return options, fmt.Errorf("%s requires a value", name)
		}
		seen[name] = true
		index++
		value := args[index]
		if name == "--output" {
			options.output = value
		} else {
			options.tokenFile = value
		}
	}
	return options, nil
}

func validSecurityReportTrackingID(value string) bool {
	if len(value) != len("sec_")+16 || !strings.HasPrefix(value, "sec_") {
		return false
	}
	_, err := hex.DecodeString(value[len("sec_"):])
	return err == nil && strings.ToLower(value) == value
}

func writeSecurityExport(filename string, encrypted []byte, stdout io.Writer) error {
	if filename == "-" {
		if stdout == nil {
			return NewExitCodeError(74, errors.New("standard output is unavailable"))
		}
		written, err := io.Copy(stdout, bytes.NewReader(encrypted))
		if err != nil {
			return NewExitCodeError(74, fmt.Errorf("write encrypted security report to standard output: %w", err))
		}
		if written != int64(len(encrypted)) {
			return NewExitCodeError(74, io.ErrShortWrite)
		}
		return nil
	}
	return writeSensitiveFile(filename, encrypted)
}

func recordSecurityReportExport(ctx context.Context, service *audit.Service, actor pgpCLIActor, trackingID string, success bool, operationErr error) error {
	event := &audit.AuditEvent{
		Timestamp: time.Now().UTC(), ActorType: "system", ActorID: actor.id, Username: actor.id,
		Action: "security.report_exported", Category: "security", Resource: "security_reports",
		Details: "tracking_id=" + trackingID, IPAddress: "local", Success: success,
	}
	if operationErr != nil {
		event.Error = operationErr.Error()
	}
	if err := service.Log(ctx, event); err != nil {
		return fmt.Errorf("record security report export audit event: %w", err)
	}
	return operationErr
}
