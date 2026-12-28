package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

type restartRequired struct{}

func (restartRequired) Error() string { return "agent update installed; service restart required" }

func (a *Agent) checkUpdate(ctx context.Context, client *APIClient, install bool, requiredOnly bool) error {
	discovery, err := client.discover(ctx)
	if err != nil {
		return err
	}
	a.applyDiscovery(discovery)
	platform := runtimeGOOS() + "-" + runtimeGOARCH()
	release, available := discovery.AgentVersions[platform]
	current := config.Version()
	minimum := discovery.AgentMinVersion
	belowMinimum := minimum != "" && compareVersions(current, minimum) < 0
	if available && compareVersions(current, release.Version) < 0 {
		a.updateAvailable = &UpdateState{Version: release.Version, Required: belowMinimum}
	} else {
		a.updateAvailable = nil
	}
	a.updateRequired = belowMinimum
	if belowMinimum {
		a.updateRequiredVersion = minimum
	} else {
		a.updateRequiredVersion = ""
	}
	if belowMinimum {
		slog.Warn("agent.update_forced", "reason", "current version is below the server minimum")
	}
	if !available || compareVersions(current, release.Version) >= 0 {
		if belowMinimum {
			slog.Error("agent.update_forced", "current_version", current, "minimum_version", minimum, "error", "no compatible release is published")
		}
		return nil
	}
	if requiredOnly && !belowMinimum {
		return nil
	}
	if !install {
		return nil
	}
	return a.installUpdate(ctx, client, platform, release)
}

func (a *Agent) installUpdate(ctx context.Context, client *APIClient, platform string, release AgentRelease) (returnErr error) {
	if release.SHA256 == "" {
		return errors.New("agent update is missing its published SHA-256 digest")
	}
	tmpDir, err := paths.NewRunTempDir()
	if err != nil {
		return err
	}
	defer func() {
		if cleanupErr := paths.RemoveRunTempDir(tmpDir); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary agent update directory: %w", cleanupErr))
		}
	}()
	tmpPath := filepath.Join(tmpDir, "agent.update.tmp")
	binaryName := paths.ProjectName + "-agent-" + strings.ReplaceAll(platform, "/", "-")
	if runtimeGOOS() == "windows" {
		binaryName += ".exe"
	}
	slog.Info("agent.update_started", "version", release.Version)
	if err := client.download(ctx, binaryName, tmpPath); err != nil {
		slog.Error("agent.update_failed", "error", err)
		return err
	}
	if err := verifyChecksum(tmpPath, release.SHA256); err != nil {
		slog.Error("agent.update_checksum_invalid")
		return err
	}
	if err := a.flushBuffer(ctx, client); err != nil {
		slog.Error("agent.update_failed", "operation", "flush offline report buffer", "error", err)
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return err
	}
	if err := replaceBinary(executable, tmpPath); err != nil {
		slog.Error("agent.update_failed", "error", err)
		return fmt.Errorf("replace agent binary %s: %w", executable, err)
	}
	slog.Info("agent.update_completed", "version", release.Version)
	return restartRequired{}
}

func verifyChecksum(filePath, expected string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(expected)) {
		return errors.New("agent update SHA-256 checksum did not match")
	}
	return nil
}

func compareVersions(left, right string) int {
	leftParts, rightParts := versionParts(left), versionParts(right)
	for i := 0; i < len(leftParts) || i < len(rightParts); i++ {
		var l, r int
		if i < len(leftParts) {
			l = leftParts[i]
		}
		if i < len(rightParts) {
			r = rightParts[i]
		}
		if l < r {
			return -1
		}
		if l > r {
			return 1
		}
	}
	return 0
}

func versionParts(value string) []int {
	value = strings.TrimPrefix(strings.TrimSpace(value), "v")
	if index := strings.IndexAny(value, "+-"); index >= 0 {
		value = value[:index]
	}
	var parts []int
	for _, component := range strings.Split(value, ".") {
		number := 0
		for _, char := range component {
			if char < '0' || char > '9' {
				break
			}
			number = number*10 + int(char-'0')
		}
		parts = append(parts, number)
	}
	return parts
}
