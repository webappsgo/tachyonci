package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

const updateAPIURL = "https://api.github.com/repos/%s/%s/releases?per_page=100&page=%d"

// Release is the GitHub release metadata used by the server self-updater.
type Release struct {
	TagName     string    `json:"tag_name"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []Asset   `json:"assets"`
}

// Asset describes a release download.
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// HandleUpdate dispatches --update subcommands.
func HandleUpdate(command, branch string) error {
	command = strings.ToLower(strings.TrimSpace(command))
	switch command {
	case "help", "--help":
		showUpdateHelp()
		return nil
	case "branch":
		if branch == "" {
			return NewUsageError(errors.New("branch required (stable|beta|devel)"))
		}
		canonical, err := normalizeUpdateBranch(branch)
		if err != nil {
			return NewUsageError(err)
		}
		if err := config.SetUpdateBranch(canonical); err != nil {
			return err
		}
		fmt.Printf("Update channel set to %s\n", canonical)
		return nil
	case "", "yes":
		branch, err := configuredUpdateBranch()
		if err != nil {
			return err
		}
		release, err := CheckForUpdate(context.Background(), config.Version(), branch)
		if err != nil {
			return err
		}
		if release == nil {
			fmt.Println("No update available")
			return nil
		}
		staged, err := stageUpdate(context.Background(), *release)
		if err != nil {
			return err
		}
		if err := installStagedUpdate(staged); err != nil {
			cleanupStagedUpdate(staged)
			return err
		}
		return restartUpdatedProcess()
	case "check":
		branch, err := configuredUpdateBranch()
		if err != nil {
			return err
		}
		release, err := CheckForUpdate(context.Background(), config.Version(), branch)
		if err != nil {
			return err
		}
		if release == nil {
			fmt.Println("No update available")
			return nil
		}
		fmt.Printf("Update available: %s (current: %s)\n", release.TagName, config.Version())
		return nil
	default:
		return NewUsageError(fmt.Errorf("unknown update command: %s", command))
	}
}

// CheckForUpdate returns the newest release on the configured cumulative channel.
// A nil release means no update is available.
func CheckForUpdate(ctx context.Context, currentVersion, branch string) (*Release, error) {
	return checkForUpdate(ctx, currentVersion, config.BuildEpoch(), branch, fmt.Sprintf(updateAPIURL, paths.ProjectOrg, paths.ProjectName, 1), 0, false)
}

// CheckForScheduledUpdate applies the configured release-age gate used by the
// built-in update_check task. Manual checks deliberately do not use this gate.
func CheckForScheduledUpdate(ctx context.Context, currentVersion, branch string, deferDays int) (*Release, error) {
	if deferDays < 0 || deferDays > 365 {
		return nil, fmt.Errorf("update.defer_days must be between 0 and 365")
	}
	return checkForUpdate(ctx, currentVersion, config.BuildEpoch(), branch, fmt.Sprintf(updateAPIURL, paths.ProjectOrg, paths.ProjectName, 1), deferDays, true)
}

func normalizeUpdateBranch(branch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("unknown update branch: %s", branch)
	}
}

func configuredUpdateBranch() (string, error) {
	data, err := os.ReadFile(paths.ConfigFile())
	if err != nil {
		if os.IsNotExist(err) {
			return "stable", nil
		}
		return "", fmt.Errorf("read update configuration: %w", err)
	}
	var stored struct {
		Server struct {
			Update struct {
				Branch string `yaml:"branch"`
			} `yaml:"update"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &stored); err != nil {
		return "", fmt.Errorf("parse update configuration: %w", err)
	}
	branch := stored.Server.Update.Branch
	if strings.TrimSpace(branch) == "" {
		return "stable", nil
	}
	canonical, err := normalizeUpdateBranch(branch)
	if err != nil {
		return "", fmt.Errorf("invalid configured update channel: %w", err)
	}
	return canonical, nil
}

// showUpdateHelp prints the --update subcommand reference.
func showUpdateHelp() {
	fmt.Print(`Update:
  check                       Check whether a newer release exists
  yes                         Download, verify, install, and restart
  branch {stable|beta|devel}  Set the update channel
`)
}
