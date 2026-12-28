package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/svcmgr"
)

const maxUpdateBinaryBytes = 256 << 20

type stagedUpdateMetadata struct {
	TagName     string    `json:"tag_name"`
	PublishedAt time.Time `json:"published_at"`
	AssetName   string    `json:"asset_name"`
	SHA256      string    `json:"sha256"`
}

func stageUpdate(ctx context.Context, release Release) (string, error) {
	assetName := updateBinaryName()
	var binaryURL, checksumURL string
	for _, asset := range release.Assets {
		switch asset.Name {
		case assetName:
			binaryURL = asset.BrowserDownloadURL
		case "sha256.txt":
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if binaryURL == "" {
		return "", fmt.Errorf("release %s has no binary for %s/%s", release.TagName, runtime.GOOS, runtime.GOARCH)
	}
	if checksumURL == "" {
		return "", errors.New("release has no sha256.txt asset; refusing an unverified update")
	}
	if err := validateGitHubDownloadURL(binaryURL); err != nil {
		return "", fmt.Errorf("invalid binary download URL: %w", err)
	}
	if err := validateGitHubDownloadURL(checksumURL); err != nil {
		return "", fmt.Errorf("invalid checksum download URL: %w", err)
	}
	checksumText, err := downloadLimited(ctx, checksumURL, 1<<20)
	if err != nil {
		return "", fmt.Errorf("download release checksum: %w", err)
	}
	expected, err := checksumForAsset(string(checksumText), assetName)
	if err != nil {
		return "", err
	}
	binary, err := downloadLimited(ctx, binaryURL, maxUpdateBinaryBytes)
	if err != nil {
		return "", fmt.Errorf("download release binary: %w", err)
	}
	if err := verifyBytes(binary, expected); err != nil {
		return "", err
	}
	updateDir := filepath.Join(paths.DataDir(), "update")
	if info, statErr := os.Lstat(updateDir); os.IsNotExist(statErr) {
		if err := os.MkdirAll(updateDir, 0o700); err != nil {
			return "", fmt.Errorf("create update staging directory: %w", err)
		}
	} else if statErr != nil {
		return "", fmt.Errorf("inspect update staging directory: %w", statErr)
	} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("update staging path is not a real directory")
	}
	info, err := os.Lstat(updateDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("update staging path is not a real directory")
	}
	if err := os.Chmod(updateDir, 0o700); err != nil {
		return "", fmt.Errorf("secure update staging directory: %w", err)
	}
	staged := filepath.Join(updateDir, paths.ProjectName+".new")
	for _, target := range []string{staged, staged + ".sha256", staged + ".metadata.json"} {
		info, err := os.Lstat(target)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return "", fmt.Errorf("refusing to replace unexpected staged file %s", target)
			}
			if err := os.Remove(target); err != nil {
				return "", fmt.Errorf("remove previous staged file %s: %w", target, err)
			}
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("inspect previous staged file %s: %w", target, err)
		}
	}
	tmp, err := os.CreateTemp(updateDir, ".update-*.new")
	if err != nil {
		return "", fmt.Errorf("create staged binary: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o700); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(binary); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("write staged binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("sync staged binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close staged binary: %w", err)
	}
	if err := os.Rename(tmpName, staged); err != nil {
		return "", fmt.Errorf("publish staged binary: %w", err)
	}
	if err := atomicWritePrivate(staged+".sha256", []byte(expected+"  "+filepath.Base(staged)+"\n")); err != nil {
		_ = os.Remove(staged)
		return "", fmt.Errorf("write staged checksum: %w", err)
	}
	metadata, err := json.Marshal(stagedUpdateMetadata{TagName: release.TagName, PublishedAt: release.PublishedAt, AssetName: assetName, SHA256: expected})
	if err != nil {
		_ = os.Remove(staged)
		_ = os.Remove(staged + ".sha256")
		return "", fmt.Errorf("encode staged update metadata: %w", err)
	}
	if err := atomicWritePrivate(staged+".metadata.json", append(metadata, '\n')); err != nil {
		_ = os.Remove(staged)
		_ = os.Remove(staged + ".sha256")
		return "", fmt.Errorf("write staged update metadata: %w", err)
	}
	return staged, nil
}

// StageUpdate downloads and verifies a release without replacing the running
// executable. It is intended for the scheduled update_check task.
func StageUpdate(ctx context.Context, release Release) (string, error) {
	return stageUpdate(ctx, release)
}

// ApplyStagedUpdate applies a previously verified update only when the caller
// confirms the process started with install privileges. It returns true when
// the executable was replaced; the caller should then exit with status 75 so
// its supervisor starts the new binary.
func ApplyStagedUpdate(startedElevated bool) (bool, error) {
	staged := filepath.Join(paths.DataDir(), "update", paths.ProjectName+".new")
	metadataPath := staged + ".metadata.json"
	if _, err := os.Lstat(staged); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect staged update: %w", err)
	}
	if !startedElevated {
		return false, nil
	}
	if _, pending, err := readPendingUpdate(); err != nil {
		return false, err
	} else if pending {
		return false, errors.New("a previous update is still awaiting readiness recovery")
	}
	installed := false
	defer func() {
		if !installed {
			cleanupStagedUpdate(staged)
		}
	}()
	metadataInfo, err := os.Lstat(metadataPath)
	if err != nil || metadataInfo.Mode()&os.ModeSymlink != 0 || !metadataInfo.Mode().IsRegular() {
		return false, errors.New("staged update metadata is not a regular file")
	}
	metadataFile, err := os.Open(metadataPath)
	if err != nil {
		return false, fmt.Errorf("open staged update metadata: %w", err)
	}
	var metadata stagedUpdateMetadata
	decodeErr := json.NewDecoder(io.LimitReader(metadataFile, 16<<10)).Decode(&metadata)
	_ = metadataFile.Close()
	if decodeErr != nil {
		return false, fmt.Errorf("decode staged update metadata: %w", decodeErr)
	}
	if metadata.AssetName != updateBinaryName() || metadata.TagName == "" {
		return false, errors.New("staged update metadata does not match this binary")
	}
	trustedRelease, err := releaseByTag(context.Background(), metadata.TagName)
	if err != nil {
		return false, fmt.Errorf("re-fetch official release metadata: %w", err)
	}
	checksumURL := ""
	for _, asset := range trustedRelease.Assets {
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
			break
		}
	}
	if checksumURL == "" {
		return false, errors.New("official release has no sha256.txt asset; refusing staged update")
	}
	if err := validateGitHubDownloadURL(checksumURL); err != nil {
		return false, fmt.Errorf("invalid official checksum URL: %w", err)
	}
	checksumCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	checksumData, err := downloadLimited(checksumCtx, checksumURL, 1<<20)
	if err != nil {
		return false, err
	}
	checksum, err := checksumForAsset(string(checksumData), metadata.AssetName)
	if err != nil {
		return false, err
	}
	if !strings.EqualFold(checksum, metadata.SHA256) {
		return false, errors.New("staged update metadata checksum does not match the official release checksum")
	}
	if trustedRelease.TagName == "devel" {
		builtAt, err := parseBuildEpoch(config.BuildEpoch())
		if err != nil {
			return false, fmt.Errorf("read current build epoch: %w", err)
		}
		if !trustedRelease.PublishedAt.After(builtAt) {
			cleanupStagedUpdate(staged)
			return false, nil
		}
	} else {
		if comparison, comparable := compareReleaseTags(metadata.TagName, config.Version()); comparable {
			if comparison <= 0 {
				cleanupStagedUpdate(staged)
				return false, nil
			}
		} else {
			builtAt, err := parseBuildEpoch(config.BuildEpoch())
			if err != nil {
				return false, fmt.Errorf("read current build epoch: %w", err)
			}
			if !trustedRelease.PublishedAt.After(builtAt) {
				cleanupStagedUpdate(staged)
				return false, nil
			}
		}
		if sameVersion(metadata.TagName, config.Version()) {
			cleanupStagedUpdate(staged)
			return false, nil
		}
	}
	if err := installStagedUpdateWithChecksum(staged, checksum); err != nil {
		return false, err
	}
	installed = true
	return true, nil
}

func cleanupStagedUpdate(staged string) {
	for _, suffix := range []string{"", ".sha256", ".metadata.json"} {
		_ = os.Remove(staged + suffix)
	}
}

func updateBinaryName() string {
	name := paths.ProjectName + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

func validateGitHubDownloadURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || (parsed.Port() != "" && parsed.Port() != "443") {
		return errors.New("download must use HTTPS")
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "github.com" && host != "objects.githubusercontent.com" && host != "release-assets.githubusercontent.com" {
		return fmt.Errorf("unexpected download host %q", host)
	}
	return nil
}

func downloadLimited(ctx context.Context, raw string, maxBytes int64) ([]byte, error) {
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(request *http.Request, previous []*http.Request) error {
		if request.URL.Scheme != "https" {
			return errors.New("update download redirected away from HTTPS")
		}
		host := strings.ToLower(request.URL.Hostname())
		if host != "github.com" && host != "objects.githubusercontent.com" && host != "release-assets.githubusercontent.com" {
			return fmt.Errorf("update download redirected to unexpected host %q", host)
		}
		if len(previous) >= 5 {
			return errors.New("too many update download redirects")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "tachyonci-update")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download returned %s", resp.Status)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("download exceeds %d bytes", maxBytes)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("download exceeds %d bytes", maxBytes)
	}
	return body, nil
}

func checksumForAsset(text, assetName string) (string, error) {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && (fields[1] == assetName || strings.TrimPrefix(fields[1], "*") == assetName) {
			if len(fields[0]) != sha256.Size*2 {
				return "", fmt.Errorf("invalid SHA256 checksum for %s", assetName)
			}
			if _, err := hex.DecodeString(fields[0]); err != nil {
				return "", fmt.Errorf("invalid SHA256 checksum for %s: %w", assetName, err)
			}
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("no checksum entry for %s in sha256.txt", assetName)
}

func verifyBytes(data []byte, expected string) error {
	digest := sha256.Sum256(data)
	actual := hex.EncodeToString(digest[:])
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("update checksum mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}

func installStagedUpdate(staged string) error {
	updateDir := filepath.Join(paths.DataDir(), "update")
	if filepath.Clean(filepath.Dir(staged)) != filepath.Clean(updateDir) || filepath.Base(staged) != paths.ProjectName+".new" {
		return errors.New("staged update path is outside the configured update directory")
	}
	for _, path := range []string{updateDir, staged, staged + ".sha256", staged + ".metadata.json"} {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect staged update file: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || (path != updateDir && !info.Mode().IsRegular()) || (path == updateDir && !info.IsDir()) {
			return errors.New("staged update contains an unexpected file type")
		}
		if path == staged && info.Size() > maxUpdateBinaryBytes {
			return fmt.Errorf("staged update exceeds %d bytes", maxUpdateBinaryBytes)
		}
	}
	checksumData, err := os.ReadFile(staged + ".sha256")
	if err != nil {
		return fmt.Errorf("read staged checksum: %w", err)
	}
	expected, err := checksumForAsset(string(checksumData), filepath.Base(staged))
	if err != nil {
		return err
	}
	return installStagedUpdateWithChecksum(staged, expected)
}

func installStagedUpdateWithChecksum(staged, expected string) error {
	updateDir := filepath.Join(paths.DataDir(), "update")
	if filepath.Clean(filepath.Dir(staged)) != filepath.Clean(updateDir) || filepath.Base(staged) != paths.ProjectName+".new" {
		return errors.New("staged update path is outside the configured update directory")
	}
	for _, path := range []string{updateDir, staged} {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect staged update file: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || (path == updateDir && !info.IsDir()) || (path == staged && !info.Mode().IsRegular()) {
			return errors.New("staged update contains an unexpected file type")
		}
		if path == staged && info.Size() > maxUpdateBinaryBytes {
			return fmt.Errorf("staged update exceeds %d bytes", maxUpdateBinaryBytes)
		}
	}
	stagedFile, err := openStagedBinary(staged)
	if err != nil {
		return fmt.Errorf("open staged binary: %w", err)
	}
	defer func() { _ = stagedFile.Close() }()
	data, err := io.ReadAll(io.LimitReader(stagedFile, maxUpdateBinaryBytes+1))
	if err != nil {
		return fmt.Errorf("read staged binary: %w", err)
	}
	if int64(len(data)) > maxUpdateBinaryBytes {
		return fmt.Errorf("staged update exceeds %d bytes", maxUpdateBinaryBytes)
	}
	if err := verifyBytes(data, expected); err != nil {
		return err
	}
	current, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve current executable: %w", err)
	}
	current, err = filepath.EvalSymlinks(current)
	if err != nil {
		return fmt.Errorf("resolve executable symlink: %w", err)
	}
	info, err := os.Stat(current)
	if err != nil {
		return fmt.Errorf("stat current executable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("current executable is not a regular file")
	}
	if err := preserveCurrentBinary(current, info); err != nil {
		return err
	}
	metadataData, err := os.ReadFile(filepath.Join(filepath.Dir(staged), paths.ProjectName+".new.metadata.json"))
	if err != nil {
		_ = os.Remove(current + ".previous")
		return fmt.Errorf("read staged update version: %w", err)
	}
	var metadata stagedUpdateMetadata
	if err := json.Unmarshal(metadataData, &metadata); err != nil || metadata.TagName == "" {
		_ = os.Remove(current + ".previous")
		return errors.New("staged update version metadata is invalid")
	}
	if comparison, comparable := compareReleaseTags(metadata.TagName, config.Version()); comparable && comparison <= 0 {
		_ = os.Remove(current + ".previous")
		return errors.New("staged update is not newer than the installed version")
	}
	pending := pendingUpdate{PreviousVersion: config.Version(), AttemptedVersion: metadata.TagName, InstallPath: current}
	if err := writePendingUpdate(pending); err != nil {
		_ = os.Remove(current + ".previous")
		return fmt.Errorf("record pending update: %w", err)
	}
	if err := clearUpdateReadyMarker(metadata.TagName); err != nil {
		_ = removePendingUpdate()
		_ = os.Remove(current + ".previous")
		return fmt.Errorf("clear stale update readiness marker: %w", err)
	}
	candidate, err := os.CreateTemp(filepath.Dir(current), ".tachyonci-update-*")
	if err != nil {
		_ = removePendingUpdate()
		_ = os.Remove(current + ".previous")
		return fmt.Errorf("create replacement candidate beside executable: %w", err)
	}
	candidatePath := candidate.Name()
	defer func() { _ = os.Remove(candidatePath) }()
	if err := candidate.Chmod(info.Mode().Perm()); err != nil {
		_ = candidate.Close()
		return err
	}
	if _, err := candidate.Write(data); err != nil {
		_ = candidate.Close()
		return fmt.Errorf("write replacement candidate: %w", err)
	}
	if err := candidate.Sync(); err != nil {
		_ = candidate.Close()
		return fmt.Errorf("sync replacement candidate: %w", err)
	}
	if err := candidate.Close(); err != nil {
		return fmt.Errorf("close replacement candidate: %w", err)
	}
	if err := replaceBinary(current, candidatePath); err != nil {
		_ = removePendingUpdate()
		_ = os.Remove(current + ".previous")
		return err
	}
	cleanupStagedUpdate(staged)
	return nil
}

func releaseByTag(ctx context.Context, tag string) (*Release, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/tags/%s", paths.ProjectOrg, paths.ProjectName, url.PathEscape(tag))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create official release request: %w", err)
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	request.Header.Set("User-Agent", "tachyonci-update")
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(request *http.Request, previous []*http.Request) error {
		if request.URL.Scheme != "https" || request.URL.Hostname() != "api.github.com" {
			return errors.New("official release metadata redirected to an unexpected host")
		}
		if len(previous) >= 5 {
			return errors.New("too many official release metadata redirects")
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch official release metadata: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("official release metadata returned %s", response.Status)
	}
	var release Release
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&release); err != nil {
		return nil, fmt.Errorf("decode official release metadata: %w", err)
	}
	if release.TagName != tag {
		return nil, errors.New("official release metadata tag does not match staged update")
	}
	return &release, nil
}

func atomicWritePrivate(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".update-checksum-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func restartUpdatedProcess() error {
	if restarted, err := svcmgr.RestartInstalledService(); err != nil {
		return err
	} else if restarted {
		return nil
	}
	return restartSelf()
}
