package executor

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/security"
)

const (
	buildRequestPath = "/tmp/tachyonci-build-request.json"
	buildBinaryPath  = "/tachyonci"
)

func (ce *ContainerExecutor) executeRestrictedBuild(ctx context.Context, build *builds.Build) (resultErr error) {
	if ce.securityService == nil {
		return fmt.Errorf("required build security scanner is unavailable")
	}
	if err := resetRestrictedBuildLog(build); err != nil {
		return fmt.Errorf("prepare restricted build log: %w", err)
	}
	buildCtx, cancel := context.WithTimeout(ctx, ce.config.Timeout)
	defer cancel()
	if err := ce.probeDiskQuota(buildCtx); err != nil {
		return fmt.Errorf("%w: %v", ErrDiskQuotaUnsupported, err)
	}
	databasePath := filepath.Join(paths.DataDir(), "builds", "db")
	if err := validateScannerDatabase(databasePath); err != nil || !scannerDBFresh(databasePath) {
		return fmt.Errorf("required Trivy vulnerability databases are missing, invalid, or stale; wait for cve_update")
	}
	proxyURL := ""
	proxyDNS := ""
	networkMode := container.NetworkMode("none")
	var proxyNetworks *buildProxyNetworks
	if ce.config.EgressProxy != "" {
		var err error
		proxyNetworks, proxyURL, proxyDNS, err = ce.createBuildProxyNetworks(buildCtx, build)
		if err != nil {
			return fmt.Errorf("configure restricted build checkout proxy: %w", err)
		}
		defer func() { resultErr = errors.Join(resultErr, proxyNetworks.cleanup()) }()
		networkMode = container.NetworkMode(proxyNetworks.internalName)
	}
	request := BuildStepRequest{
		Build: build, ProxyURL: proxyURL, DiskLimit: ce.config.DiskBytes,
		Timeout: ce.config.Timeout, ScanConfig: ce.securityService.EffectiveBuildScanConfig(),
	}
	encoded, err := json.Marshal(request)
	if err != nil || len(encoded) > buildStepRequestLimit {
		return fmt.Errorf("build request exceeds its bounded size")
	}
	name, err := newBuildWorkspaceVolumeName(build.ID)
	if err != nil {
		return fmt.Errorf("name restricted build container: %w", err)
	}
	processLimit := ce.config.MaxProcesses
	initContainer := true
	user := "65532:65532"
	created, err := ce.client.ContainerCreate(buildCtx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image: ce.config.BuilderImage, Entrypoint: []string{buildBinaryPath},
			Cmd: []string{internalBuildStepArgument, buildRequestPath}, WorkingDir: buildWorkspacePath,
			User: user, Env: []string{"CI=true"},
		},
		HostConfig: &container.HostConfig{
			StorageOpt: map[string]string{"size": strconv.FormatInt(ce.config.DiskBytes, 10)},
			Resources:  container.Resources{Memory: ce.config.MemoryBytes, MemorySwap: ce.config.MemoryBytes, NanoCPUs: int64(ce.config.CPUCount * 1_000_000_000), PidsLimit: &processLimit},
			AutoRemove: false, NetworkMode: networkMode, DNS: buildDNSForwarders(proxyDNS),
			CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges:true"}, Init: &initContainer,
			ReadonlyRootfs: false,
			Mounts:         []mount.Mount{{Type: mount.TypeBind, Source: databasePath, Target: buildScannerDBPath, ReadOnly: true}},
			ShmSize:        64 << 20,
			LogConfig:      container.LogConfig{Type: "json-file", Config: map[string]string{"max-size": "10m", "max-file": "1"}},
		}, Name: name + "-restricted-runner",
	})
	if err != nil {
		return fmt.Errorf("create restricted build container: %w", err)
	}
	defer func() {
		removeCtx, removeCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer removeCancel()
		if _, err := ce.client.ContainerRemove(removeCtx, created.ID, client.ContainerRemoveOptions{Force: true}); err != nil && !cerrdefs.IsNotFound(err) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove restricted build container: %w", err))
		}
	}()
	if err := copyBuildFileIntoContainer(buildCtx, ce.client, created.ID, buildBinaryPath, 0o555); err != nil {
		return fmt.Errorf("stage build protocol executable: %w", err)
	}
	if err := copyContainerBytes(buildCtx, ce.client, created.ID, "/tmp", "tachyonci-build-request.json", encoded, 0o444); err != nil {
		return fmt.Errorf("stage restricted build request: %w", err)
	}
	if _, err := ce.client.ContainerStart(buildCtx, created.ID, client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("start restricted build container: %w", err)
	}
	wait := ce.client.ContainerWait(buildCtx, created.ID, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	var exitCode int64
	select {
	case waitErr := <-wait.Error:
		if waitErr != nil {
			return fmt.Errorf("wait for restricted build container: %w", waitErr)
		}
	case status := <-wait.Result:
		exitCode = status.StatusCode
	}
	if err := ce.readRestrictedBuildResults(buildCtx, created.ID, build); err != nil {
		return err
	}
	if buildCtx.Err() != nil {
		return fmt.Errorf("restricted build exceeded its configured time limit: %w", buildCtx.Err())
	}
	if exitCode != 0 {
		return fmt.Errorf("restricted build container exited with status %d", exitCode)
	}
	return nil
}

func copyBuildFileIntoContainer(ctx context.Context, dockerClient *client.Client, containerID, destination string, mode int64) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	data, err := os.ReadFile(executable)
	if err != nil {
		return fmt.Errorf("read executable: %w", err)
	}
	return copyContainerBytes(ctx, dockerClient, containerID, "/", strings.TrimPrefix(destination, "/"), data, mode)
}

func copyContainerBytes(ctx context.Context, dockerClient *client.Client, containerID, directory, name string, data []byte, mode int64) error {
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	if err := writer.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	if _, err := writer.Write(data); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	_, err := dockerClient.CopyToContainer(ctx, containerID, client.CopyToContainerOptions{DestinationPath: directory, Content: &archive})
	return err
}

func (ce *ContainerExecutor) readRestrictedBuildResults(ctx context.Context, containerID string, build *builds.Build) error {
	reader, err := ce.client.ContainerLogs(ctx, containerID, client.ContainerLogsOptions{ShowStdout: true})
	if err != nil {
		return fmt.Errorf("read restricted build results: %w", err)
	}
	defer func() { _ = reader.Close() }()
	var output bytes.Buffer
	if _, err := stdcopy.StdCopy(&output, &output, io.LimitReader(reader, 16<<20)); err != nil {
		return fmt.Errorf("decode restricted build output: %w", err)
	}
	var scan *security.CompleteScanResult
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		if len(line) > buildStepResultLimit {
			return fmt.Errorf("restricted build emitted an oversized step result")
		}
		var result BuildStepResult
		if err := json.Unmarshal(line, &result); err != nil {
			return fmt.Errorf("restricted build emitted an invalid step result")
		}
		if result.Output != "" {
			if err := appendRestrictedBuildLog(build, result.Step, result.Output); err != nil {
				return fmt.Errorf("write restricted build log: %w", err)
			}
		}
		if result.Scan != nil {
			scan = result.Scan
		}
		if result.Status != "success" {
			return fmt.Errorf("restricted build %s step failed (%s)", result.Step, result.Reason)
		}
	}
	if scan == nil || scan.Summary == nil || !scan.Summary.Passed {
		return fmt.Errorf("restricted build omitted a passing required scan and SBOM result")
	}
	storeCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := ce.securityService.StoreBuildScanResult(storeCtx, build.ID, scan); err != nil {
		return fmt.Errorf("store isolated build scan result: %w", err)
	}
	return nil
}

func appendRestrictedBuildLog(build *builds.Build, step, output string) error {
	logPath := build.LogPath
	if logPath == "" {
		logPath = filepath.Join(paths.LogDir(), "builds", fmt.Sprintf("build-%d.log", build.ID))
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(file, "[%s]\n%s\n", step, output); err != nil {
		return err
	}
	return nil
}

func resetRestrictedBuildLog(build *builds.Build) error {
	logPath := build.LogPath
	if logPath == "" {
		logPath = filepath.Join(paths.LogDir(), "builds", fmt.Sprintf("build-%d.log", build.ID))
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
