package executor

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	builds "github.com/webappsgo/tachyonci/src/build"
	projectconfig "github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/detection"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/pipeline"
	"github.com/webappsgo/tachyonci/src/security"
)

var reservedBuildEnvironment = map[string]struct{}{
	"CI": {}, "BUILD_ID": {}, "BUILD_NUMBER": {},
	"PROJECT_ID": {}, "COMMIT_SHA": {}, "BRANCH": {},
	"PATH": {}, "HOME": {}, "GOPATH": {}, "GOCACHE": {},
	"HTTP_PROXY": {}, "HTTPS_PROXY": {}, "ALL_PROXY": {}, "NO_PROXY": {},
	"http_proxy": {}, "https_proxy": {}, "all_proxy": {}, "no_proxy": {},
}

// ErrDiskLimit identifies an execution stopped by the configured scratch limit.
var ErrDiskLimit = builds.ErrDiskLimit

var ErrBuildToolsUnavailable = builds.ErrBuildToolsUnavailable

var ErrDiskQuotaUnsupported = errors.New("disk_quota_unsupported: Docker must use overlay2 on an XFS filesystem mounted with pquota")

// ContainerExecutor executes builds in Docker containers
type ContainerExecutor struct {
	client          *client.Client
	detector        *detection.Detector
	securityService *security.Service
	config          *Config
}

// NewContainerExecutor creates a new container executor
func NewContainerExecutor(config *Config, securityService *security.Service) (*ContainerExecutor, error) {
	if config == nil {
		config = &Config{}
	}
	config = withBuildDefaults(config)
	if err := validateExecutorConfig(config); err != nil {
		return nil, err
	}
	cli, err := client.New(client.FromEnv)
	if err != nil {
		return nil, fmt.Errorf("failed to create Docker client: %w", err)
	}

	executor := &ContainerExecutor{
		client:          cli,
		detector:        detection.NewDetector(),
		securityService: securityService,
		config:          config,
	}
	probeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	resolvedImage, err := resolveBuildHelperImage(probeCtx, cli, config.BuilderImage)
	if err != nil {
		_ = cli.Close()
		return nil, err
	}
	config.BuilderImage = resolvedImage
	if err := executor.pullImage(probeCtx, config.BuilderImage); err != nil {
		_ = cli.Close()
		return nil, fmt.Errorf("%w; builder image quota probe could not run: %v", ErrDiskQuotaUnsupported, err)
	}
	if err := executor.probeDiskQuota(probeCtx); err != nil {
		_ = cli.Close()
		return nil, fmt.Errorf("%w: %v", ErrDiskQuotaUnsupported, err)
	}
	return executor, nil
}

func (ce *ContainerExecutor) probeDiskQuota(ctx context.Context) (resultErr error) {
	name, err := newBuildWorkspaceVolumeName(0)
	if err != nil {
		return err
	}
	created, err := ce.client.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image: ce.config.BuilderImage,
			Cmd:   []string{"/bin/sh", "-c", `dd if=/dev/zero of=/tmp/tachyonci-quota-probe bs=1M count=2 2>&1 | grep -q 'No space left on device'`},
		},
		HostConfig: &container.HostConfig{StorageOpt: map[string]string{"size": "1m"}, AutoRemove: false},
		Name:       name + "-quota-probe",
	})
	if err != nil {
		return err
	}
	defer func() {
		removeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := ce.client.ContainerRemove(removeCtx, created.ID, client.ContainerRemoveOptions{Force: true}); err != nil && !cerrdefs.IsNotFound(err) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove quota probe: %w", err))
		}
	}()
	if _, err := ce.client.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		return err
	}
	wait := ce.client.ContainerWait(ctx, created.ID, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	select {
	case err := <-wait.Error:
		if err != nil {
			return err
		}
	case status := <-wait.Result:
		if status.StatusCode != 0 {
			return fmt.Errorf("1 MiB storage limit did not produce ENOSPC")
		}
	}
	return nil
}

func withBuildDefaults(config *Config) *Config {
	if config == nil {
		config = &Config{}
	}
	copy := *config
	if copy.BuilderImage == "" {
		copy.BuilderImage = projectconfig.DefaultBuildHelperImage
	}
	if copy.MemoryBytes == 0 {
		copy.MemoryBytes = 2 << 30
	}
	if copy.CPUCount == 0 {
		copy.CPUCount = 1
	}
	if copy.DiskBytes == 0 {
		copy.DiskBytes = 4 << 30
	}
	if copy.MaxProcesses == 0 {
		copy.MaxProcesses = 512
	}
	if copy.Timeout == 0 {
		copy.Timeout = 15 * time.Minute
	}
	return &copy
}

func validateExecutorConfig(config *Config) error {
	if config.BuilderImage != projectconfig.DefaultBuildHelperImage && !digestPinnedImage(config.BuilderImage) {
		return fmt.Errorf("builder image must be pinned by sha256 digest")
	}
	if config.MemoryBytes <= 0 || config.MemoryBytes > 1<<50 || config.DiskBytes < 3 || config.DiskBytes > 1<<50 {
		return fmt.Errorf("build memory must be positive and at most 1 PiB; scratch disk must be between 3 bytes and 1 PiB")
	}
	if math.IsNaN(config.CPUCount) || math.IsInf(config.CPUCount, 0) || config.CPUCount < 0.1 || config.CPUCount > 64 {
		return fmt.Errorf("build CPU limit must be between 0.1 and 64")
	}
	if config.MaxProcesses < 1 || config.MaxProcesses > 65536 {
		return fmt.Errorf("build process limit must be between 1 and 65536")
	}
	if config.Timeout < time.Second || config.Timeout > 24*time.Hour {
		return fmt.Errorf("build timeout must be between 1s and 24h")
	}
	if config.EgressProxy != "" {
		parsed, err := url.Parse(config.EgressProxy)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || strings.TrimSpace(config.EgressProxyToken) == "" || strings.ContainsAny(config.EgressProxyToken, "\r\n\x00") {
			return fmt.Errorf("configured build egress proxy requires a valid upstream URL and token")
		}
	} else if config.EgressProxyToken != "" {
		return fmt.Errorf("build egress proxy token cannot be set without an egress proxy")
	}
	return nil
}

type buildProxyNetworks struct {
	client       *client.Client
	containerID  string
	started      bool
	internalID   string
	egressID     string
	internalName string
}

func (ce *ContainerExecutor) createBuildProxyNetworks(ctx context.Context, build *builds.Build) (*buildProxyNetworks, string, string, error) {
	serverVersion, err := ce.client.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return nil, "", "", fmt.Errorf("read Docker server version for isolated networking: %w", err)
	}
	if !supportsIsolatedGatewayMode(serverVersion.Version) {
		return nil, "", "", fmt.Errorf("proxy-only build networking requires Docker Engine 28.0 or newer")
	}
	randomID := make([]byte, 8)
	if _, err := rand.Read(randomID); err != nil {
		return nil, "", "", fmt.Errorf("create isolated build network identity: %w", err)
	}
	name := "tachyonci-build-" + hex.EncodeToString(randomID)
	resources := &buildProxyNetworks{
		client:       ce.client,
		internalName: name + "-internal",
	}
	labels := map[string]string{"app.kubernetes.io/name": "tachyonci", "tachyonci.build.id": strconv.Itoa(build.ID)}
	ipv4Enabled, ipv6Disabled := true, false
	internal, err := ce.client.NetworkCreate(ctx, resources.internalName, isolatedBuildNetworkOptions(labels))
	if err != nil {
		return nil, "", "", fmt.Errorf("create isolated build network: %w", err)
	}
	resources.internalID = internal.ID
	egress, err := ce.client.NetworkCreate(ctx, name+"-egress", client.NetworkCreateOptions{Driver: "bridge", EnableIPv4: &ipv4Enabled, EnableIPv6: &ipv6Disabled, Labels: labels})
	if err != nil {
		return nil, "", "", errors.Join(fmt.Errorf("create build proxy egress network: %w", err), resources.cleanup())
	}
	resources.egressID = egress.ID
	if err := ce.pullImage(ctx, ce.config.BuilderImage); err != nil {
		return nil, "", "", errors.Join(fmt.Errorf("pull build proxy image: %w", err), resources.cleanup())
	}
	proxyConfig := &container.Config{
		Image:      ce.config.BuilderImage,
		Entrypoint: []string{"/tachyonci-build-proxy"},
		Env: []string{
			"TACHYONCI_BUILD_PROXY_UPSTREAM=" + ce.config.EgressProxy,
			"TACHYONCI_BUILD_PROXY_TOKEN=" + ce.config.EgressProxyToken,
		},
		User:       "65532:65532",
		WorkingDir: "/",
	}
	proxyProcesses := int64(32)
	initContainer := true
	proxyHostConfig := &container.HostConfig{
		NetworkMode:    container.NetworkMode(name + "-egress"),
		ReadonlyRootfs: true,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		PidsLimit:      &proxyProcesses,
		Memory:         128 << 20,
		MemorySwap:     128 << 20,
		NanoCPUs:       250_000_000,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=16m,uid=65532,gid=65532"},
		Init:           &initContainer,
	}
	proxy, err := ce.client.ContainerCreate(ctx, client.ContainerCreateOptions{Config: proxyConfig, HostConfig: proxyHostConfig, Name: name + "-proxy"})
	if err != nil {
		return nil, "", "", errors.Join(fmt.Errorf("create build proxy container: %w", err), resources.cleanup())
	}
	resources.containerID = proxy.ID
	if err := copyExecutableIntoContainer(ctx, ce.client, proxy.ID); err != nil {
		return nil, "", "", errors.Join(fmt.Errorf("prepare build proxy container: %w", err), resources.cleanup())
	}
	if _, err := ce.client.NetworkConnect(ctx, resources.internalID, client.NetworkConnectOptions{Container: proxy.ID, EndpointConfig: &network.EndpointSettings{Aliases: []string{"tachyonci-build-proxy"}}}); err != nil {
		return nil, "", "", errors.Join(fmt.Errorf("connect build proxy to private network: %w", err), resources.cleanup())
	}
	if _, err := ce.client.ContainerStart(ctx, proxy.ID, client.ContainerStartOptions{}); err != nil {
		return nil, "", "", errors.Join(fmt.Errorf("start build proxy container: %w", err), resources.cleanup())
	}
	resources.started = true
	inspection, err := ce.client.ContainerInspect(ctx, proxy.ID, client.ContainerInspectOptions{})
	if err != nil {
		return nil, "", "", errors.Join(fmt.Errorf("inspect build proxy container: %w", err), resources.cleanup())
	}
	if inspection.Container.State == nil || !inspection.Container.State.Running || inspection.Container.NetworkSettings == nil {
		return nil, "", "", errors.Join(fmt.Errorf("build proxy container did not remain running"), resources.cleanup())
	}
	endpoint := inspection.Container.NetworkSettings.Networks[resources.internalName]
	if endpoint == nil || !endpoint.IPAddress.IsValid() {
		return nil, "", "", errors.Join(fmt.Errorf("build proxy has no address on its private network"), resources.cleanup())
	}
	proxyAddress := endpoint.IPAddress.String()
	return resources, "http://" + net.JoinHostPort(proxyAddress, "3128"), proxyAddress, nil
}

func supportsIsolatedGatewayMode(version string) bool {
	majorVersion, _, _ := strings.Cut(strings.TrimPrefix(version, "v"), ".")
	major, err := strconv.Atoi(majorVersion)
	return err == nil && major >= 28
}

func isolatedBuildNetworkOptions(labels map[string]string) client.NetworkCreateOptions {
	ipv4Enabled, ipv6Disabled := true, false
	return client.NetworkCreateOptions{
		Driver: "bridge", Internal: true, EnableIPv4: &ipv4Enabled, EnableIPv6: &ipv6Disabled,
		Options: map[string]string{
			"com.docker.network.bridge.gateway_mode_ipv4":    "isolated",
			"com.docker.network.bridge.enable_ip_masquerade": "false",
		},
		Labels: labels,
	}
}

func buildDNSForwarders(proxyAddress string) []netip.Addr {
	if proxyAddress == "" {
		return nil
	}
	address, err := netip.ParseAddr(proxyAddress)
	if err != nil {
		return nil
	}
	return []netip.Addr{address}
}

func copyExecutableIntoContainer(ctx context.Context, dockerClient *client.Client, containerID string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve server executable: %w", err)
	}
	data, err := os.ReadFile(executable)
	if err != nil {
		return fmt.Errorf("read server executable: %w", err)
	}
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	if err := writer.WriteHeader(&tar.Header{Name: "tachyonci-build-proxy", Mode: 0o555, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
		return fmt.Errorf("archive server executable: %w", err)
	}
	if _, err := writer.Write(data); err != nil {
		return fmt.Errorf("archive server executable: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish server executable archive: %w", err)
	}
	if _, err := dockerClient.CopyToContainer(ctx, containerID, client.CopyToContainerOptions{DestinationPath: "/", Content: &archive}); err != nil {
		return fmt.Errorf("copy server executable: %w", err)
	}
	return nil
}

func (resources *buildProxyNetworks) cleanup() error {
	var cleanupErrors []error
	cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelCleanup()
	if resources.containerID != "" {
		if resources.started {
			_, _ = resources.client.ContainerStop(cleanupCtx, resources.containerID, client.ContainerStopOptions{})
		}
		_, removeErr := resources.client.ContainerRemove(cleanupCtx, resources.containerID, client.ContainerRemoveOptions{Force: true})
		if removeErr != nil && !cerrdefs.IsNotFound(removeErr) {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("remove build proxy: %w", removeErr))
		}
	}
	for _, networkID := range []string{resources.internalID, resources.egressID} {
		if networkID == "" {
			continue
		}
		if _, err := resources.client.NetworkRemove(cleanupCtx, networkID, client.NetworkRemoveOptions{}); err != nil && !cerrdefs.IsNotFound(err) {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("remove build proxy network: %w", err))
		}
	}
	return errors.Join(cleanupErrors...)
}

// Execute runs a build in a container
func (ce *ContainerExecutor) Execute(ctx context.Context, build *builds.Build) (resultErr error) {
	if build == nil {
		return fmt.Errorf("build is required")
	}
	log.Printf("Starting isolated container execution for build #%d", build.BuildNumber)
	if err := ce.executeRestrictedBuild(ctx, build); err != nil {
		return fmt.Errorf("restricted build #%d: %w", build.BuildNumber, err)
	}
	log.Printf("Build #%d completed successfully", build.BuildNumber)
	return nil
}

func buildOperationError(ctx context.Context, operation string, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("build exceeded its configured time limit during %s: %w", operation, context.DeadlineExceeded)
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func checkWorkspaceSize(workspacePath string, limit int64) error {
	var total int64
	err := filepath.WalkDir(workspacePath, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		if total > limit {
			return fmt.Errorf("%w: cloned repository exceeds its configured workspace limit", ErrDiskLimit)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}

// determineImage determines which container image to use
func (ce *ContainerExecutor) determineImage(build *builds.Build, projectConfig *detection.ProjectConfig) string {
	return withBuildDefaults(ce.config).BuilderImage
}

// pullImage pulls the container image if not present
func (ce *ContainerExecutor) pullImage(ctx context.Context, imageName string) error {
	if !digestPinnedImage(imageName) {
		return fmt.Errorf("builder image must be pinned by sha256 digest")
	}
	if _, err := ce.client.ImageInspect(ctx, imageName); err == nil {
		return nil
	} else if !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("inspect pinned builder image: %w", err)
	}
	log.Printf("Pulling image: %s", imageName)

	reader, err := ce.client.ImagePull(ctx, imageName, client.ImagePullOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = reader.Close() }()

	// Read pull output to ensure it completes
	_, err = io.Copy(io.Discard, reader)
	return err
}

// runContainer creates and runs the build container
func (ce *ContainerExecutor) runContainer(ctx context.Context, build *builds.Build, workspacePath, imageName string, projectConfig *detection.ProjectConfig) (resultErr error) {
	log.Printf("Creating container for build #%d", build.BuildNumber)
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 65532, 65532
	}
	if err := prepareBuildWorkspace(workspacePath, uid, gid); err != nil {
		return fmt.Errorf("secure build workspace ownership: %w", err)
	}
	buildCtx := ctx

	// Container configuration
	environment, err := ce.buildEnvironment(build, projectConfig)
	if err != nil {
		return err
	}
	networkMode := container.NetworkMode("none")
	proxyDNS := ""
	if ce.config.EgressProxy != "" {
		proxyNetworks, proxyURL, proxyDNSAddress, err := ce.createBuildProxyNetworks(buildCtx, build)
		if err != nil {
			return fmt.Errorf("configure build egress proxy: %w", err)
		}
		defer func() {
			if err := proxyNetworks.cleanup(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("clean up build proxy: %w", err))
			}
		}()
		networkMode = container.NetworkMode(proxyNetworks.internalName)
		proxyDNS = proxyDNSAddress
		environment = append(environment,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"ALL_PROXY="+proxyURL,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"all_proxy="+proxyURL,
			"NO_PROXY=",
			"no_proxy=",
		)
	}
	buildCommand := ce.buildCommands(build, projectConfig)
	readyMarker, err := newBuildReadyMarker()
	if err != nil {
		return fmt.Errorf("generate build workspace ready marker: %w", err)
	}
	containerConfig := &container.Config{
		Image:      imageName,
		WorkingDir: "/workspace",
		User:       strconv.Itoa(uid) + ":" + strconv.Itoa(gid),
		Cmd: append([]string{
			"/bin/sh", "-c",
			`while [ ! -e "$1" ]; do sleep 0.05; done; rm -f "$1"; shift; exec "$@"`,
			"tachyonci", readyMarker,
		}, buildCommand...),
		Env: environment,
	}
	volumeName, err := newBuildWorkspaceVolumeName(build.ID)
	if err != nil {
		return fmt.Errorf("generate bounded build workspace name: %w", err)
	}
	// Build commands run without network access or elevated container privileges.
	initContainer := true
	maxProcesses := ce.config.MaxProcesses
	hostConfig := &container.HostConfig{
		StorageOpt: map[string]string{"size": strconv.FormatInt(ce.config.DiskBytes, 10)},
		Resources: container.Resources{
			Memory:     ce.config.MemoryBytes,
			MemorySwap: ce.config.MemoryBytes,
			NanoCPUs:   int64(ce.config.CPUCount * 1_000_000_000),
			PidsLimit:  &maxProcesses,
		},
		AutoRemove:  true,
		NetworkMode: networkMode,
		DNS:         buildDNSForwarders(proxyDNS),
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges:true"},
		Init:        &initContainer,
		ShmSize:     64 << 20,
		LogConfig:   container.LogConfig{Type: "json-file", Config: map[string]string{"max-size": "10m", "max-file": "1"}},
	}

	// Create container
	resp, err := ce.client.ContainerCreate(buildCtx, client.ContainerCreateOptions{
		Config: containerConfig, HostConfig: hostConfig, Name: volumeName + "-runner",
	})
	if err != nil {
		return fmt.Errorf("failed to create container: %w", err)
	}

	containerID := resp.ID
	defer func() {
		removeCtx, removeCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer removeCancel()
		if _, err := ce.client.ContainerRemove(removeCtx, containerID, client.ContainerRemoveOptions{Force: true}); err != nil && !cerrdefs.IsNotFound(err) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove build container: %w", err))
		}
	}()
	defer func() {
		if buildCtx.Err() != nil {
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer stopCancel()
			_, _ = ce.client.ContainerStop(stopCtx, containerID, client.ContainerStopOptions{})
		}
	}()
	if _, err := ce.client.ContainerStart(buildCtx, containerID, client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("failed to start waiting build container: %w", err)
	}
	if err := copyWorkspaceIntoContainer(buildCtx, ce.client, containerID, workspacePath, readyMarker); err != nil {
		if isDiskLimitError(err) {
			return fmt.Errorf("%w: build workspace exceeded its %d-byte limit: %v", ErrDiskLimit, ce.config.DiskBytes, err)
		}
		return fmt.Errorf("stage repository in bounded build workspace: %w", err)
	}
	log.Printf("Created container %s for build #%d", containerID[:12], build.BuildNumber)

	// Stream logs
	if err := ce.streamLogs(buildCtx, containerID, build); err != nil {
		log.Printf("Warning: failed to stream logs: %v", err)
	}
	if buildLogHasDiskLimit(build) {
		return fmt.Errorf("%w: build workspace or temporary storage reached its configured limit", ErrDiskLimit)
	}

	// Wait for container to finish
	wait := ce.client.ContainerWait(buildCtx, containerID, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	select {
	case err := <-wait.Error:
		if err != nil {
			if buildCtx.Err() != nil {
				return fmt.Errorf("build container exceeded its configured time limit: %w", buildCtx.Err())
			}
			return fmt.Errorf("container wait error: %w", err)
		}
	case status := <-wait.Result:
		if status.StatusCode != 0 {
			if buildLogHasDiskLimit(build) {
				return fmt.Errorf("%w: build workspace or temporary storage reached its configured limit", ErrDiskLimit)
			}
			return fmt.Errorf("container exited with status %d", status.StatusCode)
		}
	}
	if err := buildCtx.Err(); err != nil {
		return fmt.Errorf("build container exceeded its configured time limit: %w", err)
	}

	return nil
}

func newBuildWorkspaceVolumeName(buildID int) (string, error) {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("tachyonci-build-%d-%s", buildID, hex.EncodeToString(suffix[:])), nil
}

func newBuildReadyMarker() (string, error) {
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	return ".tachyonci-ready-" + hex.EncodeToString(suffix[:]), nil
}

func copyWorkspaceIntoContainer(ctx context.Context, dockerClient *client.Client, containerID, workspacePath, readyMarker string) error {
	reader, writer := io.Pipe()
	copyResult := make(chan error, 1)
	go func() {
		_, err := dockerClient.CopyToContainer(ctx, containerID, client.CopyToContainerOptions{DestinationPath: "/workspace", Content: reader})
		_ = reader.CloseWithError(err)
		copyResult <- err
	}()
	archiveErr := writeWorkspaceArchive(writer, workspacePath, readyMarker)
	if archiveErr != nil {
		_ = writer.CloseWithError(archiveErr)
	} else if err := writer.Close(); err != nil {
		archiveErr = err
	}
	copyErr := <-copyResult
	if copyErr != nil && isDiskLimitError(copyErr) {
		return copyErr
	}
	if archiveErr != nil {
		return archiveErr
	}
	return copyErr
}

func writeWorkspaceArchive(destination io.Writer, root, readyMarker string) error {
	archive := tar.NewWriter(destination)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if relative == "." {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(relative)
		if info.Mode()&os.ModeSymlink != 0 {
			header.Linkname, err = os.Readlink(path)
			if err != nil {
				return err
			}
		}
		if err := archive.WriteHeader(header); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(archive, file)
		closeErr := file.Close()
		return errors.Join(copyErr, closeErr)
	})
	if err == nil && readyMarker != "" {
		err = archive.WriteHeader(&tar.Header{Name: readyMarker, Mode: 0o600, Typeflag: tar.TypeReg})
	}
	return errors.Join(err, archive.Close())
}

func isDiskLimitError(err error) bool {
	message := strings.ToLower(fmt.Sprint(err))
	return strings.Contains(message, "no space left on device") || strings.Contains(message, "enospc")
}

func buildLogHasDiskLimit(build *builds.Build) bool {
	logPath := build.LogPath
	if logPath == "" {
		logPath = filepath.Join(paths.LogDir(), "builds", fmt.Sprintf("build-%d.log", build.ID))
	}
	file, err := os.Open(logPath)
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	buffer := make([]byte, 32*1024)
	previous := ""
	for {
		count, err := file.Read(buffer)
		chunk := previous + strings.ToLower(string(buffer[:count]))
		if strings.Contains(chunk, "no space left on device") || strings.Contains(chunk, "enospc") {
			return true
		}
		if len(chunk) > 32 {
			previous = chunk[len(chunk)-32:]
		} else {
			previous = chunk
		}
		if err != nil {
			return false
		}
	}
}

func prepareBuildWorkspace(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := os.Lchown(path, uid, gid); err != nil {
			return err
		}
		return nil
	})
}

// buildCommands generates the command to run in the container
func (ce *ContainerExecutor) buildCommands(build *builds.Build, projectConfig *detection.ProjectConfig) []string {
	// Use explicitly configured commands first
	if build.BuildCommands != "" {
		return []string{"/bin/sh", "-c", build.BuildCommands}
	}

	// Use parsed pipeline commands
	if projectConfig != nil && projectConfig.Pipeline != nil {
		commands := ce.extractPipelineCommands(projectConfig.Pipeline)
		if len(commands) > 0 {
			commandStr := strings.Join(commands, " && ")
			log.Printf("Using parsed pipeline commands from %s (%d commands)", projectConfig.PipelineFormat, len(commands))
			return []string{"/bin/sh", "-c", commandStr}
		}
		log.Printf("Parsed pipeline contains no executable commands; failing closed")
		return []string{"/bin/sh", "-c", "false"}
	}

	// Use detected commands
	if projectConfig != nil && len(projectConfig.BuildCommands) > 0 {
		commands := strings.Join(projectConfig.BuildCommands, " && ")
		log.Printf("Using detected build commands (%d commands)", len(projectConfig.BuildCommands))
		return []string{"/bin/sh", "-c", commands}
	}

	log.Printf("No executable build commands were configured; failing closed")
	return []string{"/bin/sh", "-c", "false"}
}

// extractPipelineCommands extracts all commands from a parsed pipeline
func (ce *ContainerExecutor) extractPipelineCommands(p *pipeline.Pipeline) []string {
	var commands []string
	if p == nil {
		return commands
	}
	for _, stage := range p.Stages {
		for _, job := range stage.Jobs {
			commands = append(commands, job.Commands...)
		}
	}

	return commands
}

// buildEnvironment generates environment variables for the container
func (ce *ContainerExecutor) buildEnvironment(build *builds.Build, projectConfig *detection.ProjectConfig) ([]string, error) {
	env := []string{
		"CI=true",
		"PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin",
		"HOME=/tmp",
		"GOPATH=/tmp/go",
		"GOCACHE=/tmp/go-build",
		fmt.Sprintf("BUILD_ID=%d", build.ID),
		fmt.Sprintf("BUILD_NUMBER=%d", build.BuildNumber),
		fmt.Sprintf("PROJECT_ID=%d", build.ProjectID),
		fmt.Sprintf("COMMIT_SHA=%s", build.CommitSHA),
		fmt.Sprintf("BRANCH=%s", build.Branch),
	}

	values := make(map[string]string)
	if projectConfig != nil && projectConfig.Environment != nil {
		for key, value := range projectConfig.Environment {
			values[key] = value
		}
	}
	if projectConfig != nil && projectConfig.Pipeline != nil {
		for key, value := range projectConfig.Pipeline.Environment {
			if _, reserved := reservedBuildEnvironment[key]; !reserved {
				values[key] = value
			}
		}
	}
	keys := make([]string, 0, len(values))
	for key, value := range values {
		if !validBuildEnvironmentName(key) || strings.ContainsRune(value, '\x00') {
			return nil, fmt.Errorf("pipeline contains an invalid environment variable")
		}
		if _, reserved := reservedBuildEnvironment[key]; !reserved {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		env = append(env, fmt.Sprintf("%s=%s", key, values[key]))
	}
	return env, nil
}

func validBuildEnvironmentName(name string) bool {
	if name == "" {
		return false
	}
	for index, char := range name {
		if char != '_' && (char < 'A' || char > 'Z') && (char < 'a' || char > 'z') && (index <= 0 || char < '0' || char > '9') {
			return false
		}
	}
	return true
}

// streamLogs streams container logs to a file
func (ce *ContainerExecutor) streamLogs(ctx context.Context, containerID string, build *builds.Build) error {
	// Create log file
	logPath := build.LogPath
	if logPath == "" {
		logPath = filepath.Join(paths.LogDir(), "builds", fmt.Sprintf("build-%d.log", build.ID))
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return fmt.Errorf("create build log directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(logPath), 0o700); err != nil {
		return fmt.Errorf("secure build log directory: %w", err)
	}

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := logFile.Chmod(0o600); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("secure build log: %w", err)
	}
	defer func() { _ = logFile.Close() }()

	// Stream logs from container
	reader, err := ce.client.ContainerLogs(ctx, containerID, client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     true,
		Timestamps: true,
	})
	if err != nil {
		return err
	}
	defer func() { _ = reader.Close() }()

	// Copy logs to file
	limitedLog := &limitedBuildLogWriter{writer: logFile, limit: 10 << 20}
	if err := copyDockerLogs(limitedLog, reader); err != nil {
		return err
	}
	return limitedLog.close()
}

type limitedBuildLogWriter struct {
	writer    io.Writer
	written   int64
	seen      int64
	pending   []byte
	limit     int64
	truncated bool
}

func (w *limitedBuildLogWriter) Write(data []byte) (int, error) {
	originalLength := len(data)
	if originalLength == 0 {
		return 0, nil
	}
	const marker = "\n[build output truncated]\n"
	if w.truncated || w.limit <= 0 {
		w.truncated = true
		return originalLength, nil
	}
	remaining := w.limit - w.seen
	accepted := len(data)
	if int64(accepted) > remaining {
		accepted = int(remaining)
		w.truncated = true
	}
	if accepted == 0 {
		return originalLength, nil
	}
	w.seen += int64(accepted)
	w.pending = append(w.pending, data[:accepted]...)
	reserve := len(marker)
	if int64(reserve) > w.limit {
		reserve = 0
	}
	spill := len(w.pending) - reserve
	if spill > 0 {
		written, err := w.writer.Write(w.pending[:spill])
		w.written += int64(written)
		w.pending = w.pending[written:]
		if err != nil {
			return originalLength, err
		}
		if written != spill {
			return originalLength, io.ErrShortWrite
		}
	}
	return originalLength, nil
}

func (w *limitedBuildLogWriter) close() error {
	const marker = "\n[build output truncated]\n"
	if w.truncated {
		w.pending = nil
		if w.limit < int64(len(marker)) || w.written+int64(len(marker)) > w.limit {
			return nil
		}
		_, err := io.WriteString(w.writer, marker)
		return err
	}
	_, err := w.writer.Write(w.pending)
	return err
}

func copyDockerLogs(destination io.Writer, source io.Reader) error {
	_, err := stdcopy.StdCopy(destination, destination, source)
	return err
}

func digestPinnedImage(imageName string) bool {
	if len(imageName) == len("sha256:")+64 && strings.HasPrefix(imageName, "sha256:") {
		for _, character := range imageName[len("sha256:"):] {
			if character < '0' || (character > '9' && character < 'a') || character > 'f' {
				return false
			}
		}
		return true
	}
	separator := strings.LastIndex(imageName, "@sha256:")
	if separator <= 0 || len(imageName)-separator != len("@sha256:")+64 {
		return false
	}
	for _, character := range imageName[separator+len("@sha256:"):] {
		if character < '0' || (character > '9' && character < 'a') || character > 'f' {
			return false
		}
	}
	return true
}

// Close closes the Docker client
func (ce *ContainerExecutor) Close() error {
	if ce.client != nil {
		return ce.client.Close()
	}
	return nil
}

// HealthCheck checks if Docker is available
func (ce *ContainerExecutor) HealthCheck(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	_, err := ce.client.Ping(ctx, client.PingOptions{})
	return err
}
