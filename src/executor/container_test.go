package executor

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/detection"
	"github.com/webappsgo/tachyonci/src/pipeline"
)

func TestDetermineImagePriority(t *testing.T) {
	const pinned = "registry.example.test/build@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	executor := &ContainerExecutor{config: &Config{BuilderImage: pinned}}
	if got := executor.determineImage(&builds.Build{ContainerImage: pinned}, &detection.ProjectConfig{ContainerImage: "detected:latest"}); got != pinned {
		t.Fatalf("configured immutable image = %q", got)
	}
	if got := executor.determineImage(&builds.Build{ContainerImage: "untrusted:latest"}, &detection.ProjectConfig{}); got != pinned {
		t.Fatalf("build-selected image escaped the pinned helper: %q", got)
	}
	if got := executor.determineImage(&builds.Build{}, &detection.ProjectConfig{ContainerImage: "detected:latest"}); got != pinned {
		t.Fatalf("unpinned detected image did not fall back to configured builder: %q", got)
	}
	if got := (&ContainerExecutor{}).determineImage(&builds.Build{}, nil); got != "local/tachyonci-build-helper:trivy-0.77.0-gitleaks-8.30.1-syft-1.57.2-go-licenses-2.0.1" {
		t.Fatalf("default build helper image = %q", got)
	}
}

func TestDigestPinnedImageValidation(t *testing.T) {
	for _, test := range []struct {
		image string
		valid bool
	}{
		{"registry.example.test/build@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true},
		{"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true},
		{"ubuntu:22.04", false},
		{"ubuntu@sha256:ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789", false},
		{"@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false},
	} {
		if got := digestPinnedImage(test.image); got != test.valid {
			t.Errorf("digestPinnedImage(%q) = %t, want %t", test.image, got, test.valid)
		}
	}
}

func TestBuildDefaultsMatchConfiguredIsolationLimits(t *testing.T) {
	defaults := withBuildDefaults(&Config{})
	if defaults.MemoryBytes != 2<<30 || defaults.CPUCount != 1 || defaults.DiskBytes != 4<<30 || defaults.MaxProcesses != 512 || defaults.Timeout.String() != "15m0s" {
		t.Fatalf("executor build defaults = %+v", defaults)
	}
}

func TestBuildOperationErrorReportsDeadlineAndPreservesCauseOtherwise(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	err := buildOperationError(ctx, "repository checkout", context.DeadlineExceeded)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "repository checkout") {
		t.Fatalf("deadline error = %v", err)
	}

	ctx = context.Background()
	cause := errors.New("registry unavailable")
	err = buildOperationError(ctx, "image pull", cause)
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "image pull") {
		t.Fatalf("operation error = %v", err)
	}
}

func TestCheckWorkspaceSizeEnforcesConfiguredLimit(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "source"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkWorkspaceSize(root, 5); err != nil {
		t.Fatalf("workspace at limit: %v", err)
	}
	if err := checkWorkspaceSize(root, 4); !errors.Is(err, ErrDiskLimit) {
		t.Fatalf("workspace over limit error = %v", err)
	}
}

func TestWriteWorkspaceArchivePreservesFilesAndSymlinks(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "source", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("main.go", filepath.Join(root, "source", "current.go")); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := writeWorkspaceArchive(&archive, root, ".tachyonci-ready-test"); err != nil {
		t.Fatal(err)
	}
	reader := tar.NewReader(bytes.NewReader(archive.Bytes()))
	entries := map[string]string{}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeSymlink {
			entries[header.Name] = header.Linkname
			continue
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		entries[header.Name] = string(data)
	}
	if entries["source/main.go"] != "package main\n" || entries["source/current.go"] != "main.go" || entries[".tachyonci-ready-test"] != "" {
		t.Fatalf("workspace archive entries = %#v", entries)
	}
}

func TestDiskLimitErrorDetectionAndBuildLogLimit(t *testing.T) {
	for _, message := range []string{"write failed: no space left on device", "daemon returned ENOSPC"} {
		if !isDiskLimitError(errors.New(message)) {
			t.Errorf("isDiskLimitError(%q) = false", message)
		}
	}
	if isDiskLimitError(errors.New("permission denied")) {
		t.Fatal("permission error was classified as a disk limit")
	}
	var output bytes.Buffer
	writer := &limitedBuildLogWriter{writer: &output, limit: 4}
	if _, err := writer.Write([]byte("abcdef")); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("gh")); err != nil {
		t.Fatal(err)
	}
	if err := writer.close(); err != nil {
		t.Fatal(err)
	}
	if output.String() != "abcd" || !writer.truncated {
		t.Fatalf("limited build log = %q, truncated=%t", output.String(), writer.truncated)
	}
	const limit = 64
	var markedOutput bytes.Buffer
	markedWriter := &limitedBuildLogWriter{writer: &markedOutput, limit: limit}
	if _, err := markedWriter.Write(bytes.Repeat([]byte("x"), limit+8)); err != nil {
		t.Fatal(err)
	}
	if err := markedWriter.close(); err != nil {
		t.Fatal(err)
	}
	if markedOutput.Len() != limit || !strings.HasSuffix(markedOutput.String(), "[build output truncated]\n") {
		t.Fatalf("truncated log length or marker = %d, %q", markedOutput.Len(), markedOutput.String())
	}
	var completeOutput bytes.Buffer
	completeWriter := &limitedBuildLogWriter{writer: &completeOutput, limit: limit}
	completeLog := bytes.Repeat([]byte("y"), limit)
	if _, err := completeWriter.Write(completeLog); err != nil {
		t.Fatal(err)
	}
	if err := completeWriter.close(); err != nil {
		t.Fatal(err)
	}
	if completeWriter.truncated || !bytes.Equal(completeOutput.Bytes(), completeLog) {
		t.Fatalf("complete log was incorrectly marked as truncated: truncated=%t length=%d", completeWriter.truncated, completeOutput.Len())
	}
}

func TestBuildLogDiskLimitDetectionAcrossReadBoundary(t *testing.T) {
	const phrase = "write failed: no space left on device"
	path := filepath.Join(t.TempDir(), "build.log")
	content := append(bytes.Repeat([]byte("x"), 32*1024-len(phrase)+4), []byte(phrase)...)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if !buildLogHasDiskLimit(&builds.Build{LogPath: path}) {
		t.Fatal("disk-limit phrase split across log reads was not detected")
	}
}

func TestProxyBuildNetworkRequiresIsolatedGatewayAndNoDNSFallback(t *testing.T) {
	for version, expected := range map[string]bool{"27.5.1": false, "28.0.0": true, "28.5.2": true, "29.0.0": true, "unknown": false} {
		if got := supportsIsolatedGatewayMode(version); got != expected {
			t.Errorf("supportsIsolatedGatewayMode(%q) = %t, want %t", version, got, expected)
		}
	}
	options := isolatedBuildNetworkOptions(nil)
	if options.Driver != "bridge" || !options.Internal || options.EnableIPv4 == nil || !*options.EnableIPv4 || options.EnableIPv6 == nil || *options.EnableIPv6 || options.Options["com.docker.network.bridge.gateway_mode_ipv4"] != "isolated" || options.Options["com.docker.network.bridge.enable_ip_masquerade"] != "false" {
		t.Fatalf("private build network options do not isolate the host gateway: %+v", options)
	}
	if got := buildDNSForwarders(""); got != nil {
		t.Fatalf("no-proxy build DNS forwarders = %v", got)
	}
	if got := buildDNSForwarders("172.30.0.8"); !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("172.30.0.8")}) {
		t.Fatalf("proxy-only DNS forwarders = %v", got)
	}
}

func TestCopyDockerLogsStripsMultiplexHeaders(t *testing.T) {
	const payload = "build output\n"
	frame := make([]byte, 8+len(payload))
	frame[0] = 1
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	copy(frame[8:], payload)
	var output bytes.Buffer
	if err := copyDockerLogs(&output, bytes.NewReader(frame)); err != nil {
		t.Fatal(err)
	}
	if output.String() != payload {
		t.Fatalf("decoded logs = %q, want %q", output.String(), payload)
	}
}

func TestBuildCommandsSelectConfiguredDetectedOrDefault(t *testing.T) {
	executor := &ContainerExecutor{}
	configured := executor.buildCommands(&builds.Build{BuildCommands: "make test"}, &detection.ProjectConfig{BuildCommands: []string{"ignored"}})
	if !reflect.DeepEqual(configured, []string{"/bin/sh", "-c", "make test"}) {
		t.Fatalf("configured commands = %#v", configured)
	}
	detected := executor.buildCommands(&builds.Build{}, &detection.ProjectConfig{BuildCommands: []string{"go generate ./...", "go build ./..."}})
	if !reflect.DeepEqual(detected, []string{"/bin/sh", "-c", "go generate ./... && go build ./..."}) {
		t.Fatalf("detected commands = %#v", detected)
	}
	defaultCommand := executor.buildCommands(&builds.Build{}, nil)
	if !reflect.DeepEqual(defaultCommand, []string{"/bin/sh", "-c", "false"}) {
		t.Fatalf("unconfigured build must fail closed, command = %#v", defaultCommand)
	}
}

func TestBuildCommandsUseParsedPipelineStagesAndJobs(t *testing.T) {
	parsed := &pipeline.Pipeline{Stages: []pipeline.Stage{
		{Name: "build", Jobs: []pipeline.Job{{Name: "compile", Commands: []string{"go test ./...", "go build ./..."}}}},
		{Name: "publish", Jobs: []pipeline.Job{{Name: "release", Commands: []string{"make release"}}}},
	}}
	got := (&ContainerExecutor{}).buildCommands(&builds.Build{}, &detection.ProjectConfig{Pipeline: parsed, PipelineFormat: "tachyonci"})
	want := []string{"/bin/sh", "-c", "go test ./... && go build ./... && make release"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pipeline commands = %#v, want %#v", got, want)
	}
}

func TestBuildEnvironmentIncludesBuildAndDetectedValues(t *testing.T) {
	build := &builds.Build{ID: 7, BuildNumber: 12, ProjectID: 3, CommitSHA: "abc123", Branch: "main"}
	env, err := (&ContainerExecutor{}).buildEnvironment(build, &detection.ProjectConfig{Environment: map[string]string{"GOFLAGS": "-trimpath"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"CI=true", "PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin", "HOME=/tmp", "GOPATH=/tmp/go", "GOCACHE=/tmp/go-build", "BUILD_ID=7", "BUILD_NUMBER=12", "PROJECT_ID=3", "COMMIT_SHA=abc123", "BRANCH=main", "GOFLAGS=-trimpath"}
	if !reflect.DeepEqual(env, want) {
		t.Fatalf("build environment = %#v, want %#v", env, want)
	}
}

func TestBuildEnvironmentIncludesPipelineValuesAndProtectsBuildIdentity(t *testing.T) {
	project := &detection.ProjectConfig{
		Environment: map[string]string{"NODE_ENV": "test", "HTTP_PROXY": "http://attacker.invalid:3128", "http_proxy": "http://attacker.invalid:3128"},
		Pipeline: &pipeline.Pipeline{Environment: map[string]string{
			"CI": "false", "BUILD_ID": "forged", "NODE_ENV": "production", "RELEASE_CHANNEL": "stable", "HTTPS_PROXY": "http://attacker.invalid:3128",
		}},
	}
	env, err := (&ContainerExecutor{}).buildEnvironment(&builds.Build{ID: 9}, project)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(env, "\n")
	for _, expected := range []string{"CI=true", "BUILD_ID=9", "NODE_ENV=production", "RELEASE_CHANNEL=stable"} {
		if !strings.Contains(got, expected) {
			t.Errorf("environment omitted %q: %s", expected, got)
		}
	}
	if strings.Contains(got, "CI=false") || strings.Contains(got, "BUILD_ID=forged") || strings.Contains(got, "attacker.invalid") {
		t.Fatalf("pipeline overrode reserved build metadata: %s", got)
	}
}

func TestBuildEnvironmentRejectsInvalidVariableNamesAndNUL(t *testing.T) {
	for _, environment := range []map[string]string{
		{"INVALID=NAME": "value"},
		{"VALID_NAME": "value\x00suffix"},
	} {
		if _, err := (&ContainerExecutor{}).buildEnvironment(&builds.Build{}, &detection.ProjectConfig{Environment: environment}); err == nil {
			t.Errorf("buildEnvironment(%q) accepted invalid environment", environment)
		}
	}
}

func TestContainerExecutorRejectsUnavailableDocker(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
	_, err := NewContainerExecutor(&Config{}, nil)
	if err == nil {
		t.Fatal("NewContainerExecutor() succeeded without an available Docker daemon")
	}
}
