package executor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/moby/client"
	builds "github.com/webappsgo/tachyonci/src/build"
)

func newDockerTestClient(t *testing.T, server *httptest.Server) *client.Client {
	t.Helper()
	host := "tcp://" + strings.TrimPrefix(server.URL, "http://")
	cli, err := client.New(client.WithHost(host), client.WithAPIVersion("1.44"), client.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("NewClientWithOpts() error = %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func TestPullImageConsumesDockerStreamAndReturnsDaemonErrors(t *testing.T) {
	const imageName = "docker.io/library/golang@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Run("success", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1.44/images/") && strings.HasSuffix(r.URL.Path, "/json") {
				http.NotFound(w, r)
				return
			}
			if r.Method != http.MethodPost || r.URL.Path != "/v1.44/images/create" || r.URL.Query().Get("fromImage") != "docker.io/library/golang" || r.URL.Query().Get("tag") != "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
				http.Error(w, fmt.Sprintf("unexpected Docker image pull request: %s %s", r.Method, r.URL.String()), http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte("{\"status\":\"Downloaded\"}\n"))
		}))
		defer server.Close()
		executor := &ContainerExecutor{client: newDockerTestClient(t, server)}
		if err := executor.pullImage(context.Background(), imageName); err != nil {
			t.Fatalf("pullImage() error = %v", err)
		}
	})

	t.Run("daemon rejection", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "image not found", http.StatusNotFound)
		}))
		defer server.Close()
		executor := &ContainerExecutor{client: newDockerTestClient(t, server)}
		if err := executor.pullImage(context.Background(), "docker.io/library/missing@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"); err == nil || !strings.Contains(err.Error(), "image not found") {
			t.Fatalf("pullImage() error = %v, want daemon error", err)
		}
	})
}

func TestContainerExecutorHealthCheckAndClose(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_ping" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("API-Version", "1.44")
		_, _ = w.Write([]byte("OK"))
	}))
	defer server.Close()
	ce := &ContainerExecutor{client: newDockerTestClient(t, server)}
	if err := ce.HealthCheck(context.Background()); err != nil {
		t.Fatalf("HealthCheck() error = %v", err)
	}
	if err := (&ContainerExecutor{}).Close(); err != nil {
		t.Fatalf("Close(nil client) error = %v", err)
	}
}

func TestRunContainerReturnsCreateFailureBeforeStarting(t *testing.T) {
	containerCreateAttempted, workspaceVolumeRequested := false, false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.44/containers/create":
			containerCreateAttempted = true
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "could not read container configuration", http.StatusBadRequest)
				return
			}
			var request struct {
				HostConfig struct {
					StorageOpt map[string]string
				} `json:"HostConfig"`
			}
			if err := json.Unmarshal(body, &request); err != nil || request.HostConfig.StorageOpt["size"] != "4294967296" {
				http.Error(w, "container did not have the configured storage quota", http.StatusBadRequest)
				return
			}
			http.Error(w, "invalid container config", http.StatusBadRequest)
		case r.URL.Path == "/v1.44/volumes/create":
			workspaceVolumeRequested = true
			http.Error(w, "workspace volumes are forbidden", http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	workspace := filepath.Join(t.TempDir(), "build-workspace")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	executor := &ContainerExecutor{client: newDockerTestClient(t, server), config: withBuildDefaults(&Config{})}
	err := executor.runContainer(context.Background(), &builds.Build{BuildNumber: 2}, workspace, "example:test", nil)
	if !containerCreateAttempted || workspaceVolumeRequested || err == nil || !strings.Contains(err.Error(), "failed to create container") {
		t.Fatalf("runContainer() container_create_attempted=%v workspace_volume_requested=%v error=%v", containerCreateAttempted, workspaceVolumeRequested, err)
	}
}

func TestStreamLogsUsesBuildLogPath(t *testing.T) {
	logBody := []byte("build output\n")
	framedLogs := make([]byte, 8+len(logBody))
	framedLogs[0] = 1
	binary.BigEndian.PutUint32(framedLogs[4:8], uint32(len(logBody)))
	copy(framedLogs[8:], logBody)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1.44/containers/container-id/logs" || r.URL.Query().Get("stdout") != "1" || r.URL.Query().Get("stderr") != "1" {
			http.Error(w, "unexpected Docker logs request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(framedLogs)
	}))
	defer server.Close()

	logPath := filepath.Join(t.TempDir(), "configured", "build.log")
	executor := &ContainerExecutor{client: newDockerTestClient(t, server)}
	if err := executor.streamLogs(context.Background(), "container-id", &builds.Build{ID: 42, LogPath: logPath}); err != nil {
		t.Fatalf("streamLogs() error = %v", err)
	}
	got, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", logPath, err)
	}
	if string(got) != string(logBody) {
		t.Fatalf("streamed log = %q, want %q", got, logBody)
	}
}
