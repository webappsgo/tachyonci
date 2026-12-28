package executor

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/moby/moby/client"
)

func TestDockerStorageQuotaProbeRequiresENOSPC(t *testing.T) {
	if os.Getenv("TACHYONCI_DOCKER_INTEGRATION") != "1" {
		t.Skip("set TACHYONCI_DOCKER_INTEGRATION=1 to use the configured Docker daemon")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dockerClient, err := client.New(client.FromEnv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dockerClient.Close() }()
	executor := &ContainerExecutor{
		client: dockerClient,
		config: &Config{BuilderImage: "alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"},
	}
	if err := executor.pullImage(ctx, executor.config.BuilderImage); err != nil {
		t.Fatal(err)
	}
	if err := executor.probeDiskQuota(ctx); err != nil {
		t.Fatalf("disk quota probe failed: %v", err)
	}
}
