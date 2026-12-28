package executor

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/client"

	projectconfig "github.com/webappsgo/tachyonci/src/config"
)

var buildHelperLabels = map[string]string{
	"io.github.webappsgo.tachyonci.build-helper.trivy.version":       "0.77.0",
	"io.github.webappsgo.tachyonci.build-helper.trivy.digest":        "sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
	"io.github.webappsgo.tachyonci.build-helper.gitleaks.version":    "8.30.1",
	"io.github.webappsgo.tachyonci.build-helper.gitleaks.digest":     "sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
	"io.github.webappsgo.tachyonci.build-helper.syft.version":        "1.57.2",
	"io.github.webappsgo.tachyonci.build-helper.syft.digest":         "sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a",
	"io.github.webappsgo.tachyonci.build-helper.go-licenses.version": "2.0.1",
}

func resolveBuildHelperImage(ctx context.Context, dockerClient *client.Client, image string) (string, error) {
	if image == projectconfig.DefaultBuildHelperImage {
		inspection, err := dockerClient.ImageInspect(ctx, image)
		if err != nil {
			if errdefs.IsNotFound(err) {
				return "", fmt.Errorf("required restricted build helper is not installed; run `make docker` on this host to build and verify the helper image")
			}
			return "", fmt.Errorf("inspect restricted build helper: %w", err)
		}
		if err := verifyBuildHelperLabels(inspection.Config.Labels); err != nil {
			return "", err
		}
		return inspection.ID, nil
	}
	if !digestPinnedImage(image) {
		return "", fmt.Errorf("build helper image must be digest-pinned")
	}
	if _, err := dockerClient.ImageInspect(ctx, image); err != nil {
		if !errdefs.IsNotFound(err) {
			return "", fmt.Errorf("inspect pinned build helper: %w", err)
		}
		reader, pullErr := dockerClient.ImagePull(ctx, image, client.ImagePullOptions{})
		if pullErr != nil {
			return "", fmt.Errorf("pull pinned build helper: %w", pullErr)
		}
		_, copyErr := io.Copy(io.Discard, reader)
		closeErr := reader.Close()
		if copyErr != nil || closeErr != nil {
			return "", fmt.Errorf("read pinned build helper pull response: %w", errors.Join(copyErr, closeErr))
		}
	}
	inspection, err := dockerClient.ImageInspect(ctx, image)
	if err != nil {
		return "", fmt.Errorf("inspect pinned build helper: %w", err)
	}
	if err := verifyBuildHelperLabels(inspection.Config.Labels); err != nil {
		return "", err
	}
	return image, nil
}

func verifyBuildHelperLabels(labels map[string]string) error {
	for key, expected := range buildHelperLabels {
		if labels[key] != expected {
			return fmt.Errorf("build helper tool contract mismatch for %s", key)
		}
	}
	return nil
}
