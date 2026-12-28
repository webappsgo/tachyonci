package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"

	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/detection"
	"github.com/webappsgo/tachyonci/src/git"
	"github.com/webappsgo/tachyonci/src/security"
)

const (
	internalBuildStepArgument = "--internal-build-step"
	buildStepRequestLimit     = 1 << 20
	buildStepResultLimit      = 1 << 20
	buildCommandOutputLimit   = 512 << 10
	buildWorkspacePath        = "/workspace"
	buildScannerDBPath        = "/scanner-db"
)

type BuildStepRequest struct {
	Build      *builds.Build        `json:"build"`
	ProxyURL   string               `json:"proxy_url,omitempty"`
	DiskLimit  int64                `json:"disk_limit"`
	Timeout    time.Duration        `json:"timeout"`
	ScanConfig *security.ScanConfig `json:"scan_config"`
}

type BuildStepResult struct {
	Step     string                       `json:"step"`
	Status   string                       `json:"status"`
	Reason   string                       `json:"reason,omitempty"`
	Output   string                       `json:"output,omitempty"`
	Detected *detection.ProjectConfig     `json:"detected,omitempty"`
	Scan     *security.CompleteScanResult `json:"scan,omitempty"`
}

// RunInternalBuildStep executes the server-controlled build protocol inside
// the restricted helper container and emits one bounded JSON object per step.
func RunInternalBuildStep(requestPath string) error {
	request, err := readBuildStepRequest(requestPath)
	if err != nil {
		return emitBuildStepResult(BuildStepResult{Step: "request", Status: "failed", Reason: "invalid_request"}, err)
	}
	if request.Build == nil || request.DiskLimit <= 0 || request.Timeout < time.Second {
		return emitBuildStepResult(BuildStepResult{Step: "request", Status: "failed", Reason: "invalid_request"}, errors.New("invalid build step request"))
	}
	if err := configureBuildHelperEnvironment(request.ProxyURL); err != nil {
		return emitBuildStepResult(BuildStepResult{Step: "request", Status: "failed", Reason: "invalid_environment"}, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), request.Timeout)
	defer cancel()
	if err := os.MkdirAll(buildWorkspacePath, 0o700); err != nil {
		return emitBuildStepResult(BuildStepResult{Step: "checkout", Status: "failed", Reason: "workspace_unavailable"}, err)
	}
	if err := os.Chmod(buildWorkspacePath, 0o700); err != nil {
		return emitBuildStepResult(BuildStepResult{Step: "checkout", Status: "failed", Reason: "workspace_unavailable"}, err)
	}
	if err := git.ValidatePublicHTTPSURL(request.Build.RepositoryURL); err != nil {
		return emitBuildStepResult(BuildStepResult{Step: "checkout", Status: "failed", Reason: "repository_url_rejected"}, err)
	}
	_, cloneErr := git.ClonePublicHTTPS(ctx, buildWorkspacePath, git.CloneOptions{
		URL: request.Build.RepositoryURL, Branch: request.Build.Branch,
		CommitSHA: request.Build.CommitSHA, Depth: 1, MaxBytes: request.DiskLimit,
		ProxyURL: request.ProxyURL,
	})
	if cloneErr != nil {
		reason := "checkout_failed"
		if errors.Is(cloneErr, git.ErrCloneResponseLimit) {
			reason = builds.FailureReasonDiskLimit
		}
		return emitBuildStepResult(BuildStepResult{Step: "checkout", Status: "failed", Reason: reason}, errors.New("repository checkout failed"))
	}
	if err := emitBuildStepResult(BuildStepResult{Step: "checkout", Status: "success"}, nil); err != nil {
		return err
	}
	projectConfig, err := detection.NewDetector().Detect(buildWorkspacePath)
	if err != nil {
		return emitBuildStepResult(BuildStepResult{Step: "detect", Status: "failed", Reason: "pipeline_invalid"}, errors.New("project detection or pipeline parsing failed"))
	}
	if err := emitBuildStepResult(BuildStepResult{Step: "detect", Status: "success", Detected: projectConfig}, nil); err != nil {
		return err
	}
	executor := &ContainerExecutor{}
	commands := executor.buildCommands(request.Build, projectConfig)
	if len(commands) < 3 || commands[0] != "/bin/sh" || commands[1] != "-c" || commands[2] == "false" {
		return emitBuildStepResult(BuildStepResult{Step: "build", Status: "failed", Reason: "no_build_commands"}, errors.New("no executable build commands were detected"))
	}
	environment, err := executor.buildEnvironment(request.Build, projectConfig)
	if err != nil {
		return emitBuildStepResult(BuildStepResult{Step: "build", Status: "failed", Reason: "invalid_environment"}, errors.New("pipeline environment is invalid"))
	}
	if request.ProxyURL != "" {
		environment = append(environment,
			"HTTP_PROXY="+request.ProxyURL, "HTTPS_PROXY="+request.ProxyURL,
			"ALL_PROXY="+request.ProxyURL, "http_proxy="+request.ProxyURL,
			"https_proxy="+request.ProxyURL, "all_proxy="+request.ProxyURL,
			"NO_PROXY=", "no_proxy=",
		)
	}
	command := exec.CommandContext(ctx, commands[0], commands[1:]...)
	command.Dir = buildWorkspacePath
	command.Env = environment
	commandOutput := &boundedCommandOutput{limit: buildCommandOutputLimit}
	command.Stdout = commandOutput
	command.Stderr = commandOutput
	commandErr := command.Run()
	if commandOutput.overflow {
		return emitBuildStepResult(BuildStepResult{Step: "build", Status: "failed", Reason: "result_too_large"}, errors.New("build command output exceeded the per-step limit"))
	}
	if commandErr != nil {
		reason := "command_failed"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = "timeout"
		}
		return emitBuildStepResult(BuildStepResult{Step: "build", Status: "failed", Reason: reason, Output: commandOutput.String()}, errors.New("build command failed"))
	}
	if err := emitBuildStepResult(BuildStepResult{Step: "build", Status: "success", Output: commandOutput.String()}, nil); err != nil {
		return err
	}
	scan, scanErr := security.ScanBuildIsolated(ctx, buildWorkspacePath, buildScannerDBPath, request.ScanConfig)
	if scanErr != nil || scan == nil || scan.Summary == nil || !scan.Summary.Passed {
		return emitBuildStepResult(BuildStepResult{Step: "scan", Status: "failed", Reason: "security_policy_rejected", Scan: scan}, errors.New("required vulnerability, secret, license, or SBOM step failed"))
	}
	if err := emitBuildStepResult(BuildStepResult{Step: "scan", Status: "success", Scan: scan}, nil); err != nil {
		return err
	}
	return nil
}

func configureBuildHelperEnvironment(proxyURL string) error {
	for key, value := range map[string]string{
		"PATH": "/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin",
		"HOME": "/tmp", "GOPATH": "/tmp/go", "GOCACHE": "/tmp/go-build",
	} {
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if proxyURL == "" {
			if err := os.Unsetenv(key); err != nil {
				return err
			}
			continue
		}
		if err := os.Setenv(key, proxyURL); err != nil {
			return err
		}
	}
	if err := os.Setenv("NO_PROXY", ""); err != nil {
		return err
	}
	return os.Setenv("no_proxy", "")
}

func readBuildStepRequest(path string) (*BuildStepRequest, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > buildStepRequestLimit {
		return nil, errors.New("build step request is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	var request BuildStepRequest
	decoder := json.NewDecoder(io.LimitReader(file, buildStepRequestLimit+1))
	if err := decoder.Decode(&request); err != nil {
		return nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("build step request contains trailing data")
	}
	return &request, nil
}

func emitBuildStepResult(result BuildStepResult, cause error) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if len(data) > buildStepResultLimit {
		data, err = json.Marshal(BuildStepResult{Step: result.Step, Status: "failed", Reason: "result_too_large"})
		if err != nil {
			return err
		}
		cause = errors.New("build step result exceeded the per-step limit")
	}
	data = append(data, '\n')
	if _, err := os.Stdout.Write(data); err != nil {
		return err
	}
	return cause
}

type boundedCommandOutput struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (w *boundedCommandOutput) Write(data []byte) (int, error) {
	remaining := w.limit - w.Len()
	if remaining <= 0 {
		w.overflow = true
		return len(data), nil
	}
	if len(data) > remaining {
		w.overflow = true
		data = data[:remaining]
	}
	_, err := w.Buffer.Write(data)
	return len(data), err
}
