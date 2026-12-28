package pipeline

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDetectFormatAndParseGitHubActions(t *testing.T) {
	repo := t.TempDir()
	parser := NewParser()
	if got := parser.DetectFormat(repo); got != FormatUnknown {
		t.Fatalf("DetectFormat(empty repository) = %q, want %q", got, FormatUnknown)
	}
	workflowDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(workflowDir, 0o700); err != nil {
		t.Fatal(err)
	}
	workflow := "jobs:\n  test:\n    runs-on: ubuntu-22.04\n    steps:\n      - run: go test ./...\n      - uses: actions/checkout@v4\n"
	if err := os.WriteFile(filepath.Join(workflowDir, "ci.yml"), []byte(workflow), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := parser.DetectFormat(repo); got != FormatGitHubActions {
		t.Fatalf("DetectFormat() = %q, want %q", got, FormatGitHubActions)
	}
	parsed, err := parser.Parse(repo)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if parsed.Version != "1.0" || len(parsed.Stages) != 1 {
		t.Fatalf("parsed pipeline = %#v", parsed)
	}
	job := parsed.Stages[0].Jobs[0]
	if job.Name != "test" || job.Container != "ubuntu:22.04" || !reflect.DeepEqual(job.Commands, []string{"go test ./..."}) {
		t.Fatalf("parsed job = %#v", job)
	}
}

func TestParseRejectsUnknownFormatAndMalformedWorkflow(t *testing.T) {
	parser := NewParser()
	if _, err := parser.Parse(t.TempDir()); err == nil {
		t.Fatal("Parse() accepted a repository without a supported pipeline")
	}
	repo := t.TempDir()
	workflowDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(workflowDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workflowDir, "ci.yaml"), []byte("jobs: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parser.Parse(repo); err == nil {
		t.Fatal("Parse() accepted malformed workflow YAML")
	}
}

func TestGitHubActionsWorkflowsListsSortedSafeFilesAndResolvesDetail(t *testing.T) {
	repo := t.TempDir()
	workflowDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(workflowDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, job := range map[string]string{"zeta.yml": "zeta", "alpha.yaml": "alpha"} {
		contents := "jobs:\n  " + job + ":\n    runs-on: ubuntu-22.04\n    steps:\n      - run: echo " + job + "\n"
		if err := os.WriteFile(filepath.Join(workflowDir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(t.TempDir(), "outside.yml")
	if err := os.WriteFile(outside, []byte("jobs: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workflowDir, "linked.yml")); err != nil {
		t.Fatal(err)
	}

	parser := NewParser()
	workflows, err := parser.GitHubActionsWorkflows(repo)
	if err != nil {
		t.Fatalf("GitHubActionsWorkflows() error = %v", err)
	}
	if len(workflows) != 2 || workflows[0].ID != "alpha.yaml" || workflows[1].ID != "zeta.yml" {
		t.Fatalf("workflow IDs = %#v, want [alpha.yaml zeta.yml]", workflows)
	}
	definition, err := parser.ParseGitHubActionsWorkflow(repo, "zeta.yml")
	if err != nil || len(definition.Stages) != 1 || definition.Stages[0].Jobs[0].Name != "zeta" {
		t.Fatalf("ParseGitHubActionsWorkflow() = %#v, %v", definition, err)
	}
	for _, id := range []string{"../outside.yml", `..\\outside.yml`, "linked.yml", "not-a-workflow.txt"} {
		if _, err := parser.ParseGitHubActionsWorkflow(repo, id); err == nil {
			t.Errorf("ParseGitHubActionsWorkflow(%q) succeeded, want rejection", id)
		}
	}
}

func TestGitHubActionsWorkflowsRejectsSymlinkedDirectories(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(repo, ".github")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewParser().GitHubActionsWorkflows(repo); err == nil {
		t.Fatal("GitHubActionsWorkflows() accepted a symlinked .github directory")
	}
}

func TestPipelineDetectionAndParsingRejectSymlinkedConfiguration(t *testing.T) {
	for _, filename := range []string{"Jenkinsfile", ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml"} {
		t.Run(filename, func(t *testing.T) {
			repo := t.TempDir()
			outside := filepath.Join(t.TempDir(), "pipeline.yml")
			if err := os.WriteFile(outside, []byte("pipeline { stages { stage('Build') {} } }\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(repo, filename)
			if err := os.Symlink(outside, link); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			parser := NewParser()
			if got := parser.DetectFormat(repo); got != FormatUnknown {
				t.Fatalf("DetectFormat() = %q, want %q", got, FormatUnknown)
			}
			if _, err := parser.Parse(repo); err == nil {
				t.Fatal("Parse() followed a repository-controlled pipeline symlink")
			}
		})
	}
}

func TestParseGitLabCIStagesJobsAndCommands(t *testing.T) {
	repo := t.TempDir()
	data := "stages: [build, test]\nbuild-job:\n  stage: build\n  image: golang:1.23\n  script: [go build ./...]\ntest-job:\n  stage: test\n  script: [go test ./...]\n"
	if err := os.WriteFile(filepath.Join(repo, ".gitlab-ci.yml"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := NewParser().Parse(repo)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(parsed.Stages) != 2 {
		t.Fatalf("stage count = %d, want 2", len(parsed.Stages))
	}
	if parsed.Stages[0].Name != "build" || len(parsed.Stages[0].Jobs) != 1 {
		t.Fatalf("build stage = %#v", parsed.Stages[0])
	}
	if parsed.Stages[0].Jobs[0].Container != "golang:1.23" || !reflect.DeepEqual(parsed.Stages[0].Jobs[0].Commands, []string{"go build ./..."}) {
		t.Fatalf("build job = %#v", parsed.Stages[0].Jobs[0])
	}
}
