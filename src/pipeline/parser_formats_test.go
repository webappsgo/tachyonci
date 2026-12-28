package pipeline

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseSupportedPipelineFormats(t *testing.T) {
	cases := []struct {
		name     string
		path     string
		format   PipelineFormat
		contents string
		jobName  string
		command  string
	}{
		{"Jenkins", "Jenkinsfile", FormatJenkinsfile, "pipeline {\n  stages {\n    stage('Build') {\n      steps {\n        sh 'echo build'\n      }\n    }\n  }\n}\n", "Build", "echo build"},
		{"CircleCI", ".circleci/config.yml", FormatCircleCI, "jobs:\n  build:\n    docker:\n      - image: golang:test\n    steps:\n      - run: go test ./...\n      - run:\n          command: go vet ./...\n", "build", "go test ./..."},
		{"Travis", ".travis.yml", FormatTravisCI, "language: python\nscript:\n  - pytest\n", "build", "pytest"},
		{"Azure", "azure-pipelines.yml", FormatAzurePipelines, "stages:\n  - stage: verify\n    jobs:\n      - job: tests\n        steps:\n          - script: go test ./...\n", "tests", "go test ./..."},
		{"Bitbucket", "bitbucket-pipelines.yml", FormatBitbucketPipelines, "pipelines:\n  default:\n    - step:\n        name: tests\n        script:\n          - go test ./...\n", "tests", "go test ./..."},
		{"Drone", ".drone.yml", FormatDroneCI, "steps:\n  - name: tests\n    image: golang:test\n    commands:\n      - go test ./...\n", "tests", "go test ./..."},
		{"Buildkite", "buildkite.yml", FormatBuildkite, "steps:\n  - label: tests\n    command:\n      - go test ./...\n      - go vet ./...\n", "tests", "go test ./..."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			path := filepath.Join(repo, tc.path)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			parser := NewParser()
			if got := parser.DetectFormat(repo); got != tc.format {
				t.Fatalf("DetectFormat() = %q, want %q", got, tc.format)
			}
			got, err := parser.Parse(repo)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if len(got.Stages) != 1 || len(got.Stages[0].Jobs) != 1 {
				t.Fatalf("parsed stages = %#v", got.Stages)
			}
			job := got.Stages[0].Jobs[0]
			if job.Name != tc.jobName || len(job.Commands) == 0 || job.Commands[0] != tc.command {
				t.Fatalf("parsed job = %#v", job)
			}
		})
	}
}

func TestParseBuildkiteFallbackAndTravisStringCommand(t *testing.T) {
	t.Run("Buildkite fallback path", func(t *testing.T) {
		repo := t.TempDir()
		path := filepath.Join(repo, ".buildkite", "pipeline.yml")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("steps:\n  - label: release\n    command: publish\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := NewParser().parseBuildkite(repo)
		if err != nil || len(got.Stages) != 1 || !reflect.DeepEqual(got.Stages[0].Jobs[0].Commands, []string{"publish"}) {
			t.Fatalf("Parse() = (%#v, %v)", got, err)
		}
	})

	t.Run("Travis scalar script and unknown language", func(t *testing.T) {
		repo := t.TempDir()
		if err := os.WriteFile(filepath.Join(repo, ".travis.yml"), []byte("language: elixir\nscript: mix test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := NewParser().Parse(repo)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		job := got.Stages[0].Jobs[0]
		if job.Container != "ubuntu:22.04" || !reflect.DeepEqual(job.Commands, []string{"mix test"}) {
			t.Fatalf("Travis job = %#v", job)
		}
	})
}
