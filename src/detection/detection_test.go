package detection

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeDetectionFixture(t *testing.T, root, name, contents string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create fixture directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write fixture %s: %v", name, err)
	}
}

func TestDetectGoProjectAndGeneratedCommands(t *testing.T) {
	root := t.TempDir()
	writeDetectionFixture(t, root, "go.mod", "module example.test/app\ngo 1.24\nrequire github.com/gin-gonic/gin v1.0.0\n")
	writeDetectionFixture(t, root, "Dockerfile", "FROM scratch\n")
	writeDetectionFixture(t, root, "docker-compose.yaml", "services: {}\n")

	got, err := NewDetector().Detect(root)
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got.Type.Language != "go" || got.Type.LanguageVersion != "1.24" || got.Type.Framework != "gin" || got.Type.BuildTool != "go" {
		t.Fatalf("detected Go project type = %+v", got.Type)
	}
	if !got.Type.HasDockerfile || !got.Type.HasDockerCompose {
		t.Fatalf("Docker files not detected: %+v", got.Type)
	}
	if !reflect.DeepEqual(got.BuildCommands, []string{"go build -v ./..."}) || !reflect.DeepEqual(got.TestCommands, []string{"go test -v ./..."}) {
		t.Fatalf("generated commands = build %v, test %v", got.BuildCommands, got.TestCommands)
	}
	if got.ContainerImage != "" || got.Environment["CGO_ENABLED"] != "0" || got.Environment["GOOS"] != "linux" {
		t.Fatalf("unexpected Go container/environment: image=%q env=%v", got.ContainerImage, got.Environment)
	}
}

func TestDetectNodeAndPythonMetadata(t *testing.T) {
	t.Run("node uses package manager and development dependencies", func(t *testing.T) {
		root := t.TempDir()
		writeDetectionFixture(t, root, "package.json", `{"dependencies":{"react":"1"},"devDependencies":{"vitest":"1"},"engines":{"node":"^20"}}`)
		writeDetectionFixture(t, root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
		got, err := NewDetector().Detect(root)
		if err != nil {
			t.Fatalf("Detect() error = %v", err)
		}
		if got.Type.Language != "javascript" || got.Type.LanguageVersion != "20" || got.Type.Framework != "react" || got.Type.BuildTool != "pnpm" || got.Type.TestFramework != "vitest" {
			t.Fatalf("detected Node project type = %+v", got.Type)
		}
		if got.Environment["NODE_ENV"] != "production" || len(got.TestCommands) != 0 {
			t.Fatalf("unexpected Node environment or unsupported test command: %v, %v", got.Environment, got.TestCommands)
		}
	})

	t.Run("python reads explicit runtime and recognizes Django", func(t *testing.T) {
		root := t.TempDir()
		writeDetectionFixture(t, root, "requirements.txt", "django==5\n")
		writeDetectionFixture(t, root, "runtime.txt", "python-3.12.2\n")
		writeDetectionFixture(t, root, "manage.py", "")
		got, err := NewDetector().Detect(root)
		if err != nil {
			t.Fatalf("Detect() error = %v", err)
		}
		if got.Type.Language != "python" || got.Type.LanguageVersion != "3.12.2" || got.Type.Framework != "django" || got.Type.PackageManager != "pip" || got.Type.TestFramework != "unittest" {
			t.Fatalf("detected Python project type = %+v", got.Type)
		}
		if got.ContainerImage != "python:3.12.2-slim" || got.Environment["PYTHONUNBUFFERED"] != "1" {
			t.Fatalf("unexpected Python runtime/environment: image=%q env=%v", got.ContainerImage, got.Environment)
		}
	})
}

func TestDetectionHelpersHandleMissingAndMalformedMetadata(t *testing.T) {
	root := t.TempDir()
	detector := NewDetector()
	if got, want := detector.detectLanguage(root); got != "unknown" {
		t.Fatalf("empty repository language = %q, want %q", got, want)
	}
	if detector.packageJSONContains(root, "react") || detector.fileExists(root, "missing") || detector.hasFilesWithExtension(root, ".go") {
		t.Fatal("missing project files were reported as present")
	}
	writeDetectionFixture(t, root, "package.json", "{")
	if detector.packageJSONContains(root, "react") {
		t.Fatal("malformed package.json reported a dependency")
	}
	writeDetectionFixture(t, root, "package.json", `{"devDependencies":{"vitest":"1"}}`)
	if !detector.packageJSONContains(root, "vitest") {
		t.Fatal("devDependency was not detected")
	}
	writeDetectionFixture(t, root, "src/main.py", "from fastapi import FastAPI\n")
	if !detector.hasImport(root, "fastapi", ".py") {
		t.Fatal("Python import was not detected recursively")
	}
}

func TestGeneratedBuildCommandsForSupportedLanguages(t *testing.T) {
	detector := NewDetector()
	cases := []struct {
		projectType ProjectType
		want        []string
	}{
		{ProjectType{Language: "javascript", PackageManager: "npm"}, []string{"npm ci", "npm run build"}},
		{ProjectType{Language: "python", PackageManager: "poetry"}, []string{"poetry install"}},
		{ProjectType{Language: "java", BuildTool: "gradle"}, []string{"./gradlew build -x test"}},
		{ProjectType{Language: "rust"}, []string{"cargo build --release"}},
		{ProjectType{Language: "ruby"}, []string{"bundle install"}},
		{ProjectType{Language: "unknown"}, nil},
	}
	for _, tc := range cases {
		if got := detector.generateBuildCommands(&tc.projectType); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("generateBuildCommands(%+v) = %v, want %v", tc.projectType, got, tc.want)
		}
	}
}
