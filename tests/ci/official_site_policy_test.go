package ci_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProviderBuildMetadataIsValidatedBeforeUse(t *testing.T) {
	files := []string{
		".github/workflows/beta.yml", ".github/workflows/devel.yml", ".github/workflows/release.yml",
		".github/workflows/docker.yml", ".github/workflows/docker-aio.yml",
		".gitea/workflows/beta.yml", ".gitea/workflows/devel.yml", ".gitea/workflows/release.yml",
		".gitea/workflows/docker.yml", ".gitea/workflows/docker-aio.yml",
		".forgejo/workflows/beta.yml", ".forgejo/workflows/devel.yml", ".forgejo/workflows/release.yml",
		".forgejo/workflows/docker.yml", ".forgejo/workflows/docker-aio.yml",
		".gitlab-ci.yml", "Jenkinsfile",
	}
	for _, path := range files {
		t.Run(path, func(t *testing.T) {
			contentBytes, err := os.ReadFile("../../" + path)
			if err != nil {
				t.Fatal(err)
			}
			content := string(contentBytes)
			for _, required := range []string{
				"head -n 1 site.txt",
				`case "$SITE" in`,
				`[^A-Za-z0-9._~:/?#@!&()*+,;=%-]`,
				"wc -l",
				"OFFICIAL_SITE must be one line",
			} {
				if !strings.Contains(content, required) {
					t.Errorf("missing official-site validation %q", required)
				}
			}
			validated := strings.Index(content, "OFFICIAL_SITE must be one line")
			use := strings.Index(content, "main.OfficialSite=")
			if buildArg := strings.Index(content, "OFFICIAL_SITE=${{"); buildArg >= 0 && (use < 0 || buildArg < use) {
				use = buildArg
			}
			if use < 0 || validated < 0 || validated > use {
				t.Errorf("official-site validation at %d must precede linker or container use at %d", validated, use)
			}
		})
	}
}

func TestMakefileValidatesOfficialSiteBeforeLinkerFlags(t *testing.T) {
	contentBytes, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	content := string(contentBytes)
	validation := strings.Index(content, "OFFICIAL_SITE_RESULT :=")
	linkerFlags := strings.Index(content, "LDFLAGS :=")
	if validation < 0 || linkerFlags < 0 || validation > linkerFlags {
		t.Fatalf("Makefile must validate OFFICIAL_SITE before defining linker flags: validation=%d linker_flags=%d", validation, linkerFlags)
	}
	for _, required := range []string{"OFFICIAL_SITE must be empty or an http(s) URL", `site ~ /^https?:\/\/`} {
		if !strings.Contains(content, required) {
			t.Errorf("Makefile is missing official-site validation %q", required)
		}
	}
}

func TestGitLabUsesStableInternalNameFromIdea(t *testing.T) {
	idea, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatal(err)
	}
	gitlab, err := os.ReadFile("../../.gitlab-ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	ideaName, ok := yamlSetting(string(idea), "internal_name")
	if !ok {
		t.Fatal("IDEA.md does not define internal_name")
	}
	gitlabName, ok := yamlSetting(string(gitlab), "INTERNAL_NAME")
	if !ok {
		t.Fatal(".gitlab-ci.yml does not define INTERNAL_NAME")
	}
	if gitlabName != ideaName {
		t.Errorf("GitLab INTERNAL_NAME = %q, want stable IDEA.md internal_name %q", gitlabName, ideaName)
	}
}

func yamlSetting(content, key string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		name, value, found := strings.Cut(line, ":")
		if found && name == key {
			return strings.Trim(strings.TrimSpace(value), `"'`), true
		}
	}
	return "", false
}

func TestMakefileOfficialSiteResolutionAndValidation(t *testing.T) {
	tests := []struct {
		name      string
		siteFile  *string
		envSite   string
		wantSite  string
		wantError bool
	}{
		{name: "first site file line wins", siteFile: stringPointer("https://file.example.test\nINJECTED=value\n"), envSite: "https://secret.example.test", wantSite: "https://file.example.test"},
		{name: "environment fallback", envSite: "https://secret.example.test", wantSite: "https://secret.example.test"},
		{name: "reject unsupported scheme", siteFile: stringPointer("javascript:alert(1)\n"), wantError: true},
		{name: "reject spaces", siteFile: stringPointer("https://bad example.test\n"), wantError: true},
		{name: "reject newline in environment fallback", envSite: "https://good.example.test\nOFFICIAL_SITE=bad", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			makefile, err := os.ReadFile("../../Makefile")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, "Makefile"), makefile, 0o600); err != nil {
				t.Fatal(err)
			}
			if test.siteFile != nil {
				if err := os.WriteFile(filepath.Join(directory, "site.txt"), []byte(*test.siteFile), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			command := exec.Command("make", "-pn", "help")
			command.Dir = directory
			command.Env = withoutOfficialSite(os.Environ())
			if test.envSite != "" {
				command.Env = append(command.Env, "OFFICIAL_SITE="+test.envSite)
			}
			output, runErr := command.CombinedOutput()
			if test.wantError {
				if runErr == nil || !strings.Contains(string(output), "OFFICIAL_SITE must be empty or an http(s) URL") {
					t.Fatalf("invalid site value was accepted: error=%v output=%s", runErr, output)
				}
				return
			}
			if runErr != nil {
				t.Fatalf("make parse failed: %v\n%s", runErr, output)
			}
			if !strings.Contains(string(output), "OFFICIAL_SITE := "+test.wantSite) {
				t.Fatalf("resolved OFFICIAL_SITE does not contain %q:\n%s", test.wantSite, output)
			}
		})
	}
}

func stringPointer(value string) *string {
	return &value
}

func withoutOfficialSite(environment []string) []string {
	filtered := make([]string, 0, len(environment))
	for _, entry := range environment {
		if !strings.HasPrefix(entry, "OFFICIAL_SITE=") {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}
