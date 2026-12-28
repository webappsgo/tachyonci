package security

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/paths"
)

func scannerTestDir(t *testing.T) string {
	t.Helper()
	tempRoot := t.TempDir()
	projectTemp := filepath.Join(tempRoot, paths.ProjectOrg, paths.InternalName)
	t.Setenv("PROJECT_TMP_DIR", projectTemp)
	t.Setenv("TMPDIR", filepath.Join(tempRoot, "system-temp"))
	if err := os.MkdirAll(filepath.Join(projectTemp, "runs"), 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(filepath.Join(projectTemp, "runs"), paths.InternalName+"-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestCreateScannerTempDirUsesCanonicalProjectRunRoot(t *testing.T) {
	tempRoot := t.TempDir()
	projectTemp := filepath.Join(tempRoot, "configured-project-root")
	t.Setenv("PROJECT_TMP_DIR", projectTemp)
	t.Setenv("TMPDIR", filepath.Join(tempRoot, "system-temp"))
	dir, err := createScannerTempDir()
	if err != nil {
		t.Fatalf("createScannerTempDir() error = %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove scanner temp directory: %v", err)
		}
	})
	wantParent := filepath.Join(projectTemp, "runs")
	if filepath.Dir(dir) != wantParent || filepath.Base(dir) == "" {
		t.Fatalf("scanner temp directory = %q, want a unique directory under %q", dir, wantParent)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("scanner temp directory mode = %v, %v; want 0700", info, err)
	}
}

func fakeScanner(t *testing.T, dir, body string, exitCode int) string {
	t.Helper()
	path := filepath.Join(dir, "scanner")
	script := "#!/bin/sh\nprintf '%s' '" + strings.ReplaceAll(body, "'", "'\\''") + "'\nexit " + string(rune('0'+exitCode)) + "\n"
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGitleaksParsesFindingsWithoutPersistingMatchedSecrets(t *testing.T) {
	dir := scannerTestDir(t)
	target := filepath.Join(dir, "repo")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(dir, "gitleaks")
	script := `#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--report-path" ]; then report="$2"; shift; fi
  shift
done
printf '%s' '[{"RuleID":"generic-api-key","Description":"API key","File":"config.txt","StartLine":7,"Entropy":4.2,"Secret":"never-store-this"}]' > "$report"
exit 1
`
	if err := os.WriteFile(tool, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	scanner := &GitleaksScanner{gitleaksPath: tool}
	result, err := scanner.Scan(context.Background(), target)
	if err != nil || !result.Success || len(result.Secrets) != 1 {
		t.Fatalf("Scan() = (%+v, %v), want one successful finding", result, err)
	}
	if result.Secrets[0].Line != 7 || result.Secrets[0].Match != "" || strings.Contains(result.RawOutput, "never-store-this") {
		t.Fatalf("scanner exposed sensitive match data: %+v", result.Secrets[0])
	}
	if result.Summary["secrets"] != 1 {
		t.Fatalf("secret summary = %v, want one", result.Summary)
	}
}

func TestSemgrepParsesSanitizedFindings(t *testing.T) {
	dir := scannerTestDir(t)
	target := filepath.Join(dir, "repo")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	tool := fakeScanner(t, dir, `{"results":[{"check_id":"go.lang.security.audit.crypto.des","path":"main.go","start":{"line":12,"col":4},"extra":{"message":"Weak cipher","severity":"ERROR"}}]}`, 0)
	result, err := (&SemgrepScanner{semgrepPath: tool}).Scan(context.Background(), target)
	if err != nil || !result.Success || len(result.CodeIssues) != 1 {
		t.Fatalf("Scan() = (%+v, %v), want one successful finding", result, err)
	}
	if result.CodeIssues[0].Severity != SeverityHigh || result.CodeIssues[0].Line != 12 || result.Summary["high"] != 1 {
		t.Fatalf("Semgrep finding = %+v, summary=%v", result.CodeIssues[0], result.Summary)
	}
}

func TestTrivyParsesSeverityAndCVSSFromFilesystemScan(t *testing.T) {
	dir := scannerTestDir(t)
	target := filepath.Join(dir, "repo")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	output := `{"Results":[{"Target":"go.mod","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1234","PkgName":"example","InstalledVersion":"1.0.0","FixedVersion":"1.1.0","Severity":"HIGH","Title":"Example vulnerability","Description":"A test vulnerability","CVSS":{"nvd":{"V3Score":7.5},"vendor":{"V3Score":8.1}},"References":["https://example.test/advisory"]},{"VulnerabilityID":"CVE-2026-1235","Severity":"CRITICAL"},{"VulnerabilityID":"CVE-2026-1236","Severity":"MEDIUM"},{"VulnerabilityID":"CVE-2026-1237","Severity":"LOW"},{"VulnerabilityID":"CVE-2026-1238","Severity":"UNKNOWN"}]}]}`
	tool := fakeScanner(t, dir, output, 0)
	result, err := (&TrivyScanner{trivyPath: tool}).Scan(context.Background(), target)
	if err != nil || !result.Success || len(result.Vulnerabilities) != 5 {
		t.Fatalf("Trivy Scan() = (%+v, %v)", result, err)
	}
	vulnerability := result.Vulnerabilities[0]
	if vulnerability.ID != "CVE-2026-1234" || vulnerability.Severity != SeverityHigh || vulnerability.CVSS != 8.1 || vulnerability.FixedIn != "1.1.0" || result.Summary["high"] != 1 || result.Summary["critical"] != 1 || result.Summary["medium"] != 1 || result.Summary["low"] != 1 || result.Summary["info"] != 1 {
		t.Fatalf("Trivy vulnerability = %+v, summary=%v", vulnerability, result.Summary)
	}
	for _, tc := range []struct {
		name string
		tool string
	}{
		{name: "command failure", tool: fakeScanner(t, dir, "", 2)},
		{name: "invalid JSON", tool: fakeScanner(t, dir, "not-json", 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failed, err := (&TrivyScanner{trivyPath: tc.tool}).Scan(context.Background(), target)
			if err != nil || failed.Success || failed.Error == "" {
				t.Fatalf("Trivy failure result = (%+v, %v)", failed, err)
			}
		})
	}
}

func TestSyftAndGrypeParseStructuredOutput(t *testing.T) {
	dir := scannerTestDir(t)
	target := filepath.Join(dir, "repo")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	syftOutput := `{"spdxVersion":"SPDX-2.3","creationInfo":{"created":"2026-01-02T03:04:05Z"},"packages":[{"name":"example","versionInfo":"1.2.3","primaryPackagePurpose":"LIBRARY","licenseDeclared":"MIT","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:golang/example@1.2.3"}]}]}`
	syftTool := fakeScanner(t, dir, syftOutput, 0)
	sbomResult, err := (&SyftScanner{syftPath: syftTool}).Scan(context.Background(), target)
	if err != nil || !sbomResult.Success || sbomResult.SBOM == nil || len(sbomResult.SBOM.Components) != 1 {
		t.Fatalf("Syft Scan() = (%+v, %v)", sbomResult, err)
	}
	if sbomResult.SBOM.Components[0].PURL != "pkg:golang/example@1.2.3" || sbomResult.SBOM.Components[0].Licenses[0] != "MIT" {
		t.Fatalf("Syft component = %+v", sbomResult.SBOM.Components[0])
	}

	grypeOutput := `{"matches":[{"vulnerability":{"id":"CVE-2026-0001","severity":"Critical","description":"test issue","fix":{"versions":["2.0.0"]}},"artifact":{"name":"example","version":"1.0.0"}}]}`
	grypeTool := fakeScanner(t, dir, grypeOutput, 0)
	vulnResult, err := (&GrypeScanner{grypePath: grypeTool}).Scan(context.Background(), target)
	if err != nil || !vulnResult.Success || len(vulnResult.Vulnerabilities) != 1 {
		t.Fatalf("Grype Scan() = (%+v, %v)", vulnResult, err)
	}
	if vulnResult.Vulnerabilities[0].Severity != SeverityCritical || vulnResult.Summary["critical"] != 1 {
		t.Fatalf("Grype finding = %+v, summary=%v", vulnResult.Vulnerabilities[0], vulnResult.Summary)
	}
}

func TestLicenseScanReportsCompatibleAndCopyleftLicenses(t *testing.T) {
	dir := scannerTestDir(t)
	target := filepath.Join(dir, "repo")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	tool := fakeScanner(t, dir, "github.com/example/allowed,MIT,https://example.test/license\ngithub.com/example/restricted,GPL-3.0,https://example.test/license\n", 0)
	result, err := (&LicenseScannerImpl{goLicensesPath: tool}).Scan(context.Background(), target)
	if err != nil || !result.Success || len(result.Licenses) != 2 || result.Summary["issues"] != 1 {
		t.Fatalf("Scan() = (%+v, %v), want one incompatible license", result, err)
	}
	if !result.Licenses[0].Compatible || result.Licenses[1].Compatible {
		t.Fatalf("license compatibility results = %+v", result.Licenses)
	}
}

func TestScannerFailuresAreNotReportedAsSuccessfulScans(t *testing.T) {
	dir := scannerTestDir(t)
	target := filepath.Join(dir, "repo")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	tool := fakeScanner(t, dir, "", 2)
	for _, scanner := range []Scanner{
		&SemgrepScanner{semgrepPath: tool},
		&SyftScanner{syftPath: tool},
		&GrypeScanner{grypePath: tool},
		&LicenseScannerImpl{goLicensesPath: tool},
	} {
		result, err := scanner.Scan(context.Background(), target)
		if err != nil || result.Success || result.Error == "" {
			t.Errorf("%s failure = (%+v, %v), want an explicit unsuccessful result", scanner.Name(), result, err)
		}
	}
}

func TestLicenseClassificationRejectsUnknownAndAcceptsSupportedAlternatives(t *testing.T) {
	for value, want := range map[string]bool{
		"MIT": true, "Apache-2.0 OR MIT": true, "BSD-3-Clause": true,
		"GPL-3.0-only": false, "NOASSERTION": false,
	} {
		if got := compatibleLicense(value); got != want {
			t.Errorf("compatibleLicense(%q) = %v, want %v", value, got, want)
		}
	}
	if licenseRisk(true) != "low" || licenseRisk(false) != "high" {
		t.Fatalf("license risk labels are inconsistent")
	}
}
