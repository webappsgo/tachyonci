package security

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
)

// Scanner interface for security scanning tools
type Scanner interface {
	Scan(ctx context.Context, target string) (*ScanResult, error)
	Name() string
	Type() ScanType
}

// TrivyScanner implements vulnerability scanning using Trivy
type TrivyScanner struct {
	trivyPath string
	cacheDir  string
}

// NewTrivyScanner creates a new Trivy scanner
func NewTrivyScanner() *TrivyScanner {
	return &TrivyScanner{
		trivyPath: "trivy",
	}
}

func NewTrivyScannerWithCache(cacheDir string) *TrivyScanner {
	return &TrivyScanner{trivyPath: "trivy", cacheDir: cacheDir}
}

func (t *TrivyScanner) Name() string {
	return "trivy"
}

func (t *TrivyScanner) Type() ScanType {
	return ScanTypeVulnerability
}

func (t *TrivyScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	start := time.Now()
	result := &ScanResult{
		Type:    ScanTypeVulnerability,
		Tool:    "trivy",
		Summary: make(map[string]int),
	}

	// Run trivy scan
	args := []string{"fs", "--format", "json", "--quiet"}
	if t.cacheDir != "" {
		args = append(args, "--skip-db-update", "--skip-java-db-update", "--cache-dir", t.cacheDir)
	}
	args = append(args, target)
	cmd := exec.CommandContext(ctx, t.trivyPath, args...)

	output, err := cmd.CombinedOutput()
	if err != nil {
		result.Success = false
		result.Error = fmt.Sprintf("trivy scan failed: %v", err)
		result.Duration = time.Since(start)
		return result, nil // Return result even on error
	}

	// Parse trivy JSON output
	var trivyOutput struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
				Description      string `json:"Description"`
				CVSS             map[string]struct {
					V3Score float64 `json:"V3Score"`
				} `json:"CVSS"`
				References []string `json:"References"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}

	if err := json.Unmarshal(output, &trivyOutput); err != nil {
		result.Success = false
		result.Error = fmt.Sprintf("failed to parse trivy output: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}

	// Convert to our format
	for _, r := range trivyOutput.Results {
		for _, v := range r.Vulnerabilities {
			severity := Severity(v.Severity)

			// Get CVSS score
			var cvss float64
			for _, cvssData := range v.CVSS {
				if cvssData.V3Score > cvss {
					cvss = cvssData.V3Score
				}
			}

			vuln := Vulnerability{
				ID:          v.VulnerabilityID,
				Title:       v.Title,
				Description: v.Description,
				Severity:    severity,
				CVSS:        cvss,
				Package:     v.PkgName,
				Version:     v.InstalledVersion,
				FixedIn:     v.FixedVersion,
				References:  v.References,
			}

			result.Vulnerabilities = append(result.Vulnerabilities, vuln)

			// Update summary
			switch severity {
			case SeverityCritical:
				result.Summary["critical"]++
			case SeverityHigh:
				result.Summary["high"]++
			case SeverityMedium:
				result.Summary["medium"]++
			case SeverityLow:
				result.Summary["low"]++
			default:
				result.Summary["info"]++
			}
		}
	}

	result.Success = true
	result.Duration = time.Since(start)
	result.RawOutput = ""

	log.Printf("Trivy scan completed: %d vulnerabilities found in %v",
		len(result.Vulnerabilities), result.Duration)

	return result, nil
}

// GitleaksScanner implements secret detection using Gitleaks
type GitleaksScanner struct {
	gitleaksPath string
}

// NewGitleaksScanner creates a new Gitleaks scanner
func NewGitleaksScanner() *GitleaksScanner {
	return &GitleaksScanner{
		gitleaksPath: "gitleaks", // Will use system gitleaks for now
	}
}

func (g *GitleaksScanner) Name() string {
	return "gitleaks"
}

func (g *GitleaksScanner) Type() ScanType {
	return ScanTypeSecret
}

func (g *GitleaksScanner) Scan(ctx context.Context, target string) (result *ScanResult, returnErr error) {
	start := time.Now()
	result = &ScanResult{
		Type:    ScanTypeSecret,
		Tool:    "gitleaks",
		Summary: make(map[string]int),
	}

	tempDir, err := createScannerTempDir()
	if err != nil {
		result.Error = fmt.Sprintf("create private scan directory: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}
	defer func() {
		if cleanupErr := paths.RemoveRunTempDir(tempDir); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary Gitleaks workspace: %w", cleanupErr))
		}
	}()
	reportPath := filepath.Join(tempDir, "gitleaks-report.json")

	// Keep report files in a private, per-scan directory.
	cmd := exec.CommandContext(ctx, g.gitleaksPath,
		"detect",
		"--source", target,
		"--report-format", "json",
		"--report-path", reportPath,
		"--redact=100",
		"--no-git",
	)

	_, commandErr := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if commandErr != nil && (!errors.As(commandErr, &exitErr) || exitErr.ExitCode() != 1) {
		result.Success = false
		result.Error = fmt.Sprintf("gitleaks scan failed: %v", commandErr)
		result.Duration = time.Since(start)
		return result, nil
	}

	report, err := os.Open(reportPath)
	if err != nil {
		result.Success = false
		result.Error = fmt.Sprintf("read gitleaks report: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}
	var findings []struct {
		RuleID      string  `json:"RuleID"`
		Description string  `json:"Description"`
		File        string  `json:"File"`
		StartLine   int     `json:"StartLine"`
		Entropy     float64 `json:"Entropy"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(report, 16<<20)).Decode(&findings)
	closeErr := report.Close()
	if decodeErr != nil || closeErr != nil {
		result.Success = false
		if decodeErr != nil {
			result.Error = fmt.Sprintf("parse gitleaks report: %v", decodeErr)
		} else {
			result.Error = fmt.Sprintf("close gitleaks report: %v", closeErr)
		}
		result.Duration = time.Since(start)
		return result, nil
	}
	for _, finding := range findings {
		result.Secrets = append(result.Secrets, Secret{
			Type: finding.RuleID, Description: finding.Description,
			File: finding.File, Line: finding.StartLine, Entropy: finding.Entropy,
		})
	}
	result.Summary["secrets"] = len(result.Secrets)
	result.Success = true
	result.Duration = time.Since(start)
	log.Printf("Gitleaks scan completed: %d secrets found in %v", len(result.Secrets), result.Duration)

	return result, nil
}

// SemgrepScanner implements SAST using Semgrep
type SemgrepScanner struct {
	semgrepPath string
}

// NewSemgrepScanner creates a new Semgrep scanner
func NewSemgrepScanner() *SemgrepScanner {
	return &SemgrepScanner{
		semgrepPath: "semgrep", // Will use system semgrep for now
	}
}

func (s *SemgrepScanner) Name() string {
	return "semgrep"
}

func (s *SemgrepScanner) Type() ScanType {
	return ScanTypeSAST
}

func (s *SemgrepScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	start := time.Now()
	result := &ScanResult{
		Type:    ScanTypeSAST,
		Tool:    "semgrep",
		Summary: make(map[string]int),
	}

	// Run semgrep scan
	cmd := exec.CommandContext(ctx, s.semgrepPath,
		"--config", "auto",
		"--json",
		"--quiet",
		target,
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		result.Success = false
		result.Error = fmt.Sprintf("semgrep scan failed: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}

	var semgrepOutput struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
				Col  int `json:"col"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal(output, &semgrepOutput); err != nil {
		result.Success = false
		result.Error = fmt.Sprintf("failed to parse semgrep output: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}
	for _, finding := range semgrepOutput.Results {
		severity := semgrepSeverity(finding.Extra.Severity)
		result.CodeIssues = append(result.CodeIssues, CodeIssue{
			RuleID: finding.CheckID, Title: finding.Extra.Message, Description: finding.Extra.Message,
			Severity: severity, File: finding.Path, Line: finding.Start.Line, Column: finding.Start.Col,
		})
		result.Summary[strings.ToLower(string(severity))]++
	}
	result.Success = true
	result.Duration = time.Since(start)
	log.Printf("Semgrep scan completed: %d issues found in %v", len(result.CodeIssues), result.Duration)

	return result, nil
}

// SyftScanner implements SBOM generation using Syft
type SyftScanner struct {
	syftPath string
}

// NewSyftScanner creates a new Syft scanner
func NewSyftScanner() *SyftScanner {
	return &SyftScanner{
		syftPath: "syft", // Will use system syft for now
	}
}

func (s *SyftScanner) Name() string {
	return "syft"
}

func (s *SyftScanner) Type() ScanType {
	return ScanTypeSBOM
}

func (s *SyftScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	start := time.Now()
	result := &ScanResult{
		Type:    ScanTypeSBOM,
		Tool:    "syft",
		Summary: make(map[string]int),
	}

	// Run syft scan
	cmd := exec.CommandContext(ctx, s.syftPath,
		target,
		"-o", "spdx-json",
		"--quiet",
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		result.Success = false
		result.Error = fmt.Sprintf("syft scan failed: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}

	var spdxOutput struct {
		SPDXVersion  string `json:"spdxVersion"`
		CreationInfo struct {
			Created string `json:"created"`
		} `json:"creationInfo"`
		Packages []struct {
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			PrimaryPurpose   string `json:"primaryPackagePurpose"`
			LicenseDeclared  string `json:"licenseDeclared"`
			LicenseConcluded string `json:"licenseConcluded"`
			ExternalRefs     []struct {
				ReferenceCategory string `json:"referenceCategory"`
				ReferenceType     string `json:"referenceType"`
				ReferenceLocator  string `json:"referenceLocator"`
			} `json:"externalRefs"`
			Checksums []struct {
				Algorithm     string `json:"algorithm"`
				ChecksumValue string `json:"checksumValue"`
			} `json:"checksums"`
		} `json:"packages"`
		Relationships []struct {
			SPDXElementID      string `json:"spdxElementId"`
			RelationshipType   string `json:"relationshipType"`
			RelatedSPDXElement string `json:"relatedSpdxElement"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(output, &spdxOutput); err != nil {
		result.Success = false
		result.Error = fmt.Sprintf("failed to parse Syft SPDX output: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}
	sbom := &SBOM{Format: "SPDX", Version: spdxOutput.SPDXVersion, GeneratedAt: time.Now()}
	for _, pkg := range spdxOutput.Packages {
		component := Component{Name: pkg.Name, Version: pkg.VersionInfo, Type: strings.ToLower(pkg.PrimaryPurpose)}
		for _, ref := range pkg.ExternalRefs {
			if strings.EqualFold(ref.ReferenceCategory, "PACKAGE-MANAGER") && strings.EqualFold(ref.ReferenceType, "purl") {
				component.PURL = ref.ReferenceLocator
			}
		}
		if len(pkg.Checksums) > 0 {
			component.Checksums = make(map[string]string, len(pkg.Checksums))
			for _, checksum := range pkg.Checksums {
				component.Checksums[checksum.Algorithm] = checksum.ChecksumValue
			}
		}
		license := pkg.LicenseConcluded
		if license == "" || license == "NOASSERTION" {
			license = pkg.LicenseDeclared
		}
		if license != "" && license != "NOASSERTION" {
			component.Licenses = append(component.Licenses, license)
		}
		sbom.Components = append(sbom.Components, component)
	}
	for _, relation := range spdxOutput.Relationships {
		if relation.RelationshipType == "DEPENDS_ON" {
			sbom.Dependencies = append(sbom.Dependencies, Dependency{Ref: relation.SPDXElementID, DependsOn: []string{relation.RelatedSPDXElement}})
		}
	}
	if created, err := time.Parse(time.RFC3339, spdxOutput.CreationInfo.Created); err == nil {
		sbom.GeneratedAt = created
	}
	result.Success = true
	result.SBOM = sbom
	result.Duration = time.Since(start)

	log.Printf("Syft SBOM generated in %v", result.Duration)

	return result, nil
}

// GrypeScanner implements vulnerability matching using Grype
type GrypeScanner struct {
	grypePath string
}

// NewGrypeScanner creates a new Grype scanner
func NewGrypeScanner() *GrypeScanner {
	return &GrypeScanner{
		grypePath: "grype", // Will use system grype for now
	}
}

func (g *GrypeScanner) Name() string {
	return "grype"
}

func (g *GrypeScanner) Type() ScanType {
	return ScanTypeVulnerability
}

func (g *GrypeScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	start := time.Now()
	result := &ScanResult{
		Type:    ScanTypeVulnerability,
		Tool:    "grype",
		Summary: make(map[string]int),
	}

	// Run grype scan
	cmd := exec.CommandContext(ctx, g.grypePath,
		"dir:"+target,
		"-o", "json",
		"--quiet",
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		result.Success = false
		result.Error = fmt.Sprintf("grype scan failed: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}

	var grypeOutput struct {
		Matches []struct {
			Vulnerability struct {
				ID          string `json:"id"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
				Fix         struct {
					Versions []string `json:"versions"`
				} `json:"fix"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(output, &grypeOutput); err != nil {
		result.Success = false
		result.Error = fmt.Sprintf("failed to parse Grype output: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}
	for _, match := range grypeOutput.Matches {
		severity := Severity(strings.ToUpper(match.Vulnerability.Severity))
		result.Vulnerabilities = append(result.Vulnerabilities, Vulnerability{
			ID: match.Vulnerability.ID, Title: match.Vulnerability.ID,
			Description: match.Vulnerability.Description, Severity: severity,
			Package: match.Artifact.Name, Version: match.Artifact.Version,
			FixedIn: strings.Join(match.Vulnerability.Fix.Versions, ", "),
		})
		result.Summary[strings.ToLower(string(severity))]++
	}
	result.Success = true
	result.Duration = time.Since(start)

	log.Printf("Grype scan completed: %d vulnerabilities found in %v",
		len(result.Vulnerabilities), result.Duration)

	return result, nil
}

// LicenseScannerImpl implements license scanning
type LicenseScannerImpl struct {
	goLicensesPath string
}

// NewLicenseScanner creates a new license scanner
func NewLicenseScanner() *LicenseScannerImpl {
	return &LicenseScannerImpl{goLicensesPath: "go-licenses"}
}

func (l *LicenseScannerImpl) Name() string {
	return "license-scanner"
}

func (l *LicenseScannerImpl) Type() ScanType {
	return ScanTypeLicense
}

func (l *LicenseScannerImpl) Scan(ctx context.Context, target string) (*ScanResult, error) {
	start := time.Now()
	result := &ScanResult{
		Type:    ScanTypeLicense,
		Tool:    "license-scanner",
		Summary: make(map[string]int),
	}

	info, err := os.Stat(target)
	if err != nil || !info.IsDir() {
		result.Error = "license scan target is not a readable directory"
		result.Duration = time.Since(start)
		return result, nil
	}
	cmd := exec.CommandContext(ctx, l.goLicensesPath, "csv", "./...")
	cmd.Dir = target
	output, err := cmd.CombinedOutput()
	if err != nil {
		result.Error = fmt.Sprintf("license scan failed: %v", err)
		result.Duration = time.Since(start)
		return result, nil
	}
	reader := csv.NewReader(strings.NewReader(string(output)))
	reader.FieldsPerRecord = -1
	for {
		record, readErr := reader.Read()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			result.Error = fmt.Sprintf("parse license scan output: %v", readErr)
			result.Duration = time.Since(start)
			return result, nil
		}
		if len(record) < 2 || strings.EqualFold(strings.TrimSpace(record[0]), "package") {
			continue
		}
		packageName := strings.TrimSpace(record[0])
		licenseName := strings.TrimSpace(record[1])
		compatible := compatibleLicense(licenseName)
		result.Licenses = append(result.Licenses, License{
			Name: licenseName, Package: packageName, Compatible: compatible,
			Risk: licenseRisk(compatible),
		})
		if !compatible {
			result.Summary["issues"]++
		}
	}
	result.Success = true
	result.Duration = time.Since(start)

	log.Printf("License scan completed in %v", result.Duration)

	return result, nil
}

func compatibleLicense(name string) bool {
	value := strings.ToLower(strings.TrimSpace(name))
	if value == "" || value == "noassertion" || value == "unknown" {
		return false
	}
	for _, term := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '(' || r == ')' || r == ','
	}) {
		switch strings.Trim(term, "\"'") {
		case "and", "or", "with", "mit", "apache-2.0", "apache", "bsd-2-clause", "bsd-3-clause", "isc", "mpl-2.0", "unlicense", "cc0-1.0", "public-domain":
		default:
			return false
		}
	}
	return true
}

func licenseRisk(compatible bool) string {
	if compatible {
		return "low"
	}
	return "high"
}

func semgrepSeverity(value string) Severity {
	switch strings.ToUpper(value) {
	case "ERROR":
		return SeverityHigh
	case "WARNING":
		return SeverityMedium
	case "INFO":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func createScannerTempDir() (string, error) {
	dir, err := paths.NewRunTempDir()
	if err != nil {
		return "", err
	}
	return dir, nil
}

// ScannerFactory creates scanners based on type
type ScannerFactory struct{}

// NewScannerFactory creates a new scanner factory
func NewScannerFactory() *ScannerFactory {
	return &ScannerFactory{}
}

type isolatedScannerFactory struct{ cacheDir string }

func NewIsolatedScannerFactory(cacheDir string) ScannerProvider {
	return isolatedScannerFactory{cacheDir: cacheDir}
}

func (f isolatedScannerFactory) CreateScanner(scanType ScanType) Scanner {
	if scanType == ScanTypeVulnerability {
		return NewTrivyScannerWithCache(f.cacheDir)
	}
	return NewScannerFactory().CreateScanner(scanType)
}

// CreateScanner creates a scanner for the given type
func (f *ScannerFactory) CreateScanner(scanType ScanType) Scanner {
	switch scanType {
	case ScanTypeVulnerability:
		return NewTrivyScanner() // Or Grype
	case ScanTypeSAST:
		return NewSemgrepScanner()
	case ScanTypeSecret:
		return NewGitleaksScanner()
	case ScanTypeSBOM:
		return NewSyftScanner()
	case ScanTypeLicense:
		return NewLicenseScanner()
	default:
		return nil
	}
}

// CreateAllScanners creates all available scanners
func (f *ScannerFactory) CreateAllScanners() []Scanner {
	return []Scanner{
		NewTrivyScanner(),
		NewSemgrepScanner(),
		NewGitleaksScanner(),
		NewSyftScanner(),
		NewLicenseScanner(),
	}
}
