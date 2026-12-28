package security

import (
	"context"
	"testing"
	"time"
)

type fixedScanner struct {
	result *ScanResult
	err    error
}

func (s fixedScanner) Scan(context.Context, string) (*ScanResult, error) { return s.result, s.err }
func (s fixedScanner) Name() string                                      { return "fixed" }
func (s fixedScanner) Type() ScanType                                    { return s.result.Type }

type fixedScannerProvider map[ScanType]Scanner

func (p fixedScannerProvider) CreateScanner(scanType ScanType) Scanner { return p[scanType] }

type securityTestRepository struct{ reports []*SecurityReport }

func (r *securityTestRepository) CreateReport(_ context.Context, report *SecurityReport) error {
	r.reports = append(r.reports, report)
	return nil
}
func (r *securityTestRepository) GetReportByBuildID(context.Context, int) ([]*SecurityReport, error) {
	return r.reports, nil
}
func (r *securityTestRepository) GetReportByID(context.Context, int) (*SecurityReport, error) {
	return nil, nil
}
func (r *securityTestRepository) ListReports(context.Context, map[string]interface{}) ([]*SecurityReport, error) {
	return r.reports, nil
}

func TestSecurityServiceCloseStopsWorkersAndRejectsNewScans(t *testing.T) {
	service := NewService(&ScanConfig{}, nil)
	service.Close()
	service.Close()
	if err := service.ScanBuildAsync(1, "unused", nil); err == nil {
		t.Fatal("ScanBuildAsync accepted a scan after the service was closed")
	}
}

func TestScannerFactoryMapsSupportedScanTypes(t *testing.T) {
	factory := NewScannerFactory()
	cases := []struct {
		scanType ScanType
		name     string
	}{
		{ScanTypeVulnerability, "trivy"},
		{ScanTypeSAST, "semgrep"},
		{ScanTypeSecret, "gitleaks"},
		{ScanTypeSBOM, "syft"},
		{ScanTypeLicense, "license-scanner"},
	}
	for _, tc := range cases {
		scanner := factory.CreateScanner(tc.scanType)
		if scanner == nil || scanner.Name() != tc.name || scanner.Type() != tc.scanType {
			t.Errorf("CreateScanner(%q) = %v", tc.scanType, scanner)
		}
	}
	if factory.CreateScanner(ScanType("unknown")) != nil {
		t.Fatal("CreateScanner() returned a scanner for an unsupported scan type")
	}
	if got := factory.CreateAllScanners(); len(got) != len(cases) {
		t.Fatalf("CreateAllScanners() returned %d scanners, want %d", len(got), len(cases))
	}
}

func TestSecuritySummaryAndPassPolicy(t *testing.T) {
	service := &Service{}
	summary := &ScanSummary{}
	service.updateSummary(summary, &ScanResult{
		Type:    ScanTypeVulnerability,
		Summary: map[string]int{"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5, "unknown": 99},
		Secrets: []Secret{{Type: "test-secret"}},
		Licenses: []License{
			{Name: "MIT", Compatible: true},
			{Name: "GPL-3.0", Compatible: false},
		},
		CodeIssues: []CodeIssue{{RuleID: "rule-1"}, {RuleID: "rule-2"}},
	})
	if summary.TotalVulnerabilities != 15 || summary.CriticalCount != 1 || summary.HighCount != 2 || summary.SecretsFound != 1 || summary.LicenseIssues != 1 || summary.CodeIssues != 2 {
		t.Fatalf("aggregated scan summary = %+v", summary)
	}
	if service.evaluatePass(summary, &ScanConfig{}) {
		t.Fatal("security policy allowed a result containing a secret")
	}
	summary.SecretsFound = 0
	if service.evaluatePass(summary, &ScanConfig{FailOnCritical: true}) {
		t.Fatal("critical finding passed a policy configured to fail on critical")
	}
	summary.CriticalCount = 0
	if service.evaluatePass(summary, &ScanConfig{FailOnHigh: true}) {
		t.Fatal("high finding passed a policy configured to fail on high")
	}
	summary.LicenseIssues = 0
	if !service.evaluatePass(summary, &ScanConfig{}) {
		t.Fatal("non-blocking findings failed the default policy")
	}
}

func TestScanBuildFailsClosedForScannerErrorsAndDisallowedLicenses(t *testing.T) {
	repo := &securityTestRepository{}
	failedScanner := fixedScanner{result: &ScanResult{Type: ScanTypeSecret, Success: false, Error: "tool unavailable"}}
	service := &Service{
		factory: fixedScannerProvider{ScanTypeSecret: failedScanner},
		config:  &ScanConfig{EnableSecretScan: true},
		repo:    repo,
	}
	result, err := service.ScanBuild(context.Background(), 5, "/unused")
	if err == nil || result == nil || result.Summary.Passed || result.Error == nil {
		t.Fatalf("failed scan = (%+v, %v), want failed closed result", result, err)
	}

	licenseResult := &ScanResult{
		Type: ScanTypeLicense, Success: true, Summary: map[string]int{"issues": 1},
		Licenses: []License{{Name: "GPL-3.0", Package: "example", Compatible: false}},
	}
	service = &Service{
		factory: fixedScannerProvider{ScanTypeLicense: fixedScanner{result: licenseResult}},
		config:  &ScanConfig{EnableLicenseScan: true},
		repo:    repo,
	}
	result, err = service.ScanBuild(context.Background(), 6, "/unused")
	if err != nil || result == nil || result.Summary.Passed || result.Summary.LicenseIssues != 1 {
		t.Fatalf("disallowed license result = (%+v, %v), want policy failure", result, err)
	}
}

func TestScanBuildHonorsConfiguredAllowedLicenses(t *testing.T) {
	licenseResult := &ScanResult{
		Type: ScanTypeLicense, Success: true, Summary: map[string]int{"issues": 1},
		Licenses: []License{{Name: "Custom-1.0", Package: "example", Compatible: false}},
	}
	service := &Service{
		factory: fixedScannerProvider{ScanTypeLicense: fixedScanner{result: licenseResult}},
		config:  &ScanConfig{EnableLicenseScan: true, AllowedLicenses: []string{"Custom-1.0"}},
		repo:    &securityTestRepository{},
	}
	result, err := service.ScanBuild(context.Background(), 7, "/unused")
	if err != nil || result == nil || !result.Summary.Passed || result.Summary.LicenseIssues != 0 {
		t.Fatalf("allowed license result = (%+v, %v), want passing result", result, err)
	}
}

func TestSecurityDetailsAndEffectiveConfiguration(t *testing.T) {
	service := &Service{}
	defaults := service.getEffectiveConfig()
	if !defaults.EnableVulnScan || defaults.EnableSAST || !defaults.EnableSecretScan || defaults.FailOnHigh || defaults.SBOMFormat != "spdx" {
		t.Fatalf("default security config = %+v", defaults)
	}
	configured := &ScanConfig{EnableSBOM: true, SBOMFormat: "cyclonedx"}
	service.UpdateConfig(configured)
	if got := service.getEffectiveConfig(); got != configured {
		t.Fatalf("getEffectiveConfig() = %+v, want configured instance", got)
	}
	details := service.convertToDetailsMap(&ScanResult{
		Summary:         map[string]int{"high": 1},
		Duration:        1500 * time.Millisecond,
		Vulnerabilities: []Vulnerability{{ID: "CVE-test"}},
		SBOM:            &SBOM{Format: "SPDX"},
	})
	for _, key := range []string{"summary", "duration", "vulnerabilities", "sbom"} {
		if _, ok := details[key]; !ok {
			t.Errorf("convertToDetailsMap() omitted %q: %v", key, details)
		}
	}
	if got := details["duration"]; got != "1.5s" {
		t.Errorf("serialized duration = %v, want 1.5s", got)
	}
}
