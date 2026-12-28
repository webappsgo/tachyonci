package security

import (
	"context"
	"errors"
	"testing"
)

type recordingSecurityRepository struct {
	reports []*SecurityReport
	failAt  int
}

func (r *recordingSecurityRepository) CreateReport(_ context.Context, report *SecurityReport) error {
	if r.failAt > 0 && len(r.reports)+1 == r.failAt {
		return errors.New("database unavailable")
	}
	r.reports = append(r.reports, report)
	return nil
}
func (*recordingSecurityRepository) GetReportByBuildID(context.Context, int) ([]*SecurityReport, error) {
	return nil, nil
}
func (*recordingSecurityRepository) GetReportByID(context.Context, int) (*SecurityReport, error) {
	return nil, nil
}
func (*recordingSecurityRepository) ListReports(context.Context, map[string]interface{}) ([]*SecurityReport, error) {
	return nil, nil
}

func TestStoreResultsPersistsEachScanCategory(t *testing.T) {
	repo := &recordingSecurityRepository{}
	service := &Service{repo: repo}
	result := &CompleteScanResult{
		Summary:            &ScanSummary{CriticalCount: 1, HighCount: 2, TotalVulnerabilities: 3, LicenseIssues: 1, Passed: false},
		VulnerabilityScans: []*ScanResult{{Tool: "trivy", RawOutput: "vulns", Summary: map[string]int{"critical": 1, "high": 2}}},
		SASTScans:          []*ScanResult{{Tool: "semgrep", CodeIssues: []CodeIssue{{RuleID: "x"}}}},
		SecretScans:        []*ScanResult{{Tool: "gitleaks", Secrets: []Secret{{Type: "token"}}}},
		LicenseScans:       []*ScanResult{{Tool: "license", Licenses: []License{{Name: "GPL", Compatible: false}}}},
		SBOMScans:          []*ScanResult{{Tool: "syft", SBOM: &SBOM{Format: "spdx"}}},
	}
	if err := service.storeResults(context.Background(), 12, result); err != nil {
		t.Fatalf("storeResults() error = %v", err)
	}
	if len(repo.reports) != 5 {
		t.Fatalf("stored %d reports, want one per scan category", len(repo.reports))
	}
	for i, wantType := range []ScanType{ScanTypeVulnerability, ScanTypeSAST, ScanTypeSecret, ScanTypeLicense, ScanTypeSBOM} {
		if repo.reports[i].BuildID != 12 || repo.reports[i].ScanType != wantType || repo.reports[i].CreatedAt.IsZero() {
			t.Errorf("report %d = %+v, want type %q and build 12", i, repo.reports[i], wantType)
		}
	}
	if repo.reports[0].TotalCount != 3 || repo.reports[0].Passed || repo.reports[1].TotalCount != 1 || repo.reports[2].TotalCount != 1 || repo.reports[3].Passed || !repo.reports[4].Passed {
		t.Fatalf("scan category summaries were not mapped correctly: %+v", repo.reports)
	}
}

func TestStoreResultsStopsAtFirstRepositoryFailure(t *testing.T) {
	repo := &recordingSecurityRepository{failAt: 1}
	service := &Service{repo: repo}
	err := service.storeResults(context.Background(), 1, &CompleteScanResult{
		Summary: &ScanSummary{}, VulnerabilityScans: []*ScanResult{{Tool: "trivy"}},
	})
	if err == nil || len(repo.reports) != 0 {
		t.Fatalf("storeResults() error/reports = %v/%d, want failure and no persisted reports", err, len(repo.reports))
	}
}
