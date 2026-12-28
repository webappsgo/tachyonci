package compliance

import (
	"context"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"
)

type Service struct {
	config         *ComplianceConfig
	checks         []ComplianceCheck
	standardMu     sync.RWMutex
	standardStates map[Standard]bool
	store          *recordStore
}

func NewService(config *ComplianceConfig) *Service {
	if config == nil {
		config = GetPresetConfig(ModeNone)
	}

	s := &Service{
		config:         config,
		checks:         make([]ComplianceCheck, 0),
		standardStates: make(map[Standard]bool),
	}

	s.registerChecks()

	return s
}

// NewServiceWithStandards initializes the catalog's enabled states from the
// merged server configuration. Missing settings remain disabled.
func NewServiceWithStandards(config *ComplianceConfig, enabled map[string]bool) *Service {
	service := NewService(config)
	for name, state := range enabled {
		_, _ = service.SetStandardEnabled(Standard(name), state)
	}
	return service
}

// StandardState reports one supported standard's enabled state.
type StandardState struct {
	Standard Standard `json:"standard"`
	Enabled  bool     `json:"enabled"`
}

// ControlAssessment is the deterministic assessment state of one catalog row.
type ControlAssessment struct {
	Control     Control `json:"control"`
	Status      string  `json:"status"`
	Severity    string  `json:"severity,omitempty"`
	Evidence    string  `json:"evidence,omitempty"`
	Remediation string  `json:"remediation,omitempty"`
}

// StandardAssessment reports a standard's score and control states.
type StandardAssessment struct {
	Standard Standard            `json:"standard"`
	Enabled  bool                `json:"enabled"`
	Score    *int                `json:"score"`
	Controls []ControlAssessment `json:"controls"`
	Findings []ReportFinding     `json:"findings"`
}

// StandardStates returns all supported standards in catalog order.
func (s *Service) StandardStates() []StandardState {
	s.standardMu.RLock()
	defer s.standardMu.RUnlock()
	result := make([]StandardState, 0, len(standardCatalog))
	for _, standard := range standardCatalog {
		result = append(result, StandardState{Standard: standard.ID, Enabled: s.standardStates[standard.ID]})
	}
	return result
}

// SetStandardEnabled updates one catalog standard and reports whether its state changed.
func (s *Service) SetStandardEnabled(standard Standard, enabled bool) (bool, error) {
	found := false
	for _, item := range standardCatalog {
		if item.ID == standard {
			found = true
			break
		}
	}
	if !found {
		return false, fmt.Errorf("unsupported compliance standard")
	}
	s.standardMu.Lock()
	defer s.standardMu.Unlock()
	changed := s.standardStates[standard] != enabled
	s.standardStates[standard] = enabled
	return changed, nil
}

// Assessments returns stable, deterministic results from the checks currently
// supported by this service. Catalog controls without a matching runtime check
// are not assessed and are excluded from scoring.
func (s *Service) Assessments() []StandardAssessment {
	states := s.StandardStates()
	result := make([]StandardAssessment, 0, len(states))
	for _, state := range states {
		assessment := StandardAssessment{Standard: state.Standard, Enabled: state.Enabled, Controls: make([]ControlAssessment, 0), Findings: make([]ReportFinding, 0)}
		if !state.Enabled {
			result = append(result, assessment)
			continue
		}
		pass, partial, fail := 0, 0, 0
		for _, control := range ControlsForStandard(state.Standard) {
			status := "not_assessed"
			if control.Kind == ControlOperator {
				status = "operator"
			}
			if control.Kind == ControlNotApplicable {
				status = "not_applicable"
			}
			assessment.Controls = append(assessment.Controls, ControlAssessment{Control: control, Status: status})
			if status == "partial" || status == "fail" {
				severity := "medium"
				if status == "fail" {
					severity = "high"
				}
				assessment.Findings = append(assessment.Findings, ReportFinding{ControlID: control.ID, Status: status, Severity: severity})
			}
			switch status {
			case "pass":
				pass++
			case "partial":
				partial++
			case "fail":
				fail++
			}
		}
		denominator := pass + partial + fail
		if denominator > 0 {
			score := (100*pass + 50*partial + denominator/2) / denominator
			assessment.Score = &score
		}
		sort.SliceStable(assessment.Controls, func(i, j int) bool { return assessment.Controls[i].Control.ID < assessment.Controls[j].Control.ID })
		sort.SliceStable(assessment.Findings, func(i, j int) bool {
			if assessment.Findings[i].Severity != assessment.Findings[j].Severity {
				return assessment.Findings[i].Severity == "high"
			}
			return assessment.Findings[i].ControlID < assessment.Findings[j].ControlID
		})
		result = append(result, assessment)
	}
	return result
}

func (s *Service) GetConfig() *ComplianceConfig {
	return s.config
}

func (s *Service) SetConfig(config *ComplianceConfig) error {
	if err := config.Validate(); err != nil {
		return err
	}
	s.config = config
	return nil
}

func (s *Service) SetMode(mode Mode) error {
	config := GetPresetConfig(mode)
	return s.SetConfig(config)
}

func (s *Service) RunCompliance(ctx context.Context) (*ComplianceReport, error) {
	report := &ComplianceReport{
		GeneratedAt:     time.Now(),
		Mode:            s.config.Mode,
		Status:          "running",
		Findings:        make([]Finding, 0),
		Recommendations: make([]string, 0),
	}

	if !s.config.Enabled {
		report.Status = "disabled"
		report.Compliant = true
		return report, nil
	}

	for _, check := range s.checks {
		if !s.shouldRunCheck(check) {
			report.SkippedChecks++
			continue
		}

		report.TotalChecks++

		passed, details, err := check.CheckFunc()

		finding := Finding{
			Severity:    check.Severity,
			Category:    check.Category,
			CheckID:     check.ID,
			Description: check.Description,
			Details:     details,
		}

		if err != nil {
			finding.Status = StatusError
			finding.Details = fmt.Sprintf("Error: %v. Details: %s", err, details)
			report.FailedChecks++
			report.Findings = append(report.Findings, finding)
			continue
		}

		if passed {
			finding.Status = StatusPassed
			report.PassedChecks++
		} else {
			finding.Status = StatusFailed
			report.FailedChecks++
			report.Findings = append(report.Findings, finding)
		}
	}

	report.Compliant = report.FailedChecks == 0
	report.Status = "completed"

	if !report.Compliant {
		report.Recommendations = s.generateRecommendations(report)
	}

	log.Printf("Compliance check completed: %d/%d checks passed", report.PassedChecks, report.TotalChecks)

	return report, nil
}

func (s *Service) shouldRunCheck(check ComplianceCheck) bool {
	if len(check.Mode) == 0 {
		return true
	}

	for _, mode := range check.Mode {
		if mode == s.config.Mode {
			return true
		}
	}

	return false
}

func (s *Service) generateRecommendations(report *ComplianceReport) []string {
	recommendations := make([]string, 0)

	criticalFailed := 0
	highFailed := 0

	for _, finding := range report.Findings {
		if finding.Status == StatusFailed {
			switch finding.Severity {
			case SeverityCritical:
				criticalFailed++
			case SeverityHigh:
				highFailed++
			}
		}
	}

	if criticalFailed > 0 {
		recommendations = append(recommendations,
			fmt.Sprintf("Address %d critical findings immediately", criticalFailed))
	}

	if highFailed > 0 {
		recommendations = append(recommendations,
			fmt.Sprintf("Review and remediate %d high-severity findings", highFailed))
	}

	if s.config.Mode != ModeNone {
		recommendations = append(recommendations,
			fmt.Sprintf("Ensure all requirements for %s compliance are met", s.config.Mode))
	}

	return recommendations
}

func (s *Service) registerChecks() {
	s.checks = []ComplianceCheck{
		{
			ID:          "AUDIT-001",
			Name:        "Audit Logging Enabled",
			Description: "Verify that audit logging is enabled",
			Category:    CategoryAudit,
			Severity:    SeverityCritical,
			Mode:        []Mode{ModeHIPAA, ModeSOX, ModePCIDSS, ModeFedRAMP, ModeISO27001},
			CheckFunc: func() (bool, string, error) {
				return s.config.RequireAudit, "Audit logging configuration", nil
			},
		},
		{
			ID:          "ENC-001",
			Name:        "Encryption Required",
			Description: "Verify that encryption is enforced",
			Category:    CategoryEncryption,
			Severity:    SeverityCritical,
			Mode:        []Mode{ModeHIPAA, ModeSOX, ModePCIDSS, ModeGDPR, ModeFedRAMP, ModeISO27001},
			CheckFunc: func() (bool, string, error) {
				return s.config.RequireEncryption, "Encryption configuration", nil
			},
		},
		{
			ID:          "AUTH-001",
			Name:        "Password Length",
			Description: "Verify minimum password length meets requirements",
			Category:    CategoryAccess,
			Severity:    SeverityHigh,
			Mode:        []Mode{},
			CheckFunc: func() (bool, string, error) {
				passed := s.config.MinPasswordLength >= 8
				details := fmt.Sprintf("Minimum password length: %d", s.config.MinPasswordLength)
				return passed, details, nil
			},
		},
		{
			ID:          "AUTH-002",
			Name:        "MFA Enabled",
			Description: "Verify that multi-factor authentication is required",
			Category:    CategoryAccess,
			Severity:    SeverityCritical,
			Mode:        []Mode{ModeHIPAA, ModeSOX, ModePCIDSS, ModeFedRAMP, ModeISO27001},
			CheckFunc: func() (bool, string, error) {
				return s.config.RequireMFA, "MFA configuration", nil
			},
		},
		{
			ID:          "AUTH-003",
			Name:        "Session Timeout",
			Description: "Verify session timeout is appropriately configured",
			Category:    CategoryAccess,
			Severity:    SeverityMedium,
			Mode:        []Mode{},
			CheckFunc: func() (bool, string, error) {
				passed := s.config.SessionTimeout <= 60
				details := fmt.Sprintf("Session timeout: %d minutes", s.config.SessionTimeout)
				return passed, details, nil
			},
		},
		{
			ID:          "DATA-001",
			Name:        "Data Retention Policy",
			Description: "Verify data retention policy is configured",
			Category:    CategoryData,
			Severity:    SeverityMedium,
			Mode:        []Mode{},
			CheckFunc: func() (bool, string, error) {
				passed := s.config.DataRetention > 0
				details := fmt.Sprintf("Data retention: %d days", s.config.DataRetention)
				return passed, details, nil
			},
		},
	}
}

func (s *Service) ValidatePassword(password string) error {
	if len(password) < s.config.MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", s.config.MinPasswordLength)
	}
	return nil
}

func (s *Service) IsCompliant(check string) bool {
	for _, c := range s.checks {
		if c.ID == check {
			passed, _, _ := c.CheckFunc()
			return passed
		}
	}
	return false
}
