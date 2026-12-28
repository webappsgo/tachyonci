package compliance

import (
	"context"
	"testing"
)

func TestCompliancePresetsAndConfigValidation(t *testing.T) {
	cases := []struct {
		mode        Mode
		wantEnabled bool
		wantMFA     bool
		wantLength  int
		wantDays    int
	}{
		{ModeHIPAA, true, true, 12, 2555},
		{ModeSOX, true, true, 10, 2555},
		{ModePCIDSS, true, true, 12, 365},
		{ModeGDPR, true, false, 8, 365},
		{ModeFedRAMP, true, true, 15, 2555},
		{ModeISO27001, true, true, 10, 365},
		{ModeNone, false, false, 8, 90},
	}
	for _, tc := range cases {
		cfg := GetPresetConfig(tc.mode)
		if cfg.Mode != tc.mode && tc.mode != ModeNone || cfg.Enabled != tc.wantEnabled || cfg.RequireMFA != tc.wantMFA || cfg.MinPasswordLength != tc.wantLength || cfg.DataRetention != tc.wantDays {
			t.Errorf("GetPresetConfig(%q) = %+v", tc.mode, cfg)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate(%q) error = %v", tc.mode, err)
		}
	}
	if cfg := GetPresetConfig(Mode("unknown")); cfg.Mode != ModeNone || cfg.Enabled {
		t.Fatalf("unknown mode fallback = %+v", cfg)
	}
	invalid := &ComplianceConfig{Mode: ModeGDPR, MinPasswordLength: 1, SessionTimeout: 1, DataRetention: 0}
	if err := invalid.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if invalid.MinPasswordLength != 8 || invalid.SessionTimeout != 5 || invalid.DataRetention != 1 {
		t.Fatalf("Validate() did not clamp required minima: %+v", invalid)
	}
}

func TestComplianceServiceModesPasswordAndDisabledRun(t *testing.T) {
	service := NewService(nil)
	if service.GetConfig().Enabled {
		t.Fatal("default compliance mode should be disabled")
	}
	report, err := service.RunCompliance(context.Background())
	if err != nil {
		t.Fatalf("RunCompliance() error = %v", err)
	}
	if report.Status != "disabled" || !report.Compliant || report.TotalChecks != 0 {
		t.Fatalf("disabled compliance report = %+v", report)
	}
	if err := service.SetMode(ModeHIPAA); err != nil {
		t.Fatalf("SetMode(HIPAA) error = %v", err)
	}
	if err := service.ValidatePassword("too-short"); err == nil {
		t.Fatal("HIPAA mode accepted a password below its configured minimum")
	}
	if err := service.ValidatePassword("long-enough-password"); err != nil {
		t.Fatalf("HIPAA mode rejected a sufficiently long password: %v", err)
	}
	if service.IsCompliant("not-a-registered-check") {
		t.Fatal("IsCompliant() returned true for an unknown check")
	}
	if err := service.SetConfig(&ComplianceConfig{MinPasswordLength: 4, SessionTimeout: 0, DataRetention: 0}); err != nil {
		t.Fatalf("SetConfig() error = %v", err)
	}
	if service.GetConfig().MinPasswordLength != 8 || service.GetConfig().SessionTimeout != 5 {
		t.Fatalf("SetConfig() did not normalize config: %+v", service.GetConfig())
	}
}
