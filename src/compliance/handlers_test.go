package compliance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestComplianceHandlersExposeModesConfigAndPresets(t *testing.T) {
	handlers := NewHandlers(NewService(nil))
	get := func(path string, handler http.HandlerFunc) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}
	configRec := get("/compliance/config", handlers.GetConfig)
	var configResponse struct {
		OK   bool             `json:"ok"`
		Data ComplianceConfig `json:"data"`
	}
	if configRec.Code != http.StatusOK || json.Unmarshal(configRec.Body.Bytes(), &configResponse) != nil || !configResponse.OK || configResponse.Data.Mode != ModeNone {
		t.Fatalf("GetConfig() = %d %s", configRec.Code, configRec.Body.String())
	}
	modesRec := get("/compliance/modes", handlers.ListModes)
	if modesRec.Code != http.StatusOK || !strings.Contains(modesRec.Body.String(), `"ok":true`) || !strings.Contains(modesRec.Body.String(), `"mode":"hipaa"`) || !strings.Contains(modesRec.Body.String(), `"mode":"iso27001"`) {
		t.Fatalf("ListModes() = %d %s", modesRec.Code, modesRec.Body.String())
	}
	if got := get("/compliance/preset", handlers.GetPreset); got.Code != http.StatusBadRequest {
		t.Fatalf("GetPreset(missing mode) status = %d", got.Code)
	}
	presetRec := get("/compliance/preset?mode=gdpr", handlers.GetPreset)
	if presetRec.Code != http.StatusOK || !strings.Contains(presetRec.Body.String(), `"ok":true`) || !strings.Contains(presetRec.Body.String(), `"mode":"gdpr"`) {
		t.Fatalf("GetPreset(GDPR) = %d %s", presetRec.Code, presetRec.Body.String())
	}
}

func TestComplianceHandlersUpdateModeAndRunChecks(t *testing.T) {
	handlers := NewHandlers(NewService(nil))
	for _, body := range []struct {
		body string
		want int
	}{
		{"{", http.StatusBadRequest},
	} {
		req := httptest.NewRequest(http.MethodPost, "/compliance/mode", strings.NewReader(body.body))
		rec := httptest.NewRecorder()
		handlers.SetMode(rec, req)
		if rec.Code != body.want {
			t.Errorf("SetMode(%s) status = %d, want %d", body.body, rec.Code, body.want)
		}
	}
	req := httptest.NewRequest(http.MethodPut, "/compliance/config", strings.NewReader(`{"mode":"gdpr","enabled":true,"require_encryption":true,"require_audit":true,"min_password_length":8,"session_timeout":10,"data_retention":30}`))
	rec := httptest.NewRecorder()
	handlers.UpdateConfig(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"updated"`) {
		t.Fatalf("UpdateConfig() = %d %s", rec.Code, rec.Body.String())
	}
	modeReq := httptest.NewRequest(http.MethodPost, "/compliance/mode", strings.NewReader(`{"mode":"gdpr"}`))
	modeRec := httptest.NewRecorder()
	handlers.SetMode(modeRec, modeReq)
	if modeRec.Code != http.StatusOK || !strings.Contains(modeRec.Body.String(), `"mode":"gdpr"`) {
		t.Fatalf("SetMode(GDPR) = %d %s", modeRec.Code, modeRec.Body.String())
	}
	runReq := httptest.NewRequest(http.MethodPost, "/compliance/run", nil).WithContext(context.Background())
	runRec := httptest.NewRecorder()
	handlers.RunCompliance(runRec, runReq)
	if runRec.Code != http.StatusOK || !strings.Contains(runRec.Body.String(), `"status":"completed"`) {
		t.Fatalf("RunCompliance() = %d %s", runRec.Code, runRec.Body.String())
	}
}

func TestComplianceEnabledRunReportsFailedChecksAndRecommendations(t *testing.T) {
	config := GetPresetConfig(ModeHIPAA)
	config.RequireMFA = false
	config.RequireAudit = false
	service := NewService(config)
	report, err := service.RunCompliance(context.Background())
	if err != nil {
		t.Fatalf("RunCompliance() error = %v", err)
	}
	if report.Status != "completed" || report.Compliant || report.TotalChecks == 0 || report.FailedChecks == 0 || report.PassedChecks+report.FailedChecks != report.TotalChecks {
		t.Fatalf("HIPAA compliance report = %+v", report)
	}
	if len(report.Recommendations) == 0 {
		t.Fatal("failed compliance checks did not produce remediation guidance")
	}
}
