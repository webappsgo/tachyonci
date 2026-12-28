package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/compliance"
)

func TestComplianceStandardsAPIListsAndUpdatesCatalog(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "compliance-api-admin", "correct-horse-battery")
	call := func(method, body string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/server/administration/compliance/standards", strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if authenticated {
			req = req.WithContext(admin.WithContext(req.Context(), account))
		}
		response := httptest.NewRecorder()
		srv.handleComplianceStandardsAPI(response, req)
		return response
	}
	if got := call(http.MethodGet, "", false); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"standard":"gdpr","enabled":false`) {
		t.Fatalf("standards GET = %d %s", got.Code, got.Body.String())
	}
	invalidRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/compliance/standards?lang=fr", strings.NewReader(`{}`))
	invalidRequest = invalidRequest.WithContext(admin.WithContext(invalidRequest.Context(), account))
	invalidResponse := httptest.NewRecorder()
	srv.handleComplianceStandardsAPI(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidResponse.Body.String(), "La demande est invalide.") {
		t.Fatalf("French invalid standards PATCH = %d %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	if got := call(http.MethodPatch, `{"standard":"gdpr","enabled":true}`, true); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"changed":true`) {
		t.Fatalf("standards PATCH = %d %s", got.Code, got.Body.String())
	}
	if got := call(http.MethodPatch, `{"standard":"unknown","enabled":true}`, true); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown standard PATCH = %d", got.Code)
	}
	if got := call(http.MethodPatch, `{"standard":"gdpr","enabled":false,"extra":true}`, true); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("extra field PATCH = %d", got.Code)
	}
}

func TestComplianceAPIStatusIsNotCertification(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if _, err := srv.complianceService.SetStandardEnabled(compliance.StandardGDPR, true); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/compliance", nil)
	response := httptest.NewRecorder()
	srv.handleComplianceStatusAPI(response, req)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"compliant":true`) || !strings.Contains(response.Body.String(), `"score":null`) || !strings.Contains(response.Body.String(), `"status":"not_assessed"`) {
		t.Fatalf("compliance status response = %d %s", response.Code, response.Body.String())
	}
}

func TestComplianceReportAndBreachAPIsPersistRecords(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := createAdminProfileTestAccount(t, srv, "compliance-record-admin", "correct-horse-battery")
	call := func(handler http.HandlerFunc, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req = req.WithContext(admin.WithContext(req.Context(), account))
		response := httptest.NewRecorder()
		handler(response, req)
		return response
	}
	report := call(srv.handleComplianceReportAPI, http.MethodPost, "/api/v1/server/administration/compliance/report", `{}`)
	if report.Code != http.StatusAccepted || !strings.Contains(report.Body.String(), `"report_id"`) || !strings.Contains(report.Body.String(), `"status":"queued"`) {
		t.Fatalf("report POST = %d %s", report.Code, report.Body.String())
	}
	var reportBody struct {
		Data struct {
			ReportID string `json:"report_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(report.Body.Bytes(), &reportBody); err != nil || reportBody.Data.ReportID == "" {
		t.Fatalf("decode report response: %v", err)
	}
	reportID := reportBody.Data.ReportID
	loaded := call(srv.handleComplianceReportAPI, http.MethodGet, "/api/v1/server/administration/compliance/report/"+reportID, "")
	if loaded.Code == http.StatusAccepted {
		if err := srv.complianceService.ProcessQueuedReports(context.Background()); err != nil {
			t.Fatal(err)
		}
		loaded = call(srv.handleComplianceReportAPI, http.MethodGet, "/api/v1/server/administration/compliance/report/"+reportID, "")
	}
	if loaded.Code != http.StatusOK || !strings.Contains(loaded.Body.String(), `"generated_at"`) {
		t.Fatalf("report GET = %d %s", loaded.Code, loaded.Body.String())
	}
	breach := call(srv.handleComplianceBreachesAPI, http.MethodPost, "/api/v1/server/administration/compliance/breaches", `{"occurred_at":"2026-01-01T00:00:00Z","discovered_at":"2026-01-01T01:00:00Z","severity":"high","type":"data_exposure","summary":"Incident","description":"Incident details","affected_data":["profile"],"detection_method":"manual","containment":""}`)
	if breach.Code != http.StatusCreated || !strings.Contains(breach.Body.String(), `"status":"detected"`) {
		t.Fatalf("breach POST = %d %s", breach.Code, breach.Body.String())
	}
	var breachBody struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(breach.Body.Bytes(), &breachBody); err != nil || breachBody.Data.ID == "" {
		t.Fatalf("decode breach response: %v", err)
	}
	breachID := breachBody.Data.ID
	updated := call(srv.handleComplianceBreachesAPI, http.MethodPatch, "/api/v1/server/administration/compliance/breaches/"+breachID, `{"status":"contained","containment":"Access revoked","root_cause":"Credential exposed","remediation":"Rotate credentials"}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"status":"contained"`) {
		t.Fatalf("breach PATCH = %d %s", updated.Code, updated.Body.String())
	}
	backward := call(srv.handleComplianceBreachesAPI, http.MethodPatch, "/api/v1/server/administration/compliance/breaches/"+breachID, `{"status":"investigating"}`)
	if backward.Code != http.StatusUnprocessableEntity || !strings.Contains(backward.Body.String(), `"error":"INVALID_TRANSITION"`) {
		t.Fatalf("backward breach PATCH = %d %s", backward.Code, backward.Body.String())
	}
	loadedBreach := call(srv.handleComplianceBreachesAPI, http.MethodGet, "/api/v1/server/administration/compliance/breaches/"+breachID, "")
	if loadedBreach.Code != http.StatusOK || !strings.Contains(loadedBreach.Body.String(), `"affected_count":0`) || !strings.Contains(loadedBreach.Body.String(), `"root_cause":"Credential exposed"`) || !strings.Contains(loadedBreach.Body.String(), `"remediation":"Rotate credentials"`) {
		t.Fatalf("breach GET after update = %d %s", loadedBreach.Code, loadedBreach.Body.String())
	}
	if _, err := srv.complianceService.SetStandardEnabled(compliance.StandardGDPR, true); err != nil {
		t.Fatal(err)
	}
	authorityReport := call(srv.handleComplianceBreachesAPI, http.MethodGet, "/api/v1/server/administration/compliance/breaches/"+breachID+"/report?authority=gdpr&format=json", "")
	if authorityReport.Code != http.StatusOK || authorityReport.Header().Get("Content-Disposition") == "" || !strings.Contains(authorityReport.Body.String(), `"notify_deadline"`) || !strings.Contains(authorityReport.Body.String(), `"timeline"`) {
		t.Fatalf("breach authority report = %d %q %s", authorityReport.Code, authorityReport.Header().Get("Content-Disposition"), authorityReport.Body.String())
	}
	disabledAuthority := call(srv.handleComplianceBreachesAPI, http.MethodGet, "/api/v1/server/administration/compliance/breaches/"+breachID+"/report?authority=hipaa", "")
	if disabledAuthority.Code != http.StatusUnprocessableEntity || !strings.Contains(disabledAuthority.Body.String(), `"error":"AUTHORITY_NOT_ENABLED"`) {
		t.Fatalf("disabled authority report = %d %s", disabledAuthority.Code, disabledAuthority.Body.String())
	}
	resolved := call(srv.handleComplianceBreachesAPI, http.MethodPost, "/api/v1/server/administration/compliance/breaches/"+breachID+"/resolve", `{"root_cause":"Final root cause","remediation":"Final remediation"}`)
	if resolved.Code != http.StatusOK {
		t.Fatalf("breach resolve POST = %d %s", resolved.Code, resolved.Body.String())
	}
	loadedBreach = call(srv.handleComplianceBreachesAPI, http.MethodGet, "/api/v1/server/administration/compliance/breaches/"+breachID, "")
	if loadedBreach.Code != http.StatusOK || !strings.Contains(loadedBreach.Body.String(), `"status":"resolved"`) || !strings.Contains(loadedBreach.Body.String(), `"root_cause":"Final root cause"`) || !strings.Contains(loadedBreach.Body.String(), `"remediation":"Final remediation"`) {
		t.Fatalf("resolved breach GET = %d %s", loadedBreach.Code, loadedBreach.Body.String())
	}
}
