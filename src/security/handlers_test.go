package security

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

type handlerTestSecurityRepository struct {
	report  *SecurityReport
	err     error
	filters map[string]interface{}
}

func TestSecurityIDExtractionUsesConfiguredAPIVersion(t *testing.T) {
	if got, err := extractIDFromPath("/api/v7/builds/42/security", "/api/v1/builds/"); err != nil || got != 42 {
		t.Fatalf("extractIDFromPath() = (%d, %v), want (42, nil)", got, err)
	}
}

func (r *handlerTestSecurityRepository) CreateReport(_ context.Context, report *SecurityReport) error {
	r.report = report
	return r.err
}

func (r *handlerTestSecurityRepository) GetReportByBuildID(_ context.Context, _ int) ([]*SecurityReport, error) {
	return []*SecurityReport{r.report}, r.err
}

func (r *handlerTestSecurityRepository) GetReportByID(context.Context, int) (*SecurityReport, error) {
	return r.report, r.err
}

func (r *handlerTestSecurityRepository) ListReports(_ context.Context, filters map[string]interface{}) ([]*SecurityReport, error) {
	r.filters = filters
	return []*SecurityReport{r.report}, r.err
}

func adminSecurityRequest(method, target string) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	return request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: 1, IsAdmin: true}))
}

func TestSecurityHandlersListFiltersErrorsAndQueueScans(t *testing.T) {
	repo := &handlerTestSecurityRepository{report: &SecurityReport{ID: 4, BuildID: 9}}
	service := &Service{repo: repo, config: &ScanConfig{}, scanQueue: make(chan *ScanRequest, 1)}
	handler := NewHandler(service)
	handler.SetBuildAuthorizer(func(_ context.Context, buildID, userID int) bool {
		return (buildID == 9 && userID == 1) || (buildID == 42 && userID == 8)
	})
	handler.SetScanTargetResolver(func(_ context.Context, buildID, userID int) (string, error) {
		if buildID != 9 || userID != 3 {
			return "", errors.New("build access denied")
		}
		return "/workspace/project-4/build-9", nil
	})
	list := httptest.NewRecorder()
	request := adminSecurityRequest(http.MethodGet, "/api/v1/security/reports?build_id=9&scan_type=sast&tool=semgrep&passed=true&has_critical=true&has_high=true&limit=12")
	handler.ListSecurityReports(list, request)
	if list.Code != http.StatusOK || repo.filters["user_id"] != 1 || repo.filters["build_id"] != 9 || repo.filters["scan_type"] != "sast" || repo.filters["tool"] != "semgrep" || repo.filters["passed"] != true || repo.filters["has_critical"] != true || repo.filters["has_high"] != true || repo.filters["limit"] != nil {
		t.Fatalf("ListSecurityReports() = %d, filters=%v body=%s", list.Code, repo.filters, list.Body.String())
	}
	invalidFilter := httptest.NewRecorder()
	handler.ListSecurityReports(invalidFilter, adminSecurityRequest(http.MethodGet, "/api/v1/security/reports?build_id=nope&limit=bad&has_critical=false"))
	if invalidFilter.Code != http.StatusOK || len(repo.filters) != 1 || repo.filters["user_id"] != 1 {
		t.Fatalf("invalid optional filters were retained: status=%d filters=%v", invalidFilter.Code, repo.filters)
	}

	buildReports := httptest.NewRecorder()
	handler.GetBuildSecurityReports(buildReports, adminSecurityRequest(http.MethodGet, "/api/v1/builds/9/security"))
	if buildReports.Code != http.StatusOK || !strings.Contains(buildReports.Body.String(), `"build_id":9`) {
		t.Fatalf("GetBuildSecurityReports() = %d %s", buildReports.Code, buildReports.Body.String())
	}
	queued := httptest.NewRecorder()
	queuedRequest := httptest.NewRequest(http.MethodPost, "/api/v1/builds/9/security/scan", nil)
	queuedRequest = queuedRequest.WithContext(context.WithValue(queuedRequest.Context(), users.UserContextKey, &users.User{ID: 3}))
	handler.TriggerScan(queued, queuedRequest)
	if queued.Code != http.StatusAccepted || len(service.scanQueue) != 1 {
		t.Fatalf("TriggerScan() = %d with queue length %d", queued.Code, len(service.scanQueue))
	}
	if got := <-service.scanQueue; got.BuildID != 9 || got.Target != "/workspace/project-4/build-9" {
		t.Fatalf("queued scan = %+v", got)
	}

	repo.err = errors.New("storage failure")
	for _, tc := range []struct {
		name string
		path string
		call func(http.ResponseWriter, *http.Request)
		want int
	}{
		{"build reports", "/api/v1/builds/9/security", handler.GetBuildSecurityReports, http.StatusInternalServerError},
		{"single report", "/api/v1/security/reports/4", handler.GetSecurityReport, http.StatusNotFound},
		{"list reports", "/api/v1/security/reports", handler.ListSecurityReports, http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tc.call(rec, adminSecurityRequest(http.MethodGet, tc.path))
			if rec.Code != tc.want {
				t.Errorf("storage error status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestTriggerScanRejectsOverridesAndFullQueue(t *testing.T) {
	service := &Service{config: &ScanConfig{}, scanQueue: make(chan *ScanRequest, 1)}
	handler := NewHandler(service)
	handler.SetScanTargetResolver(func(context.Context, int, int) (string, error) { return "/workspace", nil })
	request := httptest.NewRequest(http.MethodPost, "/api/v1/builds/9/security/scan", strings.NewReader(`{"enable_secret_scan":false}`))
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: 3}))
	response := httptest.NewRecorder()
	handler.TriggerScan(response, request)
	if response.Code != http.StatusBadRequest || len(service.scanQueue) != 0 {
		t.Fatalf("configuration override status/queue = %d/%d, want 400/0", response.Code, len(service.scanQueue))
	}
	service.scanQueue <- &ScanRequest{}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/builds/9/security/scan", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: 3}))
	response = httptest.NewRecorder()
	handler.TriggerScan(response, request)
	if response.Code != http.StatusServiceUnavailable || len(service.scanQueue) != 1 {
		t.Fatalf("full queue status/queue = %d/%d, want 503/1", response.Code, len(service.scanQueue))
	}
}

func TestTriggerScanRequiresAuthenticatedOwnedWorkspace(t *testing.T) {
	service := &Service{config: &ScanConfig{}, scanQueue: make(chan *ScanRequest, 1)}
	handler := NewHandler(service)
	handler.SetScanTargetResolver(func(context.Context, int, int) (string, error) {
		return "", errors.New("not found")
	})
	unauthenticated := httptest.NewRecorder()
	handler.TriggerScan(unauthenticated, httptest.NewRequest(http.MethodPost, "/api/v1/builds/7/security/scan", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated scan status = %d, want 401", unauthenticated.Code)
	}
	deniedRequest := httptest.NewRequest(http.MethodPost, "/api/v1/builds/7/security/scan", nil)
	deniedRequest = deniedRequest.WithContext(context.WithValue(deniedRequest.Context(), users.UserContextKey, &users.User{ID: 2}))
	denied := httptest.NewRecorder()
	handler.TriggerScan(denied, deniedRequest)
	if denied.Code != http.StatusNotFound || len(service.scanQueue) != 0 {
		t.Fatalf("inaccessible workspace scan status/queue = %d/%d, want 404/0", denied.Code, len(service.scanQueue))
	}
}

func TestSecurityReportsAreScopedToProjectOwner(t *testing.T) {
	repo := &handlerTestSecurityRepository{report: &SecurityReport{ID: 5, BuildID: 42}}
	handler := NewHandler(&Service{repo: repo})
	handler.SetBuildAuthorizer(func(_ context.Context, buildID, userID int) bool { return buildID == 42 && userID == 8 })
	request := httptest.NewRequest(http.MethodGet, "/api/v1/builds/42/security", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: 9}))
	response := httptest.NewRecorder()
	handler.GetBuildSecurityReports(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("non-owner report status = %d, want 404", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/security/reports/5", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: 9}))
	response = httptest.NewRecorder()
	handler.GetSecurityReport(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("non-owner report detail status = %d, want 404", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/security/reports", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: 9}))
	response = httptest.NewRecorder()
	handler.ListSecurityReports(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"build_id":42`) {
		t.Fatalf("non-owner report list status/body = %d/%s", response.Code, response.Body.String())
	}
	adminRequest := httptest.NewRequest(http.MethodGet, "/api/v1/builds/42/security", nil)
	adminRequest = adminRequest.WithContext(context.WithValue(adminRequest.Context(), users.UserContextKey, &users.User{ID: 9, IsAdmin: true}))
	adminResponse := httptest.NewRecorder()
	handler.GetBuildSecurityReports(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusNotFound {
		t.Fatalf("regular-user admin cross-tenant report status = %d, want 404", adminResponse.Code)
	}
}

func TestSecurityHandlersValidateIDsAndExposeConfiguration(t *testing.T) {
	repo := &handlerTestSecurityRepository{report: &SecurityReport{ID: 3, BuildID: 8, Tool: "scanner"}}
	service := &Service{repo: repo, config: &ScanConfig{EnableVulnScan: true}}
	handler := NewHandler(service)
	handler.SetBuildAuthorizer(func(_ context.Context, buildID, userID int) bool { return buildID == 8 && userID == 1 })
	for _, tc := range []struct {
		path string
		call func(http.ResponseWriter, *http.Request)
	}{
		{"/api/v1/builds/nope/security", handler.GetBuildSecurityReports},
		{"/api/v1/security/reports/nope", handler.GetSecurityReport},
		{"/api/v1/builds/nope/security/scan", handler.TriggerScan},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		tc.call(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("malformed ID status = %d, want 400", rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	handler.GetSecurityReport(rec, adminSecurityRequest(http.MethodGet, "/api/v1/security/reports/3"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tool":"scanner"`) {
		t.Fatalf("GetSecurityReport() = %d %s", rec.Code, rec.Body.String())
	}
	configRec := httptest.NewRecorder()
	handler.GetConfig(configRec, httptest.NewRequest(http.MethodGet, "/api/v1/security/config", nil))
	if configRec.Code != http.StatusOK || !strings.Contains(configRec.Body.String(), `"enable_vuln_scan":true`) {
		t.Fatalf("GetConfig() = %d %s", configRec.Code, configRec.Body.String())
	}
	badConfig := httptest.NewRecorder()
	handler.UpdateConfig(badConfig, httptest.NewRequest(http.MethodPut, "/api/v1/security/config", strings.NewReader("{")))
	if badConfig.Code != http.StatusBadRequest {
		t.Fatalf("UpdateConfig(invalid JSON) status = %d", badConfig.Code)
	}
	updated := httptest.NewRecorder()
	handler.UpdateConfig(updated, httptest.NewRequest(http.MethodPut, "/api/v1/security/config", strings.NewReader(`{"enable_sast":false}`)))
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "updated") {
		t.Fatalf("UpdateConfig() = %d %s", updated.Code, updated.Body.String())
	}
	stats := httptest.NewRecorder()
	handler.GetStatistics(stats, httptest.NewRequest(http.MethodGet, "/api/v1/security/statistics", nil))
	if stats.Code != http.StatusNotImplemented {
		t.Fatalf("GetStatistics(fake repo) status = %d", stats.Code)
	}
}

func TestSendWebhookValidatesPayloadAndDestination(t *testing.T) {
	if err := SendWebhook("https://example.com/hook", nil); err == nil {
		t.Fatal("SendWebhook(nil) unexpectedly succeeded")
	}
	for _, target := range []string{
		"http://example.com/hook",
		"https://user:password@example.com/hook",
		"https://localhost/hook",
		"https://127.0.0.1/hook",
		"https://example.com:8443/hook",
	} {
		if _, err := validateWebhookURL(target); err == nil {
			t.Errorf("validateWebhookURL(%q) unexpectedly succeeded", target)
		}
	}
	if _, err := validateWebhookURL("https://example.com/hook"); err != nil {
		t.Fatalf("validate public HTTPS URL: %v", err)
	}
	if isPublicWebhookIP(net.ParseIP("10.0.0.1")) || isPublicWebhookIP(net.ParseIP("::1")) || !isPublicWebhookIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public IP classification does not reject private/loopback addresses")
	}
}
