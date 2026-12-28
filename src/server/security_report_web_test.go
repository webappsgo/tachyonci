package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/database"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
)

type contactWebhookRoundTripperFunc func(*http.Request) (*http.Response, error)

func (roundTrip contactWebhookRoundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

type captureContactWebhookRoundTripper struct {
	body    string
	request *http.Request
}

func (capture *captureContactWebhookRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	capture.body = string(body)
	capture.request = request.Clone(request.Context())
	capture.request.Header = request.Header.Clone()
	return &http.Response{StatusCode: http.StatusAccepted, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
}

func TestSecurityReportNotificationSkipsWebhooksOverOverlay(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	trackingID, _, err := srv.securityReportService.Submit(context.Background(), 42, securityreports.Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "authentication", Severity: "high",
		Summary: "Private report", Reproduction: "Private reproduction", Impact: "Private impact", CreditPreference: "anonymous", DisclosureAgreed: true,
	}, securityreports.RequestMetadata{Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	srv.config.Server.Contact.Security.Webhooks = map[string]string{"generic": "https://hooks.example.test/security"}
	capture := &captureContactWebhookRoundTripper{}
	srv.contactWebhookHTTPClient = &http.Client{Transport: capture}
	for _, kind := range []overlayRequestKind{overlayRequestTor, overlayRequestI2P} {
		ctx := context.WithValue(context.Background(), overlayRequestContextKey{}, overlayRequestInfo{kind: kind})
		if srv.sendSecurityReportWebhooks(ctx, securityreports.EncryptedReport{TrackingID: trackingID}) {
			t.Fatalf("overlay kind %d unexpectedly counted webhook delivery", kind)
		}
	}
	if capture.request != nil {
		t.Fatal("overlay request triggered a clearnet webhook")
	}
}

func TestSecurityReportNotificationQueuesTransientWebhookFailure(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	trackingID, _, err := srv.securityReportService.Submit(context.Background(), 42, securityreports.Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "authentication", Severity: "high",
		Summary: "Private report", Reproduction: "Private reproduction", Impact: "Private impact", CreditPreference: "anonymous", DisclosureAgreed: true,
	}, securityreports.RequestMetadata{Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	srv.config.Server.Contact.Security.Webhooks = map[string]string{"generic": "https://hooks.example.test/security"}
	srv.contactWebhookHTTPClient = &http.Client{Transport: contactWebhookRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	if srv.sendSecurityReportNotification(context.Background(), trackingID) {
		t.Fatal("failed initial webhook handoff was counted as notified")
	}
	if srv.contactWebhookRetryQueue == nil || srv.contactWebhookRetryQueue.Pending() != 1 {
		t.Fatal("transient webhook failure was not accepted by the bounded retry queue")
	}
	srv.contactWebhookRetryQueue.Close()
}

func TestSecurityReportNotificationUsesSummaryWebhookAndCountsHandoff(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	trackingID, _, err := srv.securityReportService.Submit(context.Background(), 42, securityreports.Submission{
		Name: "Private Researcher", Email: "researcher@example.test", Component: "authentication", Severity: "high",
		Summary: "PRIVATE REPORT BODY", Reproduction: "Private reproduction", Impact: "Private impact", CreditPreference: "anonymous", DisclosureAgreed: true,
	}, securityreports.RequestMetadata{Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	srv.config.Server.Contact.Security.Webhooks = map[string]string{"generic": "https://hooks.example.test/security"}
	capture := &captureContactWebhookRoundTripper{}
	srv.contactWebhookHTTPClient = &http.Client{Transport: capture}
	if !srv.sendSecurityReportNotification(context.Background(), trackingID) {
		t.Fatal("successful summary webhook handoff was not reflected in notified")
	}
	if capture.request == nil || capture.request.Header.Get("X-Webhook-Event") != "security.report_received" {
		t.Fatalf("captured webhook request = %+v", capture.request)
	}
	if !strings.Contains(capture.body, trackingID) || !strings.Contains(capture.body, "authentication") || !strings.Contains(capture.body, "high") {
		t.Fatalf("summary webhook omitted report metadata: %s", capture.body)
	}
	for _, private := range []string{"PRIVATE REPORT BODY", "Private reproduction", "Private impact", "researcher@example.test", "Private Researcher"} {
		if strings.Contains(capture.body, private) {
			t.Fatalf("summary webhook exposed private report data %q: %s", private, capture.body)
		}
	}
}

func TestSecurityReportContactAPIReviewsThenStoresEncryptedSubmission(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.ContactPage.Antispam.MinFillSeconds = 0
	id := srv.securityIDAt(time.Now())
	challenge, err := srv.captchaService.Issue(context.Background(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	left, right, operator := 0, 0, "+"
	if _, err := fmt.Sscanf(challenge.Question, "What is %d %s %d?", &left, &operator, &right); err != nil {
		t.Fatal(err)
	}
	answer := left + right
	if operator == "-" {
		answer = left - right
	}
	formToken, err := srv.issuePublicFormToken(nil, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"security_id": id, "step": "submit", "form_token": formToken, "captcha_id": challenge.ID, "captcha_answer": strconv.Itoa(answer), "name": "Researcher", "email": "researcher@example.test", "component": "api", "severity": "high", "summary": "Private API vulnerability", "reproduction": "Step one", "impact": "Private impact", "credit_preference": "anonymous", "disclosure_days": 90, "disclosure_agreed": true}
	call := func() *httptest.ResponseRecorder {
		encoded, marshalErr := json.Marshal(body)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(encoded)))
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		srv.handleServerContactSubmitAPI(response, req)
		return response
	}
	first := call()
	var initial map[string]any
	if first.Code != http.StatusOK || json.Unmarshal(first.Body.Bytes(), &initial) != nil {
		t.Fatalf("initial API submission failed: %d %s", first.Code, first.Body.String())
	}
	data, _ := initial["data"].(map[string]any)
	reviewToken, _ := data["review_token"].(string)
	if reviewToken == "" {
		t.Fatalf("API response omitted review token: %s", first.Body.String())
	}
	var count int
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow("SELECT COUNT(*) FROM security_reports").Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("security report was stored before confirmation")
	}
	time.Sleep(2 * time.Second)
	body["step"], body["review_token"], body["confirmed"] = "confirm", reviewToken, true
	confirmed := call()
	var receipt map[string]any
	if confirmed.Code != http.StatusOK || json.Unmarshal(confirmed.Body.Bytes(), &receipt) != nil {
		t.Fatalf("confirmation failed: %d %s", confirmed.Code, confirmed.Body.String())
	}
	receiptData, _ := receipt["data"].(map[string]any)
	trackingID, _ := receiptData["tracking_id"].(string)
	if !strings.HasPrefix(trackingID, "sec_") || strings.Contains(confirmed.Body.String(), "status_token") {
		t.Fatalf("unexpected security report receipt: %s", confirmed.Body.String())
	}
	var encryptedBody, encryptedContact []byte
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow("SELECT body_enc, contact_enc FROM security_reports WHERE tracking_id = ?", trackingID).Scan(&encryptedBody, &encryptedContact)
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encryptedBody), "Private API vulnerability") || strings.Contains(string(encryptedContact), "researcher@example.test") {
		t.Fatal("security report data was stored in plaintext")
	}
}

func TestSecurityReportContactReviewsThenStoresEncryptedSubmission(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.ContactPage.Antispam.MinFillSeconds = 0
	srv.config.Server.ContactPage.Antispam.ReviewMinSeconds = 0
	securityID := srv.securityIDAt(time.Now())
	get := httptest.NewRequest(http.MethodGet, "/server/contact?security_id="+securityID, nil)
	getResponse := httptest.NewRecorder()
	srv.handleServerContact(getResponse, get)
	csrf := firstMatch(t, getResponse.Body.String(), `name="csrf_token" value="([^"]+)"`)
	formToken := firstMatch(t, getResponse.Body.String(), `name="form_token" value="([^"]+)"`)
	captchaID := firstMatch(t, getResponse.Body.String(), `name="captcha_id" value="([^"]+)"`)
	captchaQuestionMatches := regexp.MustCompile(`([0-9]+ [+-] [0-9]+)`).FindStringSubmatch(html.UnescapeString(getResponse.Body.String()))
	if len(captchaQuestionMatches) != 2 {
		t.Fatalf("security report form did not render an arithmetic challenge: %s", getResponse.Body.String())
	}
	captchaQuestion := captchaQuestionMatches[1]
	captchaFields := strings.Fields(captchaQuestion)
	left, leftErr := strconv.Atoi(captchaFields[0])
	right, rightErr := strconv.Atoi(captchaFields[2])
	if leftErr != nil || rightErr != nil {
		t.Fatalf("parse captcha question %q", captchaQuestion)
	}
	captchaAnswer := left + right
	if captchaFields[1] == "-" {
		captchaAnswer = left - right
	}
	if !strings.Contains(getResponse.Body.String(), "Security report details") {
		t.Fatalf("security report form did not render: %s", getResponse.Body.String())
	}
	if !strings.Contains(getResponse.Body.String(), "This form is only for security reports") || !strings.Contains(getResponse.Body.String(), "Avoid accessing or changing other people’s data") {
		t.Fatalf("security report form did not render the purpose and safety notices: %s", getResponse.Body.String())
	}

	form := url.Values{
		"csrf_token": {csrf}, "form_token": {formToken}, "step": {"submit"}, "security_id": {securityID}, "name": {"Researcher"}, "email": {"researcher@example.test"},
		"component": {"authentication"}, "severity": {"high"}, "summary": {"Private vulnerability"},
		"reproduction": {"Step one"}, "impact": {"Private account data could be exposed."},
		"credit_preference": {"anonymous"}, "disclosure_days": {"90"}, "disclosure_agreed": {"yes"},
		"captcha_id": {captchaID}, "captcha_answer": {strconv.Itoa(captchaAnswer)}, "website": {""},
	}
	firstRequest := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/contact?security_id="+securityID, strings.NewReader(form.Encode()))
	firstRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	firstRequest.Header.Set("Origin", "http://tachyonci.test")
	firstResponse := httptest.NewRecorder()
	srv.handleServerContact(firstResponse, firstRequest)
	if !strings.Contains(firstResponse.Body.String(), "Review your report") {
		t.Fatalf("first submission did not return the review step: %s", firstResponse.Body.String())
	}
	var count int
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow("SELECT COUNT(*) FROM security_reports").Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("security report was stored before the researcher confirmed the review")
	}

	form.Set("review_token", firstMatch(t, firstResponse.Body.String(), `name="review_token" value="([^"]+)"`))
	form.Set("confirmed", "true")
	form.Set("step", "confirm")
	time.Sleep(2 * time.Second)
	confirmRequest := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/contact?security_id="+securityID, strings.NewReader(form.Encode()))
	confirmRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirmRequest.Header.Set("Origin", "http://tachyonci.test")
	confirmResponse := httptest.NewRecorder()
	srv.handleServerContact(confirmResponse, confirmRequest)
	if !strings.Contains(confirmResponse.Body.String(), "Report received") {
		t.Fatalf("confirmation did not return a receipt: %s", confirmResponse.Body.String())
	}
	replayRequest := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/contact?security_id="+securityID, strings.NewReader(form.Encode()))
	replayRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayRequest.Header.Set("Origin", "http://tachyonci.test")
	replayResponse := httptest.NewRecorder()
	srv.handleServerContact(replayResponse, replayRequest)
	if !strings.Contains(replayResponse.Body.String(), "Please read the details and confirm") {
		t.Fatalf("replayed review token was not rejected: %s", replayResponse.Body.String())
	}
	trackingID := firstMatch(t, confirmResponse.Body.String(), `(sec_[0-9a-f]{16})`)
	var body, contact []byte
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow("SELECT body_enc, contact_enc FROM security_reports WHERE tracking_id = ?", trackingID).Scan(&body, &contact)
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "Private vulnerability") || strings.Contains(string(contact), "researcher@example.test") {
		t.Fatal("stored report or contact contains plaintext")
	}
}

func TestResearcherSecurityReportStatusPageConsumesDailyToken(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	trackingID, token, err := srv.securityReportService.Submit(context.Background(), 42, securityreports.Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "api", Severity: "high",
		Summary: "Private report summary", Reproduction: "Private steps", Impact: "Private impact",
		CreditPreference: "no", DisclosureAgreed: true,
	}, securityreports.RequestMetadata{Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.securityReportService.Update(context.Background(), trackingID, securityreports.ReportUpdate{
		Status: "triaged", Severity: "high", ResearcherComment: "We confirmed the issue.", DisclosureDate: "2026-12-15",
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/security/report/"+trackingID+"?token="+token+"&lang=fr", nil)
	response := httptest.NewRecorder()
	srv.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status page status = %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"État du signalement de sécurité", "Évalué", "Mise à jour de l’équipe de sécurité", "We confirmed the issue.", "2026-12-15"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("status page omitted %q", expected)
		}
	}
	for _, private := range []string{"Private report summary", "Private steps", "Private impact", "researcher@example.test"} {
		if strings.Contains(response.Body.String(), private) {
			t.Errorf("status page exposed private report data %q", private)
		}
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("sensitive status headers missing: Cache-Control=%q Referrer-Policy=%q", response.Header().Get("Cache-Control"), response.Header().Get("Referrer-Policy"))
	}
	replay := httptest.NewRecorder()
	srv.router.ServeHTTP(replay, request)
	if replay.Code != http.StatusNotFound {
		t.Fatalf("same-day status token replay status = %d, want 404", replay.Code)
	}
}

func TestAdminSecurityReportPageDecryptsAndAuditsReportView(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	trackingID, _, err := srv.securityReportService.Submit(context.Background(), 42, securityreports.Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "api", Severity: "medium",
		Summary: "Confidential report", Reproduction: "Private reproduction steps", Impact: "Sensitive impact",
		CreditPreference: "no", DisclosureAgreed: true,
	}, securityreports.RequestMetadata{UserAgent: "researcher-agent/1", Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/reports/"+trackingID, nil)
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator", Enabled: true}))
	response := httptest.NewRecorder()
	srv.handleAdminSecurityReports(response, request)
	for _, expected := range []string{"Confidential report", "Private reproduction steps", "researcher@example.test", trackingID} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("admin report page omitted %q: %s", expected, response.Body.String())
		}
	}
	if !strings.Contains(response.Body.String(), "This decrypted report is visible only") {
		t.Fatal("admin report page omitted the private-view notice")
	}
	var actionCount int
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = ? AND details = ?", "security.report_viewed", "tracking_id="+trackingID).Scan(&actionCount)
	}); err != nil {
		t.Fatal(err)
	}
	if actionCount != 1 {
		t.Fatalf("security.report_viewed audit count = %d, want 1", actionCount)
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "/server/administration/security/reports/"+trackingID, nil)
	frenchRequest.Header.Set("Accept-Language", "fr")
	frenchRequest = frenchRequest.WithContext(admin.WithContext(frenchRequest.Context(), &admin.Account{ID: 1, Username: "operator", Enabled: true}))
	frenchResponse := httptest.NewRecorder()
	srv.handleAdminSecurityReports(frenchResponse, frenchRequest)
	if frenchResponse.Code != http.StatusOK || !strings.Contains(frenchResponse.Body.String(), "Rapport de sécurité") || !strings.Contains(frenchResponse.Body.String(), "Gravité") || !strings.Contains(frenchResponse.Body.String(), "Moyenne") {
		t.Fatalf("French admin report detail page = %d %s", frenchResponse.Code, frenchResponse.Body.String())
	}
}

func TestAdminSecurityReportCanBeTriagedAndDisclosed(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	trackingID, _, err := srv.securityReportService.Submit(context.Background(), 42, securityreports.Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "api", Severity: "medium",
		Summary: "Disclosure test", Reproduction: "Reproduce", Impact: "Impact", CreditPreference: "handle",
		CreditHandle: "Researcher One", DisclosureAgreed: true,
	}, securityreports.RequestMetadata{Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	srv.auditService = audit.NewService(audit.NewSQLRepositoryWithDatabase(srv.db), &audit.Config{Enabled: true})
	srv.csrfManager = NewCSRFManager()
	csrf, err := srv.csrfManager.GenerateToken("admin:admin-session")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {csrf}, "status": {"disclosed"}, "severity": {"high"},
		"researcher_comment": {"The fix is released."}, "disclosure_date": {"2026-11-26"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/reports/"+trackingID, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "admin-session"})
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator", Enabled: true}))
	response := httptest.NewRecorder()
	srv.handleAdminSecurityReports(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("triage POST status = %d; response: %s", response.Code, response.Body.String())
	}
	var status string
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow("SELECT status FROM security_reports WHERE tracking_id = ?", trackingID).Scan(&status)
	}); err != nil {
		t.Fatal(err)
	}
	if status != "disclosed" {
		t.Fatalf("stored report status = %q, want disclosed", status)
	}
	var thanks int
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow("SELECT COUNT(*) FROM security_thanks WHERE tracking_id = ?", trackingID).Scan(&thanks)
	}); err != nil {
		t.Fatal(err)
	}
	if thanks != 1 {
		t.Fatalf("public thanks rows = %d, want 1", thanks)
	}
}

func TestAdminSecurityReportQueueFiltersAndSortsReports(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	create := func(summary string) string {
		t.Helper()
		trackingID, _, err := srv.securityReportService.Submit(context.Background(), 42, securityreports.Submission{
			Name: "Researcher", Email: "researcher@example.test", Component: "api", Severity: "medium",
			Summary: summary, Reproduction: "Reproduce", Impact: "Impact", CreditPreference: "no", DisclosureAgreed: true,
		}, securityreports.RequestMetadata{Timestamp: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
		return trackingID
	}
	triagedID := create("Triaged summary")
	create("Received summary")
	if _, err := srv.securityReportService.Update(context.Background(), triagedID, securityreports.ReportUpdate{
		Status: "triaged", Severity: "medium",
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/reports?status=triaged&sort=summary", nil)
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator", Enabled: true}))
	response := httptest.NewRecorder()
	srv.handleAdminSecurityReports(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Triaged summary") || strings.Contains(response.Body.String(), "Received summary") {
		t.Fatalf("filtered security report queue returned status %d or wrong reports: %s", response.Code, response.Body.String())
	}
}

func firstMatch(t *testing.T, content, expression string) string {
	t.Helper()
	match := regexp.MustCompile(expression).FindStringSubmatch(content)
	if len(match) != 2 {
		t.Fatalf("expression %q did not match response", expression)
	}
	return match[1]
}
