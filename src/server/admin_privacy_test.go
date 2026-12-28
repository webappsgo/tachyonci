package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminPrivacyAPIAuthenticationValidationAndPersistence(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	srv := &Server{config: &config.Config{
		Server: config.ServerSettings{APIVersion: "v1", AdminPath: "administration"},
		Privacy: config.PrivacyConfig{
			HashReportIPs: true, ConsentPolicyVersion: "1", ConsentShowUntilAcknowledged: true,
			ConsentShowPreferences: true, ConsentPolicyURL: "/server/privacy", DataStoredOnServer: true,
			CookieEssential: config.PrivacyCookieCategory{Enabled: true},
		},
	}}
	request := func(method, body string, authenticated bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/administration/privacy", strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if authenticated {
			req = req.WithContext(admin.WithContext(req.Context(), &admin.Account{ID: 1, Username: "operator"}))
		}
		response := httptest.NewRecorder()
		srv.handleAdminPrivacyAPI(response, req)
		return response
	}
	if got := request(http.MethodGet, "", false); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", got.Code)
	}
	body := `{"hash_report_ips":true,"consent_policy_version":"2","consent_show_until_acknowledged":true,"consent_show_preferences":true,"consent_message":"Essential cookies only","consent_message_if_sold":"Data may be sold","consent_policy_text":"Privacy","consent_policy_url":"/server/privacy","consent_decline_text":"Decline","consent_accept_text":"Accept","consent_preferences_text":"Preferences","data_sold":false}`
	if got := request(http.MethodPatch, `{"consent_policy_version":"bad version"}`, true); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid update status = %d, want 400: %s", got.Code, got.Body.String())
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.d", "privacy.yml")); !os.IsNotExist(err) {
		t.Fatalf("invalid update wrote privacy config: stat error = %v", err)
	}
	if got := request(http.MethodPatch, body, true); got.Code != http.StatusOK {
		t.Fatalf("valid update status = %d, want 200: %s", got.Code, got.Body.String())
	}
	info, err := os.Stat(filepath.Join(configDir, "server.d", "privacy.yml"))
	if err != nil {
		t.Fatalf("privacy config was not persisted: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("privacy config permissions = %04o, want 0600", info.Mode().Perm())
	}
	if got := request(http.MethodGet, "", true); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"consent_policy_version":"2"`) {
		t.Fatalf("read settings status/body = %d/%s", got.Code, got.Body.String())
	}
	if got := request(http.MethodPatch, `{"data_sold":true}`, true); got.Code != http.StatusOK {
		t.Fatalf("partial update status = %d, want 200: %s", got.Code, got.Body.String())
	}
	if got := request(http.MethodGet, "", true); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"consent_policy_version":"2"`) || !strings.Contains(got.Body.String(), `"data_sold":true`) {
		t.Fatalf("partial update did not preserve omitted settings: %d %s", got.Code, got.Body.String())
	}
	deploymentSettings := `{"data_sharing":[{"condition":"analytics","when":"With consent","data":"Page views"}],"retention_period":"Retain for 14 days.","third_party_services":[{"name":"Metrics","purpose":"Analytics","data_sent":"Page views","policy_url":"https://metrics.example/policy"}],"cookie_analytics":{"enabled":true,"description":"Analytics cookies.","description_suffix_not_sold":"Not sold.","description_suffix_sold":"Shared."}}`
	if got := request(http.MethodPatch, deploymentSettings, true); got.Code != http.StatusOK {
		t.Fatalf("deployment privacy update status = %d, want 200: %s", got.Code, got.Body.String())
	}
	if got := request(http.MethodGet, "", true); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"retention_period":"Retain for 14 days."`) || !strings.Contains(got.Body.String(), `"third_party_services":[{"name":"Metrics"`) {
		t.Fatalf("deployment privacy fields missing after save: %d %s", got.Code, got.Body.String())
	}
}

func TestPrivacySettingsFromFormAndStrictListDecoding(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(
		"hash_report_ips=on&data_sold=on&data_stored_on_server=on&show_until_acknowledged=on&show_preferences=on&retention_export_available=on&retention_deletion_available=on&preferences_enabled=on&analytics_enabled=on&policy_version=2&policy_text=Policy&policy_url=%2Fprivacy&message=Hello&message_if_sold=Sold&decline_text=No&accept_text=Yes&preferences_text=Choose&retention_period=30+days&essential_description=Required&preferences_description=Preferences&analytics_description=Analytics&analytics_suffix_not_sold=Not+sold&analytics_suffix_sold=Shared&sharing_json=%5B%7B%22condition%22%3A%22consent%22%7D%5D&third_party_json=%5B%7B%22name%22%3A%22Metrics%22%7D%5D"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	settings, err := privacySettingsFromForm(request, config.PrivacyConfig{})
	if err != nil {
		t.Fatalf("valid privacy form rejected: %v", err)
	}
	if !settings.HashReportIPs || !settings.DataSold || !settings.DataStoredOnServer || !settings.ConsentShowUntilAcknowledged || !settings.ConsentShowPreferences || !settings.RetentionExportAvailable || !settings.RetentionDeletionAvailable || !settings.CookiePreferences.Enabled || !settings.CookieAnalytics.Enabled {
		t.Fatalf("privacy checkboxes not applied: %+v", settings)
	}
	if settings.ConsentPolicyVersion != "2" || settings.RetentionPeriod != "30 days" || len(settings.DataSharing) != 1 || len(settings.ThirdPartyServices) != 1 {
		t.Fatalf("privacy form fields not applied: %+v", settings)
	}

	for _, input := range []string{"", "{}", "[] []", `[{"unknown":true}]`, "["} {
		t.Run("reject_"+input, func(t *testing.T) {
			var target []config.PrivacyDataSharing
			if err := decodePrivacyFormList(input, &target); err == nil {
				t.Fatalf("decodePrivacyFormList(%q) unexpectedly succeeded", input)
			}
		})
	}
	var target []config.PrivacyDataSharing
	if err := decodePrivacyFormList(`[]`, &target); err != nil || target == nil || len(target) != 0 {
		t.Fatalf("empty array result = %#v, %v", target, err)
	}
	if err := decodePrivacyFormList(`[{}] trailing`, &target); err == nil {
		t.Fatal("trailing JSON data was accepted")
	}
}

func TestAdminPrivacyPageRendersEnforcesCSRFAndSavesSettings(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.auditService = nil
	srv.config.Privacy.CookieEssential.Enabled = true
	account := &UserContext{ID: 1, Username: "privacy-operator", IsAdmin: true}
	get := httptest.NewRecorder()
	srv.handleAdminPrivacyPage(get, httptest.NewRequest(http.MethodGet, "/server/administration/privacy", nil), account)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `name="sharing_json"`) || !strings.Contains(get.Body.String(), `name="third_party_json"`) {
		t.Fatalf("admin privacy page = %d %s", get.Code, get.Body.String())
	}
	missingCSRF := httptest.NewRequest(http.MethodPost, "/server/administration/privacy", strings.NewReader("data_sold=on"))
	missingCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	missingResponse := httptest.NewRecorder()
	srv.handleAdminPrivacyPage(missingResponse, missingCSRF, account)
	if missingResponse.Code != http.StatusBadRequest || !strings.Contains(missingResponse.Body.String(), "form expired") {
		t.Fatalf("missing CSRF response = %d %s", missingResponse.Code, missingResponse.Body.String())
	}
	session := "admin-privacy-session"
	token, err := srv.csrfManager.GenerateToken("admin:" + session)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {token}, "data_sold": {"on"}, "policy_version": {"2"},
		"policy_text": {"Privacy policy"}, "policy_url": {"/server/privacy"},
		"message": {"Essential cookies only"}, "decline_text": {"Decline"},
		"accept_text": {"Accept"}, "preferences_text": {"Preferences"},
		"retention_period": {"Retain for 30 days."}, "sharing_json": {"[]"}, "third_party_json": {"[]"},
	}
	probe := httptest.NewRequest(http.MethodPost, "/server/administration/privacy", strings.NewReader(form.Encode()))
	probe.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := probe.ParseForm(); err != nil {
		t.Fatal(err)
	}
	candidate, err := privacySettingsFromForm(probe, srv.config.Privacy)
	if err != nil {
		t.Fatalf("valid page form rejected: %v", err)
	}
	if err := config.ValidatePrivacyConfig(candidate); err != nil {
		t.Fatalf("valid page settings rejected: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/privacy", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: session})
	response := httptest.NewRecorder()
	srv.handleAdminPrivacyPage(response, request, account)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/privacy?saved=1" || !srv.config.Privacy.DataSold {
		t.Fatalf("admin privacy save = %d location=%q data_sold=%t body=%s", response.Code, response.Header().Get("Location"), srv.config.Privacy.DataSold, response.Body.String())
	}
}

func TestSetPrivacyListJSONSerializesConfiguredLists(t *testing.T) {
	data := &AdminSectionPageData{}
	setPrivacyListJSON(data, config.PrivacyConfig{
		DataSharing:        []config.PrivacyDataSharing{{Condition: "consent", When: "accepted", Data: "page views"}},
		ThirdPartyServices: []config.PrivacyThirdPartyService{{Name: "Metrics", Purpose: "Analytics", DataSent: "page views", PolicyURL: "https://metrics.example/policy"}},
	})
	if !strings.Contains(data.PrivacyDataSharingJSON, `"condition": "consent"`) || !strings.Contains(data.PrivacyThirdPartyJSON, `"name": "Metrics"`) {
		t.Fatalf("serialized privacy lists = sharing %q, third party %q", data.PrivacyDataSharingJSON, data.PrivacyThirdPartyJSON)
	}
	setPrivacyListJSON(data, config.PrivacyConfig{})
	if data.PrivacyDataSharingJSON != "[]" || data.PrivacyThirdPartyJSON != "[]" {
		t.Fatalf("empty privacy lists = sharing %q, third party %q", data.PrivacyDataSharingJSON, data.PrivacyThirdPartyJSON)
	}
}
