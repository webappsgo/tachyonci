package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestPrivacyPageAndAPIReflectConfiguredDisclosure(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Privacy = config.PrivacyConfig{
		DataSold: true, DataStoredOnServer: false,
		DataSharing:     []config.PrivacyDataSharing{{Condition: "analytics", When: "Consent is granted", Data: "Page views"}},
		RetentionPeriod: "Keep data for 14 days.", RetentionExportAvailable: true,
		CookieEssential:    config.PrivacyCookieCategory{Enabled: true, Description: "Essential cookie details."},
		CookiePreferences:  config.PrivacyCookieCategory{Enabled: true, Description: "Preference cookie details."},
		CookieAnalytics:    config.PrivacyCookieCategory{Enabled: true, Description: "Analytics details.", DescriptionSuffixSold: "Shared with third parties."},
		ThirdPartyServices: []config.PrivacyThirdPartyService{{Name: "Metrics", Purpose: "Usage analytics", DataSent: "Page views", PolicyURL: "https://metrics.example/policy"}},
	}
	page := httptest.NewRecorder()
	server.handleServerPrivacy(page, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	for _, expected := range []string{"Data may be stored outside this server", "Consent is granted", "Keep data for 14 days.", "Essential cookie details.", "Preference cookie details.", "Shared with third parties.", "Metrics", "https://metrics.example/policy"} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), expected) {
			t.Errorf("privacy page status/body is missing %q: status=%d", expected, page.Code)
		}
	}
	api := httptest.NewRecorder()
	server.handleServerPrivacyAPI(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil))
	for _, expected := range []string{`"data_sold":true`, `"data_stored_on_server":false`, `"retention_and_requests"`, `"third_party_services"`} {
		if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), expected) {
			t.Errorf("privacy API status/body is missing %q: status=%d", expected, api.Code)
		}
	}
}

func TestPrivacyPageShowsCCPANoSaleNotice(t *testing.T) {
	server := newPublicPageTestServer(t)
	server.config.Privacy.DataSold = false

	page := httptest.NewRecorder()
	server.handleServerPrivacy(page, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))

	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="ccpa-notice"`) {
		t.Fatalf("privacy page did not render the CCPA no-sale notice: status=%d", page.Code)
	}
	if !strings.Contains(page.Body.String(), "We do not sell your personal information.") {
		t.Fatal("privacy page omitted the CCPA no-sale disclosure")
	}
	if strings.Contains(page.Body.String(), `action="/server/ccpa"`) {
		t.Fatal("privacy page rendered the CCPA opt-out form while data sales are disabled")
	}
}
