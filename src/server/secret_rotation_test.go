package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestInstallationSecretRingCopiesCurrentAndHonorsPreviousExpiry(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	server := &Server{
		installationSecret:              []byte("0123456789abcdef0123456789abcdef"),
		installationSecretPrevious:      []byte("abcdef0123456789abcdef0123456789"),
		installationSecretPreviousUntil: now.Add(time.Minute),
	}
	current, previous := server.installationSecretRing(now)
	if string(current) != string(server.installationSecret) || string(previous) != string(server.installationSecretPrevious) {
		t.Fatalf("active secret ring = %q / %q", current, previous)
	}
	current[0], previous[0] = 'x', 'x'
	if server.installationSecret[0] == 'x' || server.installationSecretPrevious[0] == 'x' {
		t.Fatal("secret ring returned mutable internal storage")
	}
	if currentSecret := server.currentInstallationSecret(); string(currentSecret) != string(server.installationSecret) {
		t.Fatalf("currentInstallationSecret() = %q", currentSecret)
	}
	_, expiredPrevious := server.installationSecretRing(now.Add(time.Minute))
	if len(expiredPrevious) != 0 {
		t.Fatalf("expired previous installation secret remains available: %q", expiredPrevious)
	}
}

func TestAuditSafeTextRemovesLineBreaks(t *testing.T) {
	if got := auditSafeText(" first\nsecond\rthird "); got != " first second third " {
		t.Fatalf("auditSafeText() = %q", got)
	}
}

func TestAdminSecretRotationRejectsInvalidCSRFAndMissingRotationService(t *testing.T) {
	server := &Server{
		config:      &config.Config{Server: config.ServerSettings{AdminPath: "administration"}},
		csrfManager: NewCSRFManager(),
	}
	call := func(body string, withToken bool) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/encryption", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "rotation-session"})
		if withToken {
			token, err := server.csrfManager.GenerateToken("admin:rotation-session")
			if err != nil {
				t.Fatal(err)
			}
			values, err := url.ParseQuery(body)
			if err != nil {
				t.Fatal(err)
			}
			values.Set("csrf_token", token)
			request.Body = http.NoBody
			request = httptest.NewRequest(http.MethodPost, "/server/administration/security/encryption", strings.NewReader(values.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "rotation-session"})
		}
		response := httptest.NewRecorder()
		server.handleAdminSecretRotation(response, request, &UserContext{ID: 1, Username: "operator"}, "encryption_key")
		return response
	}

	invalidCSRF := call("confirm=ROTATE&reason=scheduled+key+rotation", false)
	if invalidCSRF.Code != http.StatusSeeOther || invalidCSRF.Header().Get("Location") != "/server/administration/security/encryption?failed=1" {
		t.Fatalf("invalid-CSRF rotation response = %d %q", invalidCSRF.Code, invalidCSRF.Header().Get("Location"))
	}
	missingService := call("confirm=ROTATE&reason=scheduled+key+rotation", true)
	if missingService.Code != http.StatusSeeOther || missingService.Header().Get("Location") != "/server/administration/security/encryption?failed=1" {
		t.Fatalf("missing-service rotation response = %d %q", missingService.Code, missingService.Header().Get("Location"))
	}
}
