package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
)

func TestAdminURLSettingsAPIAndNoJavaScriptPage(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	srv.config.Server.URLDetection = config.URLDetectionSettings{
		Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true,
	}
	srv.config.Server.PublicOrigin = "https://tachyonci.test"
	srv.refreshURLResolver()
	account := &admin.Account{ID: 1, Username: "url-operator", Enabled: true}
	apiPath := "/api/v1/server/administration/url/settings"
	request := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://tachyonci.test"+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if authenticated {
			req = req.WithContext(admin.WithContext(req.Context(), account))
		}
		response := httptest.NewRecorder()
		srv.handleAdminURLSettingsAPI(response, req)
		return response
	}
	if unauthenticated := request(http.MethodGet, apiPath, "", false); unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous URL settings GET = %d", unauthenticated.Code)
	}
	loaded := request(http.MethodGet, apiPath, "", true)
	if loaded.Code != http.StatusOK || !strings.Contains(loaded.Body.String(), `"sample_window":"5m0s"`) {
		t.Fatalf("URL settings GET = %d %s", loaded.Code, loaded.Body.String())
	}
	updated := request(http.MethodPatch, apiPath, `{"url_detection":{"learning":false,"min_samples":4,"sample_window":"10m"},"public_origin":"https://public.example.test"}`, true)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"public_origin":"https://public.example.test"`) {
		t.Fatalf("URL settings PATCH = %d %s", updated.Code, updated.Body.String())
	}
	if srv.config.Server.URLDetection.Learning || srv.config.Server.URLDetection.MinSamples != 4 || srv.config.Server.URLDetection.SampleWindow != 10*time.Minute || srv.config.Server.PublicOrigin != "https://public.example.test" {
		t.Fatalf("runtime URL settings were not updated: %+v, origin=%q", srv.config.Server.URLDetection, srv.config.Server.PublicOrigin)
	}
	if got, ok := srv.BuildStartupURL("/activate"); !ok || got != "https://public.example.test/activate" {
		t.Fatalf("startup URL after settings reload = %q, %t", got, ok)
	}
	for _, test := range []struct {
		body string
		want int
	}{
		{`{"detected_domains":["attacker.test"]}`, http.StatusBadRequest},
		{`{"url_detection":{"learning":true}} {"public_origin":"https://attacker.test"}`, http.StatusBadRequest},
		{`{"url_detection":{"sample_window":"forever"}}`, http.StatusUnprocessableEntity},
		{`{"public_origin":"http://public.example.test"}`, http.StatusUnprocessableEntity},
	} {
		response := request(http.MethodPatch, apiPath, test.body, true)
		if response.Code != test.want {
			t.Errorf("PATCH %s = %d, want %d: %s", test.body, response.Code, test.want, response.Body.String())
		}
	}
	var envelope struct {
		Data struct {
			Settings map[string]any `json:"settings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &envelope); err != nil || envelope.Data.Settings["url_detection"] == nil {
		t.Fatalf("URL settings response envelope = %+v, error=%v", envelope, err)
	}

	pageRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/url", nil)
	pageRequest = pageRequest.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminURLPage(page, pageRequest, &UserContext{ID: int64(account.ID), Username: account.Username})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="url-sample-window"`) || !strings.Contains(page.Body.String(), `name="public_origin"`) {
		t.Fatalf("URL Detection page = %d %s", page.Code, page.Body.String())
	}
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {token}, "learning": {"0"}, "min_samples": {"5"},
		"sample_window": {"15m"}, "log_changes": {"1"}, "live_reload": {"1"},
		"public_origin": {"https://links.example.test"},
	}
	post := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/administration/url", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(context.Background(), account))
	posted := httptest.NewRecorder()
	srv.handleAdminURLPage(posted, post, &UserContext{ID: int64(account.ID), Username: account.Username})
	if posted.Code != http.StatusSeeOther || posted.Header().Get("Location") != "/server/administration/url?saved=1" {
		t.Fatalf("URL Detection form POST = %d Location=%q body=%s", posted.Code, posted.Header().Get("Location"), posted.Body.String())
	}
}

func TestConcurrentURLSettingsPatchesPreserveBothUpdates(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	srv.config.Server.URLDetection = config.URLDetectionSettings{
		Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true,
	}
	srv.config.Server.PublicOrigin = "https://tachyonci.test"
	srv.refreshURLResolver()
	account := &admin.Account{ID: 1, Username: "url-operator", Enabled: true}
	patch := func(body string) int {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request = request.WithContext(admin.WithContext(request.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminURLSettingsAPI(response, request)
		return response.Code
	}
	var workers sync.WaitGroup
	statuses := make(chan int, 2)
	for _, body := range []string{`{"url_detection":{"learning":false}}`, `{"url_detection":{"min_samples":4}}`} {
		workers.Add(1)
		go func(body string) {
			defer workers.Done()
			statuses <- patch(body)
		}(body)
	}
	workers.Wait()
	close(statuses)
	for status := range statuses {
		if status != http.StatusOK {
			t.Fatalf("concurrent URL settings PATCH status = %d, want 200", status)
		}
	}
	settings := srv.resolvedURLSettings().URLDetection
	if settings.Learning || settings.MinSamples != 4 {
		t.Fatalf("concurrent URL settings were lost: %+v", settings)
	}
}
