package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminNodeAddDoesNotCreateLocalSQLiteJoinToken(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	srv.config.Cluster.Enabled = true
	account := &admin.Account{ID: 1, Username: "operator"}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/nodes/add", nil)
	csrf, err := srv.csrfManager.GenerateToken(sessionID(post))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrf}, "hostname": {"builder.example.com"}, "label": {"  second node  "}}
	post = httptest.NewRequest(http.MethodPost, "/server/administration/nodes/add", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(post.Context(), account))
	postResponse := httptest.NewRecorder()
	srv.handleAdminNodeAddPage(postResponse, post)
	if postResponse.Code != http.StatusConflict || !strings.Contains(postResponse.Body.String(), "remote database and cache") {
		t.Fatalf("local SQLite token generation status/body = %d/%s", postResponse.Code, postResponse.Body.String())
	}
	for _, cookie := range postResponse.Result().Cookies() {
		if cookie.Name == nodeJoinTokenDeliveryCookie && cookie.Value != "" {
			t.Fatal("local SQLite token generation created a delivery cookie")
		}
	}
}

func TestNormalizeClusterJoinHostname(t *testing.T) {
	tests := []struct {
		value string
		want  string
		valid bool
	}{
		{value: "Builder.Example.com", want: "builder.example.com", valid: true},
		{value: "node-2", want: "node-2", valid: true},
		{value: "builder.example.com:443", valid: false},
		{value: "https://builder.example.com", valid: false},
		{value: "bad_host.example.com", valid: false},
		{value: "192.0.2.4", valid: false},
		{value: strings.Repeat("a", 64) + ".example.com", valid: false},
	}
	for _, test := range tests {
		got, valid := normalizeClusterJoinHostname(test.value)
		if got != test.want || valid != test.valid {
			t.Errorf("normalizeClusterJoinHostname(%q) = (%q, %t), want (%q, %t)", test.value, got, valid, test.want, test.valid)
		}
	}
}

func TestClusterNodeTokenAPIValidatesHostnameBeforeReadiness(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodPost, "/tokens", strings.NewReader(`{"hostname":"bad_host.example.com"}`))
	request.Header.Set("Content-Type", "application/json")
	request = request.WithContext(admin.WithContext(request.Context(), &admin.Account{ID: 1, Username: "operator"}))
	response := httptest.NewRecorder()
	srv.handleClusterNodeTokenAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("invalid hostname response = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminNodeAddRejectsTokenGenerationBeforeClusterReady(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "operator"}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/nodes/add", nil)
	csrf, err := srv.csrfManager.GenerateToken(sessionID(request))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrf}}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/nodes/add", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = request.WithContext(admin.WithContext(request.Context(), account))
	response := httptest.NewRecorder()
	srv.handleAdminNodeAddPage(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "remote database and cache") {
		t.Fatalf("standalone token generation status/body = %d/%s", response.Code, response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == nodeJoinTokenDeliveryCookie && cookie.Value != "" {
			t.Fatal("standalone token request created a delivery cookie")
		}
	}
}
