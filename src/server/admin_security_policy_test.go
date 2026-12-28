package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestDisclosurePolicyAdminAPIAndPublicRendering(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "operator", Enabled: true}
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/administration/security/policy", strings.NewReader(body))
		req = req.WithContext(admin.WithContext(req.Context(), account))
		response := httptest.NewRecorder()
		srv.handleAdminSecurityPolicyAPI(response, req)
		return response
	}
	policy := "# Research policy\n\nReport at {fqdn}. [external](https://attacker.example) <script>alert(1)</script>"
	updated := request("PUT", `{"policy":"`+strings.ReplaceAll(strings.ReplaceAll(policy, "\\", "\\\\"), "\n", "\\n")+`"}`)
	if updated.Code != 200 {
		t.Fatalf("PUT policy status = %d: %s", updated.Code, updated.Body.String())
	}
	configFile, err := os.ReadFile(filepath.Join(os.Getenv("CONFIG_DIR"), "server.d", "server.yml"))
	if err != nil || !strings.Contains(string(configFile), "Research policy") {
		t.Fatalf("SQLite disclosure policy was not persisted to server.yml: error=%v", err)
	}
	if _, found, err := srv.db.GetClusterState(context.Background(), "web.security.policy"); err == nil || found {
		t.Fatalf("SQLite disclosed cluster-state storage: found=%v error=%v", found, err)
	}
	var envelope struct {
		Data struct {
			Policy    string `json:"policy"`
			IsDefault bool   `json:"is_default"`
		} `json:"data"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &envelope); err != nil || envelope.Data.Policy == "" || envelope.Data.IsDefault {
		t.Fatalf("PUT policy response = %+v, error=%v", envelope, err)
	}
	public := httptest.NewRecorder()
	publicRequest := httptest.NewRequest("GET", "http://tachyonci.test/server/security/policy", nil)
	srv.handleSecurityPolicy(public, publicRequest)
	if strings.Contains(public.Body.String(), "<script>") || strings.Contains(public.Body.String(), `href="https://attacker.example"`) ||
		!strings.Contains(public.Body.String(), "external") || !strings.Contains(public.Body.String(), `<h2 id="security-policy-terms">Coordinated disclosure terms</h2>`) ||
		!strings.Contains(public.Body.String(), "<h3>Research policy</h3>") {
		t.Fatalf("public policy did not safely render operator Markdown: %s", public.Body.String())
	}
	frenchPolicy := httptest.NewRecorder()
	srv.handleSecurityPolicy(frenchPolicy, httptest.NewRequest("GET", "/server/security/policy?lang=fr", nil))
	if frenchPolicy.Code != 200 || !strings.Contains(frenchPolicy.Body.String(), "Politique de divulgation coordonnée") || !strings.Contains(frenchPolicy.Body.String(), "Conseils pour mener") {
		t.Fatalf("French public policy page = %d: %s", frenchPolicy.Code, frenchPolicy.Body.String())
	}
	pageRequest := httptest.NewRequest("GET", "/server/administration/security/policy?lang=fr", nil)
	pageRequest = pageRequest.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminSecurityPolicyPage(page, pageRequest)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Research policy") || !strings.Contains(page.Body.String(), "Déconnexion") || !strings.Contains(page.Body.String(), "Aller au contenu principal") {
		t.Fatalf("policy editor page = %d: %s", page.Code, page.Body.String())
	}
	reset := request("DELETE", "")
	if reset.Code != 200 || !strings.Contains(reset.Body.String(), `"is_default":true`) {
		t.Fatalf("DELETE policy response = %d: %s", reset.Code, reset.Body.String())
	}
}

func TestSecurityOverviewUsesRequestedLanguage(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	response := httptest.NewRecorder()
	srv.handleSecurityOverview(response, httptest.NewRequest("GET", "/server/security?lang=fr", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), `<html lang="fr"`) || !strings.Contains(response.Body.String(), "Signaler une vulnérabilité") {
		t.Fatalf("French security overview = %d: %s", response.Code, response.Body.String())
	}
}
