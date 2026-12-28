package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminTrackingPageSavesNormalizedSettingsWithoutJavaScript(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "tracking-operator"}
	get := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/tracking", nil)
	get = get.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminSection(page, get)
	for _, fragment := range []string{`name="type"`, `name="site_id"`, `name="url"`, `method="post"`, "Test Connection", "/static/js/app.js"} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), fragment) {
			t.Fatalf("tracking page missing %q: status=%d", fragment, page.Code)
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/tracking?lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), account))
	frenchPage := httptest.NewRecorder()
	srv.handleAdminSection(frenchPage, frenchRequest)
	for _, fragment := range []string{"Fournisseur d’analytique", "Type d’analytique", "Enregistrer les paramètres de suivi"} {
		if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), fragment) {
			t.Fatalf("French tracking page missing %q: %d %s", fragment, frenchPage.Code, frenchPage.Body.String())
		}
	}
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {token}, "type": {" GOOGLE "}, "site_id": {" G-ABC123 "}}
	post := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/administration/tracking", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(context.Background(), account))
	saved := httptest.NewRecorder()
	srv.handleAdminSection(saved, post)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/server/administration/tracking?saved=1" {
		t.Fatalf("save tracking settings = %d Location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	if srv.config.Server.Tracking.Type != "google" || srv.config.Server.Tracking.ID != "G-ABC123" {
		t.Fatalf("runtime tracking settings were not normalized: %+v", srv.config.Server.Tracking)
	}
}
