package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestAdminSecurityThanksUpdatesCreditHandleAndVisibility(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if _, err := srv.db.Exec(context.Background(), `INSERT INTO security_thanks (tracking_id, credit, severity, disclosed_on) VALUES (?, ?, ?, ?)`, "sec_1234567890abcdef", "Researcher", "high", "2026-10-01"); err != nil {
		t.Fatal(err)
	}
	account := &admin.Account{ID: 1, Username: "security-operator"}
	get := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/security/thanks", nil)
	get = get.WithContext(admin.WithContext(context.Background(), account))
	page := httptest.NewRecorder()
	srv.handleAdminSection(page, get)
	for _, fragment := range []string{"Researcher credit", "name=\"handle\"", "name=\"visible\"", "name=\"csrf_token\"", "name=\"sort\""} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), fragment) {
			t.Fatalf("acknowledgments page missing %q: status=%d body=%s", fragment, page.Code, page.Body.String())
		}
	}
	frenchRequest := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/server/administration/security/thanks?lang=fr", nil)
	frenchRequest = frenchRequest.WithContext(admin.WithContext(context.Background(), account))
	frenchPage := httptest.NewRecorder()
	srv.handleAdminSection(frenchPage, frenchRequest)
	for _, fragment := range []string{"Remerciements", "Trier les entrées", "Crédit du chercheur", "Enregistrer le remerciement", `datetime="2026-10-01">01/10/2026</time>`} {
		if frenchPage.Code != http.StatusOK || !strings.Contains(frenchPage.Body.String(), fragment) {
			t.Fatalf("French acknowledgments page missing %q: status=%d body=%s", fragment, frenchPage.Code, frenchPage.Body.String())
		}
	}
	token, err := srv.csrfManager.GenerateToken("")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {token}, "action": {"update"}, "tracking_id": {"sec_1234567890abcdef"},
		"credit": {"Researcher Updated"}, "handle": {"researcher-handle"}, "visible": {"0"},
	}
	post := httptest.NewRequest(http.MethodPost, "http://tachyonci.test/server/administration/security/thanks", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post = post.WithContext(admin.WithContext(context.Background(), account))
	saved := httptest.NewRecorder()
	srv.handleAdminSection(saved, post)
	if saved.Code != http.StatusSeeOther {
		t.Fatalf("save acknowledgment = %d body=%s", saved.Code, saved.Body.String())
	}
	var credit, handle string
	var visible bool
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT credit, handle, visible FROM security_thanks WHERE tracking_id = ?`, "sec_1234567890abcdef").Scan(&credit, &handle, &visible)
	}); err != nil {
		t.Fatal(err)
	}
	if credit != "Researcher Updated" || handle != "researcher-handle" || visible {
		t.Fatalf("updated acknowledgment = credit %q, handle %q, visible %t", credit, handle, visible)
	}
	entries, err := srv.securityReportService.Thanks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("hidden acknowledgment remains public: %+v", entries)
	}
}

func TestSecurityThanksPageUsesRequestedLanguage(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if _, err := srv.db.Exec(context.Background(), `INSERT INTO security_thanks (tracking_id, credit, severity, disclosed_on) VALUES (?, ?, ?, ?)`, "sec_abcdef1234567890", "Researcher", "high", "2026-10-01"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/security/thanks?lang=fr", nil)
	response := httptest.NewRecorder()
	srv.handleSecurityThanks(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Remerciements de sécurité") || !strings.Contains(body, "Chercheurs remerciés") || !strings.Contains(body, "Gravité") || !strings.Contains(body, "Élevée") {
		t.Fatalf("French security acknowledgments page = %d %s", response.Code, body)
	}
}
