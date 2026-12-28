package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/ipblocklist"
)

func TestAdminBlockedIPDetailPageRendersBlockAndRelatedEvents(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repository, err := ipblocklist.New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(time.Hour)
	entry, err := repository.Add(ctx, ipblocklist.Entry{CIDR: "192.0.2.0/24", Type: ipblocklist.BlockTypeTemporary, Reason: "abuse report", ExpiresAt: &expires, BlockedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	auditService := audit.NewService(audit.NewSQLRepositoryWithDatabase(db), nil)
	if err := auditService.LogAction(ctx, 1, "operator", "security.ip_blocked", "ip_blocklist", entry.ID, "target="+entry.CIDR, true, nil); err != nil {
		t.Fatal(err)
	}
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		config:      &config.Config{Server: config.ServerSettings{AdminPath: "administration", APIVersion: "v1"}},
		ipBlocklist: repository, auditService: auditService, templateRenderer: renderer, csrfManager: NewCSRFManager(),
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips/192.0.2.0_24", nil)
	request.SetPathValue("ip", "192.0.2.0_24")
	response := httptest.NewRecorder()
	server.handleAdminBlockedIPDetailPage(response, request, &UserContext{ID: 1, Username: "operator", IsAdmin: true})
	if response.Code != http.StatusOK {
		t.Fatalf("blocked IP detail status = %d, body=%s", response.Code, response.Body.String())
	}
	for _, want := range []string{"Blocked IP details", "192.0.2.0/24", "abuse report", "security.ip_blocked", "blocked-ips/192.0.2.0_24/delete", "blocked-ips/192.0.2.0_24/permanent"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("blocked IP detail omitted %q", want)
		}
	}
}

func TestAdminFail2banPageRendersFilesAndDownload(t *testing.T) {
	t.Setenv("LOG_DIR", t.TempDir())
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		config:           &config.Config{Server: config.ServerSettings{AdminPath: "administration", Logs: config.LoggingConfig{Security: config.LogKindConfig{Format: "fail2ban"}}}},
		templateRenderer: renderer, csrfManager: NewCSRFManager(),
	}
	account := &UserContext{ID: 1, Username: "operator", IsAdmin: true}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/logs/security/fail2ban", nil)
	response := httptest.NewRecorder()
	server.handleAdminFail2banPage(response, request, account)
	if response.Code != http.StatusOK {
		t.Fatalf("Fail2ban page status = %d, body=%s", response.Code, response.Body.String())
	}
	for _, want := range []string{"Fail2ban rules", "Copy", "tachyonci.conf", "tachyonci.local", "fail2ban/download?part=filter", "fail2ban/download?part=jail", "does not install or change Fail2ban"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("Fail2ban page omitted %q", want)
		}
	}

	downloadRequest := httptest.NewRequest(http.MethodGet, "/server/administration/logs/security/fail2ban/download?part=filter", nil)
	downloadResponse := httptest.NewRecorder()
	server.handleAdminFail2banPage(downloadResponse, downloadRequest, account)
	if downloadResponse.Code != http.StatusOK || downloadResponse.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(downloadResponse.Header().Get("Content-Disposition"), "tachyonci.conf") || !strings.Contains(downloadResponse.Body.String(), "[Definition]") {
		t.Fatalf("Fail2ban filter download = %d headers=%v body=%q", downloadResponse.Code, downloadResponse.Header(), downloadResponse.Body.String())
	}

	server.config.Server.Logs.Security.Format = "json"
	conflict := httptest.NewRecorder()
	server.handleAdminFail2banPage(conflict, request, account)
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "require the security log format") {
		t.Fatalf("Fail2ban conflict page = %d, body=%s", conflict.Code, conflict.Body.String())
	}
}
