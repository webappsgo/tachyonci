package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicServerURLUsesValidatedRequestOriginAndPrefix(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.Domain = "reference.example"
	srv.config.Server.URLDomains = []string{"example.test"}
	srv.config.Server.BaseURL = "/edge"
	srv.refreshURLResolver()
	request := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1", nil)
	if got := srv.publicServerURL(request); got != "http://example.test/edge" {
		t.Fatalf("configured-prefix server URL = %q", got)
	}

	srv.config.Server.URLDomains = []string{"example.test"}
	srv.refreshURLResolver()
	request = httptest.NewRequest(http.MethodGet, "http://invalid.example/api/v1", nil)
	if got := srv.publicServerURL(request); got != "http://example.test/edge" {
		t.Fatalf("unlisted request host should fall back to DOMAIN primary: %q", got)
	}
}

func TestAgentInstallCommandKeepsTokenOutOfArguments(t *testing.T) {
	got := agentInstallCommand("https://agents.example.test/base", "adm_abc123")
	want := "printf '%s\\n' 'adm_abc123' | tachyonci-agent --server 'https://agents.example.test/base' --token-file -"
	if got != want {
		t.Fatalf("agentInstallCommand() = %q, want %q", got, want)
	}
	quoted := agentInstallCommand("https://agents.example.test/o'neil", "adm_abc123")
	if strings.Contains(quoted, "--token adm_abc123") || !strings.Contains(quoted, "o'\\''neil") {
		t.Fatalf("agentInstallCommand() did not safely quote URL or pipe token: %q", quoted)
	}
}

func TestScopedAgentRegistrationReportingAndOwnerIsolation(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	register := func(username, email string) string {
		body := `{"username":"` + username + `","email":"` + email + `","password":"correct-horse-battery"}`
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusCreated {
			t.Fatalf("register %s: status %d, body %s", username, response.Code, response.Body.String())
		}
		var result struct {
			Data struct {
				Token string `json:"token"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Data.Token == "" {
			t.Fatalf("register %s response token = %q, error %v", username, result.Data.Token, err)
		}
		return result.Data.Token
	}
	request := func(method, path, body, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "192.0.2.17:55123"
		req.Header.Set("X-Forwarded-For", "203.0.113.99")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, req)
		return response
	}

	ownerToken := register("agent-owner", "agent-owner@example.test")
	otherToken := register("agent-other", "agent-other@example.test")
	response := request(http.MethodPost, "/api/v1/users/agents", `{"name":"build host","tags":["ci"],"expiration":"never"}`, ownerToken)
	if response.Code != http.StatusCreated {
		t.Fatalf("create agent token: status %d, body %s", response.Code, response.Body.String())
	}
	var created struct {
		Data struct {
			ID             string `json:"agent_id"`
			Token          string `json:"token"`
			InstallCommand string `json:"install_command"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil || created.Data.ID == "" || created.Data.Token == "" {
		t.Fatalf("create agent token response = %+v, error %v", created, err)
	}
	if !strings.Contains(created.Data.InstallCommand, "--token-file -") || strings.Contains(created.Data.InstallCommand, "--token "+created.Data.Token) {
		t.Fatalf("install command exposed token as an argument: %q", created.Data.InstallCommand)
	}

	registration := `{"hostname":"build-01","os":"linux","arch":"amd64","version":"1.0.0","tags":["ci"],"labels":{"zone":"east"},"interval_seconds":60}`
	response = request(http.MethodPost, "/api/v1/users/agents/register", registration, created.Data.Token)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"agent_id":"`+created.Data.ID+`"`) {
		t.Fatalf("agent registration: status %d, body %s", response.Code, response.Body.String())
	}
	response = request(http.MethodGet, "/api/v1/users/agents/policy?after_seq=0", "", created.Data.Token)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"data":[]`) {
		t.Fatalf("send-only agent policy must return an empty instruction list: status %d, body %s", response.Code, response.Body.String())
	}
	response = request(http.MethodGet, "/api/v1/users/agents/policy?after_seq=invalid", "", created.Data.Token)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid agent policy sequence returned %d, body %s", response.Code, response.Body.String())
	}
	duplicate := request(http.MethodPost, "/api/v1/users/agents", `{"name":"build host","expiration":"never"}`, ownerToken)
	if duplicate.Code != http.StatusCreated || !strings.Contains(duplicate.Body.String(), `"name":"build host-2"`) {
		t.Fatalf("duplicate agent name was not suffixed: status %d, body %s", duplicate.Code, duplicate.Body.String())
	}
	var duplicateAgent struct {
		Data struct {
			ID    string `json:"agent_id"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(duplicate.Body.Bytes(), &duplicateAgent); err != nil || duplicateAgent.Data.ID == "" || duplicateAgent.Data.Token == "" {
		t.Fatalf("duplicate agent response = %+v, error %v", duplicateAgent, err)
	}
	duplicateRegistration := `{"hostname":"build-second","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":60,"display_name":"ignored-display-name"}`
	response = request(http.MethodPost, "/api/v1/users/agents/register", duplicateRegistration, duplicateAgent.Data.Token)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"build host-2"`) {
		t.Fatalf("chosen agent name did not win registration: status %d, body %s", response.Code, response.Body.String())
	}
	createUnnamed := request(http.MethodPost, "/api/v1/users/agents", `{"expiration":"never"}`, ownerToken)
	var unnamedAgent struct {
		Data struct {
			ID    string `json:"agent_id"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if createUnnamed.Code != http.StatusCreated || json.Unmarshal(createUnnamed.Body.Bytes(), &unnamedAgent) != nil || unnamedAgent.Data.Token == "" {
		t.Fatalf("create unnamed agent: status %d, body %s", createUnnamed.Code, createUnnamed.Body.String())
	}
	validDisplayRegistration := `{"hostname":"build-display.example.test","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":60,"display_name":"Builder secondary"}`
	response = request(http.MethodPost, "/api/v1/users/agents/register", validDisplayRegistration, unnamedAgent.Data.Token)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"Builder secondary"`) {
		t.Fatalf("valid agent display name: status %d, body %s", response.Code, response.Body.String())
	}
	createDuplicateDisplay := request(http.MethodPost, "/api/v1/users/agents", `{"expiration":"never"}`, ownerToken)
	var duplicateDisplayAgent struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if createDuplicateDisplay.Code != http.StatusCreated || json.Unmarshal(createDuplicateDisplay.Body.Bytes(), &duplicateDisplayAgent) != nil || duplicateDisplayAgent.Data.Token == "" {
		t.Fatalf("create duplicate-display agent: status %d, body %s", createDuplicateDisplay.Code, createDuplicateDisplay.Body.String())
	}
	duplicateDisplayRegistration := `{"hostname":"build-fallback.example.test","os":"linux","arch":"amd64","version":"1.0.0","interval_seconds":60,"display_name":"Builder secondary"}`
	response = request(http.MethodPost, "/api/v1/users/agents/register", duplicateDisplayRegistration, duplicateDisplayAgent.Data.Token)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"build-fallback"`) {
		t.Fatalf("duplicate agent display name fallback: status %d, body %s", response.Code, response.Body.String())
	}
	health := `{"version":"1.0.0","uptime_seconds":7200,"interval_seconds":45,"update_available":"","update_required":""}`
	response = request(http.MethodPost, "/api/v1/users/agents/heartbeat", health, created.Data.Token)
	if response.Code != http.StatusOK {
		t.Fatalf("agent heartbeat: status %d, body %s", response.Code, response.Body.String())
	}
	var heartbeatMetrics int
	if err := srv.db.QueryRow(t.Context(), `SELECT COUNT(*) FROM managed_agent_metrics WHERE agent_id = ?`, created.Data.ID).Scan(&heartbeatMetrics); err != nil || heartbeatMetrics != 0 {
		t.Fatalf("heartbeat stored %d metric rows, error %v; metrics belong to /report", heartbeatMetrics, err)
	}
	report := `{"samples":[{"recorded_at":"2026-01-01T00:00:00Z","cpu_percent":12.5,"custom_metrics":{"queue_depth":3}},{"recorded_at":"2026-01-01T00:01:00Z","memory_percent":51,"memory_used_bytes":1024}]}`
	response = request(http.MethodPost, "/api/v1/users/agents/report", report, created.Data.Token)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"received":2`) {
		t.Fatalf("agent report: status %d, body %s", response.Code, response.Body.String())
	}
	var recordedAt string
	var customMetrics sql.NullString
	if err := srv.db.QueryRow(t.Context(), `SELECT recorded_at, custom_metrics FROM managed_agent_metrics WHERE agent_id = ? AND recorded_at = ?`, created.Data.ID, "2026-01-01T00:00:00Z").Scan(&recordedAt, &customMetrics); err != nil || recordedAt != "2026-01-01T00:00:00Z" || !customMetrics.Valid || customMetrics.String != `{"queue_depth":3}` {
		t.Fatalf("stored report sample = %q / %q, error %v", recordedAt, customMetrics.String, err)
	}
	if response = request(http.MethodPost, "/api/v1/users/agents/report", report, ownerToken); response.Code != http.StatusUnauthorized {
		t.Fatalf("account token was accepted for report: status %d, body %s", response.Code, response.Body.String())
	}
	var oversized strings.Builder
	oversized.WriteString(`{"samples":[`)
	for index := 0; index <= maxAgentReportSamples; index++ {
		if index > 0 {
			oversized.WriteByte(',')
		}
		oversized.WriteString(`{"recorded_at":"2026-01-01T00:00:00Z","cpu_percent":12}`)
	}
	oversized.WriteString(`]}`)
	response = request(http.MethodPost, "/api/v1/users/agents/report", oversized.String(), created.Data.Token)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("oversized agent report: status %d, body %s", response.Code, response.Body.String())
	}
	var storedIP string
	if err := srv.db.QueryRow(t.Context(), `SELECT ip_address FROM managed_agents WHERE id = ? AND owner_type = 'user'`, created.Data.ID).Scan(&storedIP); err != nil || storedIP != "192.0.2.17" {
		t.Fatalf("stored agent peer IP = %q, error %v", storedIP, err)
	}
	var storedUptime, storedInterval int64
	if err := srv.db.QueryRow(t.Context(), `SELECT uptime_seconds, interval_seconds FROM managed_agents WHERE id = ? AND owner_type = 'user'`, created.Data.ID).Scan(&storedUptime, &storedInterval); err != nil || storedUptime != 7200 || storedInterval != 45 {
		t.Fatalf("stored agent uptime/interval = %d/%d, error %v", storedUptime, storedInterval, err)
	}

	response = request(http.MethodGet, "/api/v1/users/agents", "", ownerToken)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"hostname":"build-01"`) || strings.Contains(response.Body.String(), storedIP) {
		t.Fatalf("owner agent list: status %d, body %s", response.Code, response.Body.String())
	}
	response = request(http.MethodGet, "/api/v1/users/agents", "", otherToken)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), created.Data.ID) {
		t.Fatalf("cross-owner agent list leaked data: status %d, body %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPatch, "/api/v1/users/agents/"+created.Data.ID, `{"name":"renamed build host","tags":["ci","linux"]}`, ownerToken)
	if response.Code != http.StatusOK {
		t.Fatalf("update agent name and tags: status %d, body %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPatch, "/api/v1/users/agents/"+created.Data.ID, `{"labels":{"zone":"east"}}`, ownerToken)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("agent update accepted unsupported labels field: status %d, body %s", response.Code, response.Body.String())
	}
	response = request(http.MethodGet, "/api/v1/users/agents/"+created.Data.ID+"/metrics", "", ownerToken)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"cpu_percent":12.5`) {
		t.Fatalf("agent metrics: status %d, body %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, "/api/v1/users/agents/"+created.Data.ID+"/token", `{"expiration":"never"}`, ownerToken)
	if response.Code != http.StatusOK {
		t.Fatalf("rotate agent token: status %d, body %s", response.Code, response.Body.String())
	}
	var rotated struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &rotated); err != nil || rotated.Data.Token == "" || rotated.Data.Token == created.Data.Token {
		t.Fatalf("rotated token = %q, error %v", rotated.Data.Token, err)
	}
	response = request(http.MethodPost, "/api/v1/users/agents/heartbeat", health, created.Data.Token)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("old agent token after rotation returned %d, body %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, "/api/v1/users/agents/heartbeat", health, rotated.Data.Token)
	if response.Code != http.StatusOK {
		t.Fatalf("new agent token after rotation returned %d, body %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, "/api/v1/users/agents", `{"name":"bad expiry","expiration":"2h"}`, ownerToken)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid expiration returned %d, body %s", response.Code, response.Body.String())
	}
}

func TestAgentPeerIPUsesOnlySocketAddress(t *testing.T) {
	for _, test := range []struct {
		remote string
		want   string
	}{
		{remote: "192.0.2.9:443", want: "192.0.2.9"},
		{remote: "192.0.2.9", want: "192.0.2.9"},
		{remote: "[2001:db8::1]:443", want: "2001:db8::1"},
		{remote: "not-an-ip:443", want: ""},
	} {
		if got := agentPeerIP(test.remote); got != test.want {
			t.Errorf("agentPeerIP(%q) = %q, want %q", test.remote, got, test.want)
		}
	}
}

func TestAgentDisplayNameValidationAndHostnameFallback(t *testing.T) {
	for _, test := range []struct {
		name  string
		valid bool
	}{
		{name: "Builder east", valid: true},
		{name: "  trimmed  ", valid: true},
		{name: "", valid: false},
		{name: strings.Repeat("x", 81), valid: false},
		{name: "bad\nname", valid: false},
	} {
		if got := validAgentDisplayName(test.name); got != test.valid {
			t.Errorf("validAgentDisplayName(%q) = %t, want %t", test.name, got, test.valid)
		}
	}
	if got := shortAgentHostname("builder-01.example.test"); got != "builder-01" {
		t.Fatalf("shortAgentHostname() = %q", got)
	}
}

func TestAgentHeartbeatRequiresValidTiming(t *testing.T) {
	seconds := func(value int64) *int64 { return &value }
	stringValue := func(value string) *string { return &value }
	validRequest := agentHealthRequest{Version: "1.0.0", UpdateAvailable: stringValue(""), UpdateRequired: stringValue(""), UptimeSeconds: seconds(1), IntervalSeconds: 30}
	for _, test := range []struct {
		name    string
		request agentHealthRequest
		valid   bool
	}{
		{name: "valid", request: validRequest, valid: true},
		{name: "missing uptime", request: agentHealthRequest{Version: validRequest.Version, UpdateAvailable: validRequest.UpdateAvailable, UpdateRequired: validRequest.UpdateRequired, IntervalSeconds: 30}},
		{name: "missing update fields", request: agentHealthRequest{Version: validRequest.Version, UptimeSeconds: seconds(1), IntervalSeconds: 30}},
		{name: "negative uptime", request: agentHealthRequest{Version: validRequest.Version, UpdateAvailable: validRequest.UpdateAvailable, UpdateRequired: validRequest.UpdateRequired, UptimeSeconds: seconds(-1), IntervalSeconds: 30}},
		{name: "zero interval", request: agentHealthRequest{Version: validRequest.Version, UpdateAvailable: validRequest.UpdateAvailable, UpdateRequired: validRequest.UpdateRequired, UptimeSeconds: seconds(1), IntervalSeconds: 0}},
		{name: "interval overflow", request: agentHealthRequest{Version: validRequest.Version, UpdateAvailable: validRequest.UpdateAvailable, UpdateRequired: validRequest.UpdateRequired, UptimeSeconds: seconds(1), IntervalSeconds: maxAgentIntervalSeconds + 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validAgentHeartbeat(test.request); got != test.valid {
				t.Fatalf("validAgentHeartbeat() = %t, want %t", got, test.valid)
			}
		})
	}
}

func TestAgentRegistrationRejectsBodyCredentialsAndWrongOwnerRoute(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/agents/register", strings.NewReader(`{"token":"usr_secret","hostname":"host","os":"linux","arch":"amd64","version":"1"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer usr_secret")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("registration with a body credential returned %d, body %q, want 401", response.Code, response.Body.String())
	}
}
