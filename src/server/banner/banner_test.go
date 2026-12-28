package banner

import (
	"strings"
	"testing"
)

func TestServerBannerMapsContractLinesAndFirstRunURL(t *testing.T) {
	result := serverBanner(ServerBannerInfo{
		AppName: "TachyonCI", Version: "1.2.3", AppMode: "production",
		StartupDatetime: "December 04, 2026 at 12:00:00 UTC",
		URLs:            []string{"https://ci.example.test"}, OnionURL: "http://example.onion",
		AdminToken: "adm_once_only",
		SetupURL:   "https://ci.example.test/server/administration/setup", Lang: "en",
	})
	if result.Micro != "TachyonCI https://ci.example.test" {
		t.Fatalf("micro layout = %q", result.Micro)
	}
	var lines []string
	for _, group := range result.Groups {
		for _, line := range group {
			lines = append(lines, line.Plain)
		}
	}
	joined := strings.Join(lines, "\n")
	for _, expected := range []string{
		"TachyonCI · 1.2.3", "Running in mode: production", "Tor: http://example.onion",
		"Listening on https://ci.example.test", "Server started on December 04, 2026 at 12:00:00 UTC",
	} {
		if !strings.Contains(joined, expected) {
			t.Errorf("banner missing %q: %s", expected, joined)
		}
	}
	if len(result.After) != 2 || result.After[0] != "Admin token (shown once): adm_once_only" || result.After[1] != "Setup URL: https://ci.example.test/server/administration/setup" {
		t.Fatalf("after-banner lines = %v", result.After)
	}
}
