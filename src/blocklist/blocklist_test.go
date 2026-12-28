package blocklist

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseIPRulesNormalizesDeduplicatesAndExcludesPrivateRanges(t *testing.T) {
	input := strings.Join([]string{
		"# comment",
		"; alternate comment",
		"192.0.2.10",
		"192.0.2.0/24 # documentation range",
		"192.0.2.0/24",
		"::ffff:198.51.100.1",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.1",
		"2001:db8::/32",
		"not-an-ip",
	}, "\n")
	rules, err := Parse("ip", strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules.Prefixes) != 4 {
		t.Fatalf("prefix count = %d, want 4: %v", len(rules.Prefixes), rules.Prefixes)
	}
	if rules.Skipped != 4 {
		t.Fatalf("skipped count = %d, want 4", rules.Skipped)
	}
	for _, address := range []string{"192.0.2.10", "192.0.2.200", "198.51.100.1", "2001:db8::1"} {
		ip := netip.MustParseAddr(address)
		if !rules.ContainsIP(ip) {
			t.Errorf("blocklist does not contain %s", ip)
		}
	}
	for _, address := range []string{"192.0.3.1", "198.51.100.2", "2001:db9::1"} {
		ip := netip.MustParseAddr(address)
		if rules.ContainsIP(ip) {
			t.Errorf("blocklist unexpectedly contains %s", ip)
		}
	}
}

func TestParseRejectsEmptyOrWrongTypeAndHandlesGzip(t *testing.T) {
	if _, err := Parse("ip", strings.NewReader("# only comments\n10.0.0.1\n")); err == nil {
		t.Fatal("empty usable IP list was accepted")
	}
	if _, err := Parse("other", strings.NewReader("1.2.3.4")); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("unsupported type error = %v", err)
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte("203.0.113.7\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	rules, err := Parse("ip", bytes.NewReader(compressed.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !rules.ContainsIP(netip.MustParseAddr("203.0.113.7")) {
		t.Fatal("gzip source was not decompressed and parsed")
	}
}

func TestParseFormatEnforcesCIDRAndHostsLayouts(t *testing.T) {
	cidr, err := ParseFormat("ip", "cidr", strings.NewReader("203.0.113.0/24 # network\n203.0.113.7\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cidr.Prefixes) != 1 || cidr.Skipped != 1 || cidr.Prefixes[0].String() != "203.0.113.0/24" {
		t.Fatalf("CIDR parse = %+v, want one CIDR and one skipped address", cidr)
	}

	hosts, err := ParseFormat("ip", "hosts", strings.NewReader("203.0.113.8 blocked.example alias.example\n203.0.113.9\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts.Prefixes) != 1 || hosts.Skipped != 1 || hosts.Prefixes[0].String() != "203.0.113.8/32" {
		t.Fatalf("hosts parse = %+v, want one host address and one skipped line", hosts)
	}
}

func TestConfigureSourceRejectsFormatChangesThatInvalidateSavedRules(t *testing.T) {
	feed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.8\n")
	}))
	defer feed.Close()
	manager, err := New(t.TempDir(), feed.Client())
	if err != nil {
		t.Fatal(err)
	}
	source := Source{ID: "format_change", Type: "ip", URL: feed.URL, Format: "auto", Enabled: true}
	if err := manager.AddSource(source); err != nil {
		t.Fatal(err)
	}
	if err := manager.UpdateWithForce(context.Background(), source, true); err != nil {
		t.Fatal(err)
	}
	source.Format = "hosts"
	if err := manager.ConfigureSource(source); !errors.Is(err, ErrInvalidSourceData) {
		t.Fatalf("invalid format change error = %v, want ErrInvalidSourceData", err)
	}
	if id, found := manager.MatchIP("203.0.113.8"); !found || id != source.ID {
		t.Fatalf("last good rule after rejected format change = %q/%t", id, found)
	}
	if got := manager.source[source.ID].source.Format; got != "auto" {
		t.Fatalf("active format after rejected change = %q, want auto", got)
	}
}

func TestDomainRulesUseIDNAAndLabelBoundaryWildcards(t *testing.T) {
	rules, err := Parse("domain", strings.NewReader("Example.COM.\n*.bücher.example\n*.com\n*.co.uk\n192.0.2.8\ninvalid domain\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules.Domains) != 2 || rules.Skipped != 4 {
		t.Fatalf("domains/skipped = %v/%d", rules.Domains, rules.Skipped)
	}
	for _, target := range []string{"example.com:443", "https://user@example.com/path", "person@example.com"} {
		if !rules.ContainsDomain(target) {
			t.Errorf("exact rule did not match %q", target)
		}
	}
	for _, target := range []string{"sub.example.com", "evil-example.com", "192.0.2.1"} {
		if rules.ContainsDomain(target) {
			t.Errorf("unexpected domain match for %q", target)
		}
	}
	if !rules.ContainsDomain("host.xn--bcher-kva.example") {
		t.Fatal("wildcard did not match an IDNA A-label subdomain")
	}
	if rules.ContainsDomain("xn--bcher-kva.example") {
		t.Fatal("wildcard matched its base domain")
	}
}

func TestMatchIPDetailsReturnsEverySourceAndMostSpecificRange(t *testing.T) {
	feed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broad" {
			_, _ = io.WriteString(w, "198.51.100.0/24\n")
			return
		}
		_, _ = io.WriteString(w, "198.51.100.7\n")
	}))
	defer feed.Close()
	manager, err := New(t.TempDir(), feed.Client())
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []Source{
		{ID: "broad", Type: "ip", URL: feed.URL + "/broad", Enabled: true},
		{ID: "specific", Type: "ip", URL: feed.URL + "/specific", Enabled: true},
	} {
		if err := manager.AddSource(source); err != nil {
			t.Fatal(err)
		}
		if err := manager.Update(context.Background(), source); err != nil {
			t.Fatal(err)
		}
	}
	sources, matchedRange := manager.MatchIPDetails("198.51.100.7")
	if strings.Join(sources, ",") != "broad,specific" || matchedRange != "198.51.100.7/32" {
		t.Fatalf("MatchIPDetails() = %v, %q", sources, matchedRange)
	}
}

func TestValidateSourceAndBuiltInIdentity(t *testing.T) {
	valid := Source{ID: "custom_list_1", Type: "domain", URL: "https://lists.example.test/domains.txt", Enabled: true}
	if err := ValidateSource(valid); err != nil {
		t.Fatalf("valid source rejected: %v", err)
	}
	for _, invalid := range []Source{
		{ID: BuiltinID, Type: "ip", URL: BuiltinURL, Enabled: true},
		{ID: "Bad_Name", Type: "ip", URL: "https://example.test/list", Enabled: true},
		{ID: "no_tls", Type: "ip", URL: "http://example.test/list", Enabled: true},
		{ID: "bad_type", Type: "other", URL: "https://example.test/list", Enabled: true},
		{ID: "userinfo", Type: "ip", URL: "https://user@example.test/list", Enabled: true},
	} {
		if err := ValidateSource(invalid); err == nil {
			t.Errorf("invalid source accepted: %+v", invalid)
		}
	}
}

func TestManagerAtomicUpdateKeepsPriorRulesOnInvalidDownload(t *testing.T) {
	directory := blocklistTestDirectory(t)
	responseBody := "198.51.100.4\n"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, responseBody)
	}))
	defer server.Close()
	manager, err := New(directory, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	manager.now = func() time.Time { return time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC) }
	source := Source{ID: "custom_ip", Type: "ip", URL: server.URL, Enabled: true}
	if err := manager.AddSource(source); err != nil {
		t.Fatal(err)
	}
	if err := manager.Update(context.Background(), source); err != nil {
		t.Fatal(err)
	}
	if id, found := manager.MatchIP("198.51.100.4"); !found || id != source.ID {
		t.Fatalf("installed match = %q/%t", id, found)
	}
	previousData, err := os.ReadFile(filepath.Join(directory, source.ID+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	previousTime, err := ValidateTimestampFile(filepath.Join(directory, source.ID+".last_updated"))
	if err != nil {
		t.Fatal(err)
	}
	responseBody = "10.0.0.1\nnot-an-ip\n"
	if err := manager.UpdateWithForce(context.Background(), source, true); err == nil {
		t.Fatal("invalid update succeeded")
	}
	if id, found := manager.MatchIP("198.51.100.4"); !found || id != source.ID {
		t.Fatalf("previous in-memory rules were not preserved: %q/%t", id, found)
	}
	currentData, err := os.ReadFile(filepath.Join(directory, source.ID+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(currentData, previousData) {
		t.Fatalf("failed update replaced source file with %q", currentData)
	}
	currentTime, err := ValidateTimestampFile(filepath.Join(directory, source.ID+".last_updated"))
	if err != nil || !currentTime.Equal(previousTime) {
		t.Fatalf("failed update changed timestamp to %s, %v", currentTime, err)
	}
	statuses := manager.Statuses()
	if len(statuses) != 2 || statuses[1].LastError == "" || statuses[1].Health != "healthy" {
		t.Fatalf("failed update status = %+v", statuses)
	}
}

func TestFreshnessThreshold(t *testing.T) {
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	if got := FreshnessFor(time.Time{}, now); got != "error" {
		t.Fatalf("missing source health = %q", got)
	}
	if got := FreshnessFor(now.Add(-MaxAge), now); got != "healthy" {
		t.Fatalf("exact freshness limit health = %q", got)
	}
	if got := FreshnessFor(now.Add(-MaxAge-time.Second), now); got != "degraded" {
		t.Fatalf("stale source health = %q", got)
	}
}

func blocklistTestDirectory(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(base, "tachyonci-blocklist-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}
