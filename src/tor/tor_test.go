package tor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidateDefaultsAndInvalidSettings(t *testing.T) {
	if got := Validate(DefaultConfig()); len(got) != 0 {
		t.Fatalf("default config invalid: %+v", got)
	}
	c := DefaultConfig()
	c.MaxCircuits = 129
	c.BandwidthBurst = "500 KB"
	c.BandwidthRate = "1 MB"
	got := Validate(c)
	if len(got) != 2 || got[0].Field != "max_circuits" || got[1].Field != "bandwidth_burst" {
		t.Fatalf("Validate() = %+v", got)
	}
}

func TestManagerHandlesUnavailableTorWithoutStartingAProcess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	data := t.TempDir()
	cfg := DefaultConfig()
	cfg.Binary = filepath.Join(data, "missing-tor")
	manager := NewManager(ctx, cfg, Paths{Data: data})
	if err := manager.Start(); err != nil {
		t.Fatalf("start unavailable Tor manager: %v", err)
	}
	if status := manager.Status(); status.State != "disabled" || status.BinaryFound || manager.Healthy() {
		t.Fatalf("unavailable manager status = %+v", status)
	}
	if manager.Listener() != nil || manager.OnionAddress() != "" {
		t.Fatal("unavailable manager exposed a listener or onion address")
	}
	if client := manager.GetHTTPClient(true); client == nil || client.Timeout <= 0 {
		t.Fatalf("fallback HTTP client = %+v", client)
	}
	if manager.Vanity() == nil {
		t.Fatal("manager has no vanity service")
	}
	if err := manager.Restart(); err != nil {
		t.Fatalf("restart unavailable manager: %v", err)
	}
	if err := manager.UpdateConfig(Config{MaxCircuits: -1}); err == nil {
		t.Fatal("manager accepted invalid Tor settings")
	}
	if address, err := manager.RegenerateAddress(); err != nil || address != "" {
		t.Fatalf("regenerate unavailable onion address = %q, %v", address, err)
	}
	if err := manager.Close(); err != nil || manager.Status().State != "disabled" {
		t.Fatalf("close manager: status=%+v error=%v", manager.Status(), err)
	}
}

func TestDisabledManagerDoesNotResolveTorBinary(t *testing.T) {
	data := t.TempDir()
	settings := DefaultConfig()
	settings.Enabled = false
	settings.Binary = filepath.Join(data, "missing-tor")
	manager := NewManager(context.Background(), settings, Paths{Data: data})
	if err := manager.Start(); err != nil {
		t.Fatalf("start disabled Tor manager: %v", err)
	}
	if status := manager.Status(); status.State != "disabled" || status.BinaryFound {
		t.Fatalf("disabled manager status = %+v", status)
	}
}

func TestVanityCandidateKeyFilesValidateAndApply(t *testing.T) {
	candidate, err := makeCandidate()
	if err != nil {
		t.Fatal(err)
	}
	if len(candidate.Address) != 62 || !strings.HasSuffix(candidate.Address, ".onion") {
		t.Fatalf("invalid v3 address %q", candidate.Address)
	}
	if len(candidate.Secret) != 96 || len(candidate.Public) != 64 {
		t.Fatalf("unexpected Tor key lengths: secret=%d public=%d", len(candidate.Secret), len(candidate.Public))
	}
	imported, err := ImportFiles(map[string][]byte{"hs_ed25519_secret_key": candidate.Secret, "hs_ed25519_public_key": candidate.Public, "hostname": candidate.Hostname})
	if err != nil {
		t.Fatal(err)
	}
	if imported.Address != candidate.Address {
		t.Fatalf("derived address %q != %q", imported.Address, candidate.Address)
	}
	data := t.TempDir()
	v := NewVanity(data)
	if err = v.store(candidate); err != nil {
		t.Fatal(err)
	}
	if _, err = ApplyCandidate(data, "../../escape.onion"); err == nil {
		t.Fatal("ApplyCandidate accepted a path traversal address")
	}
	if _, err = ApplyCandidate(data, candidate.Address); err != nil {
		t.Fatal(err)
	}
	if got, e := os.ReadFile(filepath.Join(data, "tor", "site", "hostname")); e != nil || strings.TrimSpace(string(got)) != candidate.Address {
		t.Fatalf("applied hostname %q, error %v", got, e)
	}
}

func TestOnionAddressChecksumKnownVector(t *testing.T) {
	if got := onionFromPublic(make([]byte, 32)); got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaam2dqd.onion" {
		t.Fatalf("v3 checksum vector = %q", got)
	}
}

func TestVanityRejectsInvalidPrefixesAndWorkers(t *testing.T) {
	v := NewVanity(t.TempDir())
	for _, prefix := range []string{"", "A", "0", "1", "8", "9", "1234567"} {
		if _, e := v.Start(prefix, 1); e == nil {
			t.Errorf("Start accepted invalid prefix %q", prefix)
		}
	}
	if _, e := v.Start("a", runtime.NumCPU()+1); e == nil {
		t.Fatal("Start accepted too many workers")
	}
}

func TestVanitySearchIsExclusiveAndCancelable(t *testing.T) {
	v := NewVanity(t.TempDir())
	if _, e := v.Start("zzzzzz", 1); e != nil {
		t.Fatal(e)
	}
	if _, e := v.Start("abc", 1); e == nil || !strings.Contains(e.Error(), "zzzzzz") {
		t.Fatalf("second search result = %v", e)
	}
	v.Cancel()
	if got := v.Status().State; got != "idle" {
		t.Fatalf("status after cancellation = %q", got)
	}
}

func TestCookieAuthenticationFailureRetriesExactlyOnce(t *testing.T) {
	cookie := filepath.Join(t.TempDir(), "control_auth_cookie")
	if err := os.WriteFile(cookie, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	service, err := startWithCookieRecovery(cookie, func() (*Service, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("authenticate tor control port: 515 Authentication failed")
		}
		return &Service{Status: Status{State: "connected"}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if service == nil || attempts != 2 {
		t.Fatalf("service=%v attempts=%d", service, attempts)
	}
	if _, err = os.Stat(cookie); !os.IsNotExist(err) {
		t.Fatalf("stale cookie remains: %v", err)
	}
}

func TestCookieAuthenticationDoesNotRetryOtherStartupErrors(t *testing.T) {
	attempts := 0
	_, err := startWithCookieRecovery(filepath.Join(t.TempDir(), "cookie"), func() (*Service, error) { attempts++; return nil, errors.New("bootstrap timeout") })
	if err == nil || attempts != 1 {
		t.Fatalf("error=%v attempts=%d", err, attempts)
	}
}

func TestRemoveStaleControlPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control_port")
	if err := os.WriteFile(path, []byte("PORT=127.0.0.1:1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeStaleControlPort(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stale control-port file remains: %v", err)
	}
}

func TestRenderTorrcUsesDedicatedLoopbackServiceAndHardening(t *testing.T) {
	c := DefaultConfig()
	rendered := RenderTorrc(c, "/data", "/data/tor/site", 64012, 123)
	for _, want := range []string{"ControlPort 127.0.0.1:auto", "ControlPortWriteToFile /data/tor/control_port", "DisableNetwork 1", "__OwningControllerProcess 123", "SocksPort 127.0.0.1:auto", "ExitPolicy reject *:*", "PublishServerDescriptor 0", "VanguardsLiteEnabled 1", "HiddenServicePort 80 127.0.0.1:64012", "HiddenServiceExportCircuitID haproxy"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("torrc missing %q", want)
		}
	}
	if strings.Contains(rendered, "9050") || strings.Contains(rendered, "9051") {
		t.Fatal("torrc contains a default Tor port")
	}
}
