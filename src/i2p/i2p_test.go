package i2p

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateI2PConfig(t *testing.T) {
	c := DefaultConfig()
	if got := Validate(c); len(got) != 0 {
		t.Fatalf("default config invalid: %+v", got)
	}
	c.InboundLength = 8
	c.SAMAddress = "not-an-address"
	got := Validate(c)
	if len(got) != 2 {
		t.Fatalf("Validate() = %+v", got)
	}
}

func TestI2PProviderAddressAndServiceHelpers(t *testing.T) {
	if ProviderNone.String() != "none" || ProviderI2PD.String() != "i2pd" || ProviderSAM.String() != "sam" {
		t.Fatal("provider names are not stable")
	}
	var nilService *Service
	if nilService.Close() != nil || nilService.Healthy() || nilService.BackendPort() != 0 {
		t.Fatal("nil service helpers returned an active service")
	}
	service := &Service{}
	if service.Healthy() || service.BackendPort() != 0 {
		t.Fatal("uninitialized service reported healthy")
	}
	service.Address = "site.b32.i2p"
	control, controlPeer := net.Pipe()
	forward, forwardPeer := net.Pipe()
	service.control = control
	service.forward = forward
	service.lost = make(chan struct{})
	if !service.Healthy() {
		t.Fatal("connected service reported unhealthy")
	}
	close(service.lost)
	if service.Healthy() {
		t.Fatal("lost service reported healthy")
	}
	_ = service.Close()
	_ = controlPeer.Close()
	_ = forwardPeer.Close()

	for _, privateKey := range []string{"", "invalid"} {
		if _, err := decodePriv(privateKey); err == nil {
			t.Errorf("decodePriv(%q) accepted malformed key", privateKey)
		}
	}
	truncated := make([]byte, 387)
	binary.BigEndian.PutUint16(truncated[385:387], 1)
	if _, err := decodePriv(i2pEncoding.EncodeToString(truncated)); err == nil {
		t.Fatal("decodePriv accepted a truncated destination")
	}

	base := t.TempDir()
	if _, err := ResolveBinary(filepath.Join(base, "missing")); err == nil {
		t.Fatal("ResolveBinary accepted a missing configured binary")
	}
	if _, err := ResolveBinary(base); err == nil {
		t.Fatal("ResolveBinary accepted a directory as a binary")
	}
	binary := filepath.Join(base, "i2pd")
	if err := os.WriteFile(binary, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveBinary(binary); err != nil || got != binary {
		t.Fatalf("ResolveBinary(%q) = %q, %v", binary, got, err)
	}
	if err := ensurePrivate(filepath.Join(base, "missing"), 0o600); err == nil {
		t.Fatal("ensurePrivate accepted a missing path")
	}
	privateFile := filepath.Join(base, "private")
	if err := os.WriteFile(privateFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivate(privateFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(privateFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private file mode = %v, error %v", info, err)
	}
}

func TestProviderResolutionRequiresConfiguredSAMAndPrefersI2PD(t *testing.T) {
	ctx := context.Background()
	config := DefaultConfig()
	if config.SAMAddress != "" {
		t.Fatalf("default SAM address = %q, want empty", config.SAMAddress)
	}
	if provider, _ := resolveProvider(ctx, config); provider != ProviderNone {
		t.Fatalf("default provider = %s, want none", provider)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if _, readErr := bufio.NewReader(conn).ReadString('\n'); readErr == nil {
			_, _ = fmt.Fprintln(conn, "HELLO REPLY RESULT=OK VERSION=3.3")
		}
	}()
	config.SAMAddress = listener.Addr().String()
	if provider, _ := resolveProvider(ctx, config); provider != ProviderSAM {
		t.Fatalf("explicit reachable SAM provider = %s, want sam", provider)
	}

	binary := filepath.Join(t.TempDir(), "i2pd")
	if err := os.WriteFile(binary, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	config.Binary = binary
	if provider, path := resolveProvider(ctx, config); provider != ProviderI2PD || path != binary {
		t.Fatalf("preferred i2pd provider = %s at %q, want i2pd at %q", provider, path, binary)
	}
}

func TestManagerLifecycleForDisabledAndClosedProviders(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	paths := Paths{Data: filepath.Join(t.TempDir(), "data")}
	manager := NewManager(ctx, DefaultConfig(), paths)
	if err := manager.Start(); err != nil {
		t.Fatalf("start disabled manager: %v", err)
	}
	if manager.Status().State != "disabled" || manager.Healthy() || manager.Listener() != nil || manager.LastError() != nil {
		t.Fatalf("disabled manager status = %+v", manager.Status())
	}
	if err := manager.Restart(); err != nil {
		t.Fatalf("restart disabled manager: %v", err)
	}
	if address, err := manager.RegenerateAddress(); err != nil || address != "" {
		t.Fatalf("regenerate disabled address = %q, %v", address, err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("close manager: %v", err)
	}
	if manager.Status().State != "disabled" {
		t.Fatalf("closed manager status = %+v", manager.Status())
	}
	if err := manager.Start(); err == nil {
		t.Fatal("closed manager accepted Start")
	}
}

func TestStartRejectsDisabledInvalidAndUnavailableProviders(t *testing.T) {
	base := t.TempDir()
	paths := Paths{
		Config: filepath.Join(base, "config"),
		Data:   filepath.Join(base, "data"),
		Log:    filepath.Join(base, "logs"),
	}
	if _, err := Start(context.Background(), DefaultConfig(), paths); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled I2P start error = %v", err)
	}
	invalid := DefaultConfig()
	invalid.Enabled = true
	invalid.InboundLength = 8
	if _, err := Start(context.Background(), invalid, paths); err == nil || !strings.Contains(err.Error(), "inbound_length") {
		t.Fatalf("invalid I2P start error = %v", err)
	}
	unavailable := DefaultConfig()
	unavailable.Enabled = true
	unavailable.Binary = filepath.Join(base, "missing-i2pd")
	unavailable.SAMAddress = "127.0.0.1:1"
	if _, err := Start(context.Background(), unavailable, paths); err == nil || !strings.Contains(err.Error(), "no I2P provider available") {
		t.Fatalf("unavailable I2P provider error = %v", err)
	}
}

func TestI2PSAMReplyAndReachabilityErrors(t *testing.T) {
	if _, err := parseReply(" "); err == nil {
		t.Fatal("parseReply accepted an empty response")
	}
	reply, err := parseReply("SESSION STATUS RESULT=OK MESSAGE=ready")
	if err != nil || reply["_topic"] != "SESSION" || reply["_action"] != "STATUS" || reply["RESULT"] != "OK" || reply["MESSAGE"] != "ready" {
		t.Fatalf("parseReply() = %#v, %v", reply, err)
	}
	if Reachable(context.Background(), "127.0.0.1:1") {
		t.Fatal("Reachable returned true for an unavailable SAM endpoint")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if Reachable(ctx, "127.0.0.1:1") {
		t.Fatal("Reachable returned true for a canceled probe")
	}
}

func TestStartSAMProviderCreatesPersistentKeyAndSeparateSilentForward(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	var mu sync.Mutex
	var commands []string
	duplicateFirstID := true
	var keyPath string
	var wg sync.WaitGroup
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				scanner := bufio.NewScanner(c)
				if !scanner.Scan() || !strings.HasPrefix(scanner.Text(), "HELLO VERSION MIN=3.1 MAX=3.3") {
					return
				}
				_, _ = fmt.Fprintln(c, "HELLO REPLY RESULT=OK VERSION=3.3")
				for scanner.Scan() {
					command := scanner.Text()
					mu.Lock()
					commands = append(commands, command)
					mu.Unlock()
					switch {
					case strings.HasPrefix(command, "DEST GENERATE"):
						raw := make([]byte, 391)
						binary.BigEndian.PutUint16(raw[385:387], 4)
						priv := i2pEncoding.EncodeToString(raw)
						_, _ = fmt.Fprintf(c, "DEST REPLY PUB=unused PRIV=%s\n", priv)
					case strings.HasPrefix(command, "SESSION CREATE"):
						if _, e := os.Stat(keyPath); e != nil {
							t.Errorf("destination key was not persisted before SESSION CREATE: %v", e)
						}
						mu.Lock()
						duplicate := duplicateFirstID
						duplicateFirstID = false
						mu.Unlock()
						if duplicate {
							_, _ = fmt.Fprintln(c, "SESSION STATUS RESULT=DUPLICATED_ID")
							return
						}
						_, _ = fmt.Fprintln(c, "SESSION STATUS RESULT=OK")
					case strings.HasPrefix(command, "STREAM FORWARD"):
						_, _ = fmt.Fprintln(c, "STREAM STATUS RESULT=OK")
					}
				}
			}(conn)
		}
	}()

	base := t.TempDir()
	p := Paths{Config: filepath.Join(base, "config"), Data: filepath.Join(base, "data"), Log: filepath.Join(base, "logs")}
	keyPath = filepath.Join(p.Data, "i2p", "site", "site-keys.dat")
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Binary = filepath.Join(base, "no-i2pd")
	cfg.SAMAddress = listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	svc, err := Start(ctx, cfg, p)
	if err != nil {
		t.Fatal(err)
	}
	address := svc.Address
	if !svc.Healthy() || svc.BackendPort() == 0 {
		t.Fatalf("service not healthy: %+v", svc)
	}
	if svc.BackendPort() < 64000 || svc.BackendPort() > 64999 {
		t.Fatalf("backend port outside overlay range: %d", svc.BackendPort())
	}
	client, err := net.Dial("tcp", svc.Backend.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprint(client, "GET / HTTP/1.1\r\nHost: example.i2p\r\n\r\n")
	incoming, err := svc.Backend.Accept()
	if err != nil {
		_ = client.Close()
		t.Fatal(err)
	}
	requestLine, err := bufio.NewReader(incoming).ReadString('\n')
	_ = incoming.Close()
	_ = client.Close()
	if err != nil || requestLine != "GET / HTTP/1.1\r\n" {
		t.Fatalf("plain backend received %q (error %v)", requestLine, err)
	}
	if err = svc.Close(); err != nil {
		t.Fatal(err)
	}
	svc, err = Start(ctx, cfg, p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()
	mu.Lock()
	defer mu.Unlock()
	var session, forward int
	for _, cmd := range commands {
		if strings.HasPrefix(cmd, "SESSION CREATE") {
			session++
		}
		if strings.HasPrefix(cmd, "STREAM FORWARD") {
			forward++
			if !strings.Contains(cmd, "SILENT=true") {
				t.Errorf("forward lacks SILENT=true: %s", cmd)
			}
		}
	}
	if session != 3 || forward != 2 {
		t.Fatalf("session commands=%d forward commands=%d: %v", session, forward, commands)
	}
	if b, e := os.ReadFile(keyPath); e != nil || strings.Contains(string(b), "PRIV=") {
		t.Fatalf("key file missing or labelled: %q (%v)", b, e)
	}
	if got := strings.TrimSpace(readHost(t, filepath.Join(p.Data, "i2p", "site", "hostname"))); got != address {
		t.Fatalf("address changed across restart: %q != %q", got, address)
	}
}

func readHost(t *testing.T, path string) string {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestCorruptDestinationIsNeverRegenerated(t *testing.T) {
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = listener.Close() }()
	var generated atomic.Int32
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				line, e := r.ReadString('\n')
				if e != nil || !strings.HasPrefix(line, "HELLO VERSION") {
					return
				}
				_, _ = fmt.Fprintln(conn, "HELLO REPLY RESULT=OK VERSION=3.3")
				line, e = r.ReadString('\n')
				if e == nil && strings.HasPrefix(line, "DEST GENERATE") {
					generated.Add(1)
				}
			}(c)
		}
	}()
	base := t.TempDir()
	p := Paths{Config: filepath.Join(base, "config"), Data: filepath.Join(base, "data"), Log: filepath.Join(base, "logs")}
	keyPath := filepath.Join(p.Data, "i2p", "site", "site-keys.dat")
	if e = os.MkdirAll(filepath.Dir(keyPath), 0700); e != nil {
		t.Fatal(e)
	}
	corrupt := []byte("not-a-destination-key")
	if e = os.WriteFile(keyPath, corrupt, 0600); e != nil {
		t.Fatal(e)
	}
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Binary = filepath.Join(base, "missing-i2pd")
	cfg.SAMAddress = listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, e = Start(ctx, cfg, p); e == nil {
		t.Fatal("Start accepted corrupt destination")
	}
	got, e := os.ReadFile(keyPath)
	if e != nil || string(got) != string(corrupt) {
		t.Fatalf("corrupt key changed: %q, error %v", got, e)
	}
	if generated.Load() != 0 {
		t.Fatalf("DEST GENERATE called %d times for corrupt key", generated.Load())
	}
}

func TestI2PBase64AlphabetAndAddressDerivation(t *testing.T) {
	encoded := i2pEncoding.EncodeToString([]byte{0xfb, 0xff})
	if !strings.ContainsAny(encoded, "-~") {
		t.Fatalf("I2P base64 alphabet not used: %q", encoded)
	}
	decoded, e := i2pEncoding.DecodeString(encoded)
	if e != nil || string(decoded) != string([]byte{0xfb, 0xff}) {
		t.Fatalf("I2P base64 round trip = %x, error %v", decoded, e)
	}
	if _, err := Address("invalid"); err == nil {
		t.Fatal("Address accepted invalid destination")
	}
	destination := make([]byte, 391)
	binary.BigEndian.PutUint16(destination[385:387], 4)
	priv := i2pEncoding.EncodeToString(destination)
	got, err := Address(priv)
	if err != nil {
		t.Fatal(err)
	}
	if got != "2gqojishy4iphofa32eliw6kouz3g7myvxlshvq5vb6m3u24hxvq.b32.i2p" {
		t.Fatalf("address vector = %q", got)
	}
}

func TestSessionCreateWaitsForSixtySecondBuild(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	reader := bufio.NewReader(client)
	serverReader := bufio.NewReader(server)
	go func() {
		_, _ = serverReader.ReadString('\n')
		time.Sleep(60 * time.Second)
		_, _ = fmt.Fprintln(server, "SESSION STATUS RESULT=OK")
	}()
	cfg := DefaultConfig()
	cfg.BootstrapTimeout = 61
	started := time.Now()
	reply, err := createSession(client, reader, "site-test", "destination-key", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if reply["RESULT"] != "OK" {
		t.Fatalf("SESSION CREATE result = %q", reply["RESULT"])
	}
	if time.Since(started) < 60*time.Second {
		t.Fatal("SESSION CREATE test did not wait for slow session build")
	}
}

func TestRenderI2PDConfDisablesUnneededServices(t *testing.T) {
	conf := renderConf(12345, "/logs/i2pd.log")
	for _, want := range []string{"notransit = true", "floodfill = false", "port = 12345", "[httpproxy]\nenabled = false", "[socksproxy]\nenabled = false", "[sam]\nenabled = true"} {
		if !strings.Contains(conf, want) {
			t.Errorf("i2pd.conf missing %q", want)
		}
	}
}
