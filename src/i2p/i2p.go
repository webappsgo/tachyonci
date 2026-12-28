// Package i2p manages an application-owned I2P eepsite over SAMv3.
package i2p

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type Paths struct{ Config, Data, Log string }
type Config struct {
	Enabled          bool   `yaml:"enabled" json:"enabled"`
	Binary           string `yaml:"binary" json:"binary"`
	SAMAddress       string `yaml:"sam_address" json:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port" json:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length" json:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length" json:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity" json:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity" json:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type" json:"signature_type"`
	BootstrapTimeout int    `yaml:"bootstrap_timeout" json:"bootstrap_timeout"`
}

func DefaultConfig() Config {
	return Config{VirtualPort: 80, InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 300}
}

type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func Validate(c Config) []ValidationError {
	var out []ValidationError
	add := func(f, m string) { out = append(out, ValidationError{f, m}) }
	if c.VirtualPort < 1 || c.VirtualPort > 65535 {
		add("virtual_port", "Must be a valid port (1-65535)")
	}
	for _, x := range []struct {
		f string
		n int
	}{{"inbound_length", c.InboundLength}, {"outbound_length", c.OutboundLength}} {
		if x.n < 0 || x.n > 7 {
			add(x.f, "Must be between 0 and 7")
		}
	}
	for _, x := range []struct {
		f string
		n int
	}{{"inbound_quantity", c.InboundQuantity}, {"outbound_quantity", c.OutboundQuantity}} {
		if x.n < 1 || x.n > 16 {
			add(x.f, "Must be between 1 and 16")
		}
	}
	if c.SignatureType != 0 && c.SignatureType != 7 {
		add("signature_type", "Must be 0 (DSA-SHA1) or 7 (EdDSA-Ed25519)")
	}
	if c.BootstrapTimeout < 30 || c.BootstrapTimeout > 600 {
		add("bootstrap_timeout", "Must be between 30 and 600 seconds")
	}
	if strings.TrimSpace(c.SAMAddress) != "" {
		if _, _, e := net.SplitHostPort(c.SAMAddress); e != nil {
			add("sam_address", "Must be a valid host:port address")
		}
	}
	return out
}

type Provider int

const (
	ProviderNone Provider = iota
	ProviderI2PD
	ProviderSAM
)

func (p Provider) String() string {
	switch p {
	case ProviderI2PD:
		return "i2pd"
	case ProviderSAM:
		return "sam"
	default:
		return "none"
	}
}

type Status struct {
	State         string `json:"state"`
	Provider      string `json:"provider"`
	BinaryPath    string `json:"binary_path,omitempty"`
	SAMAddress    string `json:"sam_address,omitempty"`
	Address       string `json:"eepsite_address,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds,omitempty"`
	err           error
}

var i2pEncoding = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")

func decodePriv(priv string) ([]byte, error) {
	b, e := i2pEncoding.DecodeString(priv)
	if e != nil || len(b) < 387 {
		return nil, errors.New("invalid I2P destination key")
	}
	n := 387 + int(binary.BigEndian.Uint16(b[385:387]))
	if len(b) < n {
		return nil, errors.New("truncated I2P destination key")
	}
	return b[:n], nil
}
func Address(priv string) (string, error) {
	d, e := decodePriv(priv)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(d)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:])) + ".b32.i2p", nil
}

type Service struct {
	Provider         Provider
	Address          string
	SAMAddress       string
	BinaryPath       string
	Backend          *net.TCPListener
	control, forward net.Conn
	cmd              *exec.Cmd
	exited           chan struct{}
	lost             chan struct{}
	lostOnce         sync.Once
	started          time.Time
	mu               sync.Mutex
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forward != nil {
		_ = s.forward.Close()
		s.forward = nil
	}
	if s.control != nil {
		_ = s.control.Close()
		s.control = nil
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = terminateProcess(s.cmd)
		select {
		case <-s.exited:
		case <-time.After(10 * time.Second):
			_ = s.cmd.Process.Kill()
			<-s.exited
		}
		s.cmd = nil
	}
	if s.Backend != nil {
		_ = s.Backend.Close()
		s.Backend = nil
	}
	return nil
}
func (s *Service) Healthy() bool {
	if s == nil || s.Address == "" || s.control == nil || s.forward == nil {
		return false
	}
	if s.lost != nil {
		select {
		case <-s.lost:
			return false
		default:
		}
	}
	return true
}
func (s *Service) BackendPort() int {
	if s == nil || s.Backend == nil {
		return 0
	}
	return s.Backend.Addr().(*net.TCPAddr).Port
}

func ResolveBinary(configured string) (string, error) {
	if configured != "" {
		st, e := os.Stat(configured)
		if e != nil || st.IsDir() {
			return "", fmt.Errorf("configured i2pd binary not found: %s", configured)
		}
		return configured, nil
	}
	for _, p := range []string{"/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd", "/opt/homebrew/bin/i2pd"} {
		if st, e := os.Stat(p); e == nil && !st.IsDir() {
			return p, nil
		}
	}
	return exec.LookPath("i2pd")
}

func resolveProvider(ctx context.Context, c Config) (Provider, string) {
	binary, _ := ResolveBinary(c.Binary)
	if binary != "" {
		return ProviderI2PD, binary
	}
	if strings.TrimSpace(c.SAMAddress) != "" && Reachable(ctx, c.SAMAddress) {
		return ProviderSAM, ""
	}
	return ProviderNone, ""
}
func ensurePrivate(path string, mode os.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	st, e := os.Stat(path)
	if e != nil {
		return e
	}
	if st.Mode().Perm() != mode {
		if e = os.Chmod(path, mode); e != nil && (st.Mode().Perm()&0077 != 0 || !errors.Is(e, os.ErrPermission)) {
			return e
		}
	}
	if st.IsDir() {
		f, e := os.CreateTemp(path, ".probe-")
		if e != nil {
			return fmt.Errorf("%s is not writable by server: %w", path, e)
		}
		_ = f.Close()
		return os.Remove(f.Name())
	}
	f, e := os.OpenFile(path, os.O_RDWR, 0)
	if e != nil {
		return fmt.Errorf("%s is not usable by server: %w", path, e)
	}
	return f.Close()
}
func ensureDirs(p Paths) error {
	for _, d := range []string{filepath.Join(p.Config, "i2p"), filepath.Join(p.Data, "i2p"), filepath.Join(p.Data, "i2p", "site")} {
		if e := os.MkdirAll(d, 0700); e != nil {
			return e
		}
		if e := ensurePrivate(d, 0700); e != nil {
			return e
		}
	}
	return nil
}
func writePrivate(path string, b []byte, mode os.FileMode) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	if e := os.WriteFile(path, b, mode); e != nil {
		return e
	}
	return ensurePrivate(path, mode)
}

func parseReply(line string) (map[string]string, error) {
	f := strings.Fields(strings.TrimSpace(line))
	if len(f) < 2 {
		return nil, errors.New("invalid SAM reply")
	}
	m := map[string]string{"_topic": f[0], "_action": f[1]}
	for _, x := range f[2:] {
		if k, v, ok := strings.Cut(x, "="); ok {
			m[k] = v
		}
	}
	return m, nil
}
func command(c net.Conn, r *bufio.Reader, d time.Duration, format string, args ...any) (map[string]string, error) {
	_ = c.SetDeadline(time.Now().Add(d))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	if _, e := fmt.Fprintf(c, format+"\n", args...); e != nil {
		return nil, fmt.Errorf("SAM command write failed: %w", e)
	}
	line, e := r.ReadString('\n')
	if e != nil {
		return nil, fmt.Errorf("SAM command read failed: %w", e)
	}
	return parseReply(line)
}
func dialSAM(ctx context.Context, addr string) (net.Conn, *bufio.Reader, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, e := d.DialContext(ctx, "tcp", addr)
	if e != nil {
		return nil, nil, e
	}
	r := bufio.NewReader(c)
	m, e := command(c, r, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if e != nil || m["RESULT"] != "OK" {
		_ = c.Close()
		if e != nil {
			return nil, nil, e
		}
		return nil, nil, fmt.Errorf("SAM HELLO failed: %s", m["RESULT"])
	}
	return c, r, nil
}
func Reachable(ctx context.Context, addr string) bool {
	c, _, e := dialSAM(ctx, addr)
	if e != nil {
		return false
	}
	_ = c.Close()
	return true
}
func RandomBackend() (*net.TCPListener, error) {
	for i := 0; i < 100; i++ {
		n, e := rand.Int(rand.Reader, big.NewInt(1000))
		if e != nil {
			return nil, e
		}
		a, e := net.ResolveTCPAddr("tcp4", fmt.Sprintf("127.0.0.1:%d", 64000+int(n.Int64())))
		if e != nil {
			return nil, e
		}
		l, e := net.ListenTCP("tcp4", a)
		if e == nil {
			return l, nil
		}
	}
	return nil, errors.New("no available I2P backend port in 64000-64999")
}

// Start starts the enabled eepsite. It prefers a dedicated i2pd process, then an existing SAM bridge.
func Start(ctx context.Context, c Config, p Paths) (*Service, error) {
	if !c.Enabled {
		return nil, errors.New("i2p disabled")
	}
	if v := Validate(c); len(v) > 0 {
		return nil, fmt.Errorf("invalid I2P configuration: %s", v[0].Field)
	}
	if e := ensureDirs(p); e != nil {
		return nil, e
	}
	provider, binary := resolveProvider(ctx, c)
	addr := c.SAMAddress
	svc := &Service{started: time.Now()}
	if provider == ProviderNone {
		return nil, errors.New("no I2P provider available; configure i2p.sam_address to use an external SAM bridge")
	}
	if provider == ProviderI2PD {
		svc.BinaryPath = binary
	}
	backend, e := RandomBackend()
	if e != nil {
		_ = svc.Close()
		return nil, e
	}
	svc.Backend = backend
	if provider == ProviderI2PD {
		addr, e = startRouter(ctx, c, p, binary, svc)
		if e != nil {
			_ = svc.Close()
			return nil, e
		}
	}
	svc.SAMAddress = addr
	keyPath := filepath.Join(p.Data, "i2p", "site", "site-keys.dat")
	control, r, e := dialSAM(ctx, addr)
	if e != nil {
		_ = svc.Close()
		return nil, e
	}
	priv, e := loadKey(control, r, keyPath, c.SignatureType)
	if e != nil {
		_ = control.Close()
		_ = svc.Close()
		return nil, e
	}
	onion, e := Address(priv)
	if e != nil {
		_ = control.Close()
		_ = svc.Close()
		return nil, e
	}
	id := fmt.Sprintf("site-%d", os.Getpid())
	m, e := createSession(control, r, id, priv, c)
	if e == nil && m["RESULT"] == "DUPLICATED_ID" {
		_ = control.Close()
		control, r, e = dialSAM(ctx, addr)
		if e == nil {
			id += fmt.Sprintf("-%d", time.Now().UnixNano())
			m, e = createSession(control, r, id, priv, c)
		}
	}
	if e != nil {
		var ne net.Error
		if errors.As(e, &ne) && ne.Timeout() {
			_ = control.Close()
			control, r, e = dialSAM(ctx, addr)
			if e == nil {
				m, e = createSession(control, r, id, priv, c)
			}
		}
	}
	if e != nil || m["RESULT"] != "OK" {
		if control != nil {
			_ = control.Close()
		}
		_ = svc.Close()
		if e != nil {
			return nil, fmt.Errorf("SESSION CREATE failed: %w", e)
		}
		return nil, fmt.Errorf("SESSION CREATE failed: %s", m["RESULT"])
	}
	forward, fr, e := dialSAM(ctx, addr)
	if e != nil {
		_ = control.Close()
		_ = svc.Close()
		return nil, e
	}
	m, e = command(forward, fr, 10*time.Second, "STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", id, backend.Addr().(*net.TCPAddr).Port)
	if e != nil || m["RESULT"] != "OK" {
		_ = forward.Close()
		_ = control.Close()
		_ = svc.Close()
		return nil, errors.New("STREAM FORWARD failed")
	}
	svc.Provider = provider
	svc.Address = onion
	svc.control = control
	svc.forward = forward
	svc.lost = make(chan struct{})
	go svc.watch(control)
	go svc.watch(forward)
	if e = writePrivate(keyPath, []byte(priv), 0600); e != nil {
		_ = svc.Close()
		return nil, e
	}
	if e = writePrivate(filepath.Join(p.Data, "i2p", "site", "hostname"), []byte(onion+"\n"), 0644); e != nil {
		_ = svc.Close()
		return nil, e
	}
	return svc, nil
}

func loadKey(c net.Conn, r *bufio.Reader, path string, sig int) (string, error) {
	b, e := os.ReadFile(path)
	if e == nil {
		priv := strings.TrimSpace(string(b))
		if _, e = decodePriv(priv); e != nil {
			return "", fmt.Errorf("corrupt destination key file %s", path)
		}
		return priv, nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	m, e := command(c, r, 10*time.Second, "DEST GENERATE SIGNATURE_TYPE=%d", sig)
	if e != nil {
		return "", e
	}
	priv := m["PRIV"]
	if _, e = decodePriv(priv); e != nil {
		return "", errors.New("DEST GENERATE returned invalid key")
	}
	tmp := path + ".tmp"
	f, e := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return "", e
	}
	if _, e = f.WriteString(priv); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		_ = os.Remove(tmp)
		return "", e
	}
	if e = os.Rename(tmp, path); e != nil {
		_ = os.Remove(tmp)
		return "", e
	}
	return priv, nil
}

func createSession(conn net.Conn, r *bufio.Reader, id, priv string, c Config) (map[string]string, error) {
	return command(conn, r, time.Duration(c.BootstrapTimeout)*time.Second, "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d", id, priv, c.InboundLength, c.OutboundLength, c.InboundQuantity, c.OutboundQuantity)
}

func renderConf(samPort int, logPath string) string { return renderConfWithCerts(samPort, logPath, "") }
func renderConfWithCerts(samPort int, logPath, certs string) string {
	certLine := ""
	if certs != "" {
		certLine = fmt.Sprintf("certsdir = %s\n", certs)
	}
	return fmt.Sprintf("daemon = false\nipv4 = true\nipv6 = false\nnotransit = true\nfloodfill = false\n%slog = file\nlogfile = %s\nloglevel = warn\n\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = true\naddress = 127.0.0.1\nport = %d\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n[upnp]\nenabled = false\n", certLine, logPath, samPort)
}
func findCertsDir() (string, error) {
	for _, p := range []string{"/usr/share/i2pd/certificates", "/var/lib/i2pd/certificates", "/usr/local/share/i2pd/certificates"} {
		if st, e := os.Stat(p); e == nil && st.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("i2pd reseed certificates not found")
}
func startRouter(ctx context.Context, c Config, p Paths, binary string, s *Service) (string, error) {
	confDir := filepath.Join(p.Config, "i2p")
	dataDir := filepath.Join(p.Data, "i2p")
	tunConf := filepath.Join(confDir, "tunnels.conf")
	tunDir := filepath.Join(confDir, "tunnels.d")
	confPath := filepath.Join(confDir, "i2pd.conf")
	if e := os.MkdirAll(confDir, 0700); e != nil {
		return "", e
	}
	if e := os.MkdirAll(tunDir, 0700); e != nil {
		return "", e
	}
	entries, e := os.ReadDir(tunDir)
	if e != nil {
		return "", e
	}
	for _, entry := range entries {
		if e = os.RemoveAll(filepath.Join(tunDir, entry.Name())); e != nil {
			return "", fmt.Errorf("clear app-owned i2pd tunnels directory: %w", e)
		}
	}
	if e := reapStaleI2PD(filepath.Join(dataDir, "i2pd.pid"), confPath); e != nil {
		return "", e
	}
	certs, e := findCertsDir()
	if e != nil {
		return "", e
	}
	samListener, e := RandomBackend()
	if e != nil {
		return "", e
	}
	port := samListener.Addr().(*net.TCPAddr).Port
	_ = samListener.Close()
	if e = writePrivate(confPath, []byte(renderConfWithCerts(port, filepath.Join(p.Log, "i2pd.log"), certs)), 0600); e != nil {
		return "", e
	}
	if e = writePrivate(tunConf, nil, 0600); e != nil {
		return "", e
	}
	cmd := exec.Command(binary, "--conf", confPath, "--tunconf", tunConf, "--tunnelsdir", tunDir, "--datadir", dataDir, "--pidfile", filepath.Join(dataDir, "i2pd.pid"))
	setParentDeathSignal(cmd)
	if e = cmd.Start(); e != nil {
		return "", e
	}
	s.cmd = cmd
	s.exited = make(chan struct{})
	go func() { _ = cmd.Wait(); close(s.exited) }()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		if Reachable(ctx, addr) {
			return addr, nil
		}
		select {
		case <-ctx.Done():
			_ = s.Close()
			return "", ctx.Err()
		case <-s.exited:
			return "", errors.New("i2pd exited before SAM became ready")
		case <-deadline.C:
			_ = s.Close()
			return "", errors.New("i2pd SAM port not ready after 60s; see i2pd.log")
		case <-tick.C:
		}
	}
}

// Manager serializes configuration changes and owns the active eepsite.
type Manager struct {
	mu       sync.RWMutex
	ctx      context.Context
	paths    Paths
	config   Config
	service  *Service
	status   Status
	failures int
	closed   bool
}

func NewManager(ctx context.Context, c Config, p Paths) *Manager {
	state := "disabled"
	if c.Enabled {
		state = "starting"
	}
	return &Manager{ctx: ctx, config: c, paths: p, status: Status{State: state}}
}
func (m *Manager) Start() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("i2p manager closed")
	}
	if m.config.Enabled {
		m.status = Status{State: "starting"}
	} else {
		m.status = Status{State: "disabled"}
	}
	m.mu.Unlock()
	go func() { _ = m.restartWithPolicy() }()
	return nil
}
func (m *Manager) restart() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("i2p manager closed")
	}
	c, p := m.config, m.paths
	if !c.Enabled {
		m.status = Status{State: "disabled"}
		m.mu.Unlock()
		return nil
	}
	provider, _ := resolveProvider(m.ctx, c)
	m.status = Status{State: "starting", Provider: provider.String()}
	m.mu.Unlock()
	s, e := Start(m.ctx, c, p)
	m.mu.Lock()
	defer m.mu.Unlock()
	if e != nil {
		state := "error"
		if strings.Contains(e.Error(), "no I2P provider available") {
			state = "no_provider"
		}
		m.status = Status{State: state, Provider: provider.String(), err: e}
		return e
	}
	m.service = s
	m.failures = 0
	m.status = Status{State: "running", Provider: s.Provider.String(), BinaryPath: s.BinaryPath, SAMAddress: s.SAMAddress, Address: s.Address}
	go m.monitor(s)
	return nil
}
func (m *Manager) restartWithPolicy() error {
	var err error
	for attempt, delay := range []time.Duration{0, 30 * time.Second, 60 * time.Second, 120 * time.Second} {
		if attempt > 0 {
			select {
			case <-m.ctx.Done():
				return m.ctx.Err()
			case <-time.After(delay):
			}
		}
		err = m.restart()
		if err == nil {
			return nil
		}
		if strings.Contains(err.Error(), "DUPLICATED_DEST") {
			select {
			case <-m.ctx.Done():
				return m.ctx.Err()
			case <-time.After(60 * time.Second):
			}
			err = m.restart()
			break
		}
		if !strings.Contains(err.Error(), "SAM port not ready") {
			break
		}
	}
	go m.healthSchedule()
	return err
}
func (m *Manager) healthSchedule() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			if m.Status().State != "running" {
				_ = m.restartWithPolicy()
				return
			}
		}
	}
}
func (s *Service) watch(c net.Conn) {
	var b [1]byte
	_, e := c.Read(b[:])
	if e != nil {
		s.lostOnce.Do(func() { close(s.lost) })
	}
}
func (m *Manager) monitor(s *Service) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	bad := 0
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-s.lost:
			m.mu.Lock()
			if m.service == s && !m.closed {
				m.status = Status{State: "error", Provider: s.Provider.String(), err: errors.New("I2P SAM session lost")}
			}
			m.mu.Unlock()
			_ = s.Close()
			m.recoverSession(s)
			return
		case <-ticker.C:
			m.mu.RLock()
			same := m.service == s && !m.closed
			c := m.config
			m.mu.RUnlock()
			if !same {
				return
			}
			healthy := true
			if s.Provider == ProviderI2PD {
				select {
				case <-s.exited:
					healthy = false
				default:
				}
			} else if !probeSAM(m.ctx, c.SAMAddress) {
				bad++
				healthy = bad < 3
			} else {
				bad = 0
			}
			if !healthy {
				m.mu.Lock()
				if m.service == s && !m.closed {
					m.status = Status{State: "error", Provider: s.Provider.String(), err: errors.New("I2P provider health check failed")}
				}
				m.mu.Unlock()
				_ = s.Close()
				m.recoverSession(s)
				return
			}
		}
	}
}
func (m *Manager) recoverSession(old *Service) {
	backoff := 5 * time.Second
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-time.After(backoff):
		}
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return
		}
		if m.service == old {
			m.service = nil
		}
		m.mu.Unlock()
		if m.restart() == nil {
			return
		}
		if backoff < 300*time.Second {
			backoff *= 2
			if backoff > 300*time.Second {
				backoff = 300 * time.Second
			}
		}
	}
}
func probeSAM(ctx context.Context, addr string) bool {
	c, r, e := dialSAM(ctx, addr)
	if e != nil {
		return false
	}
	_, e = command(c, r, 5*time.Second, "QUIT")
	_ = c.Close()
	return e == nil
}
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.status
	if m.service != nil {
		s.UptimeSeconds = int64(time.Since(m.service.started).Seconds())
	}
	return s
}
func (m *Manager) LastError() error { m.mu.RLock(); defer m.mu.RUnlock(); return m.status.err }
func (m *Manager) Healthy() bool    { return m.Status().State == "running" }
func (m *Manager) Listener() net.Listener {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.service == nil {
		return nil
	}
	return m.service.Backend
}
func (m *Manager) Update(c Config) error {
	m.mu.Lock()
	if m.service != nil {
		_ = m.service.Close()
		m.service = nil
	}
	m.config = c
	m.mu.Unlock()
	return m.restart()
}
func (m *Manager) Restart() error { m.mu.RLock(); c := m.config; m.mu.RUnlock(); return m.Update(c) }
func (m *Manager) RegenerateAddress() (string, error) {
	m.mu.Lock()
	if m.service != nil {
		_ = m.service.Close()
		m.service = nil
	}
	if e := os.RemoveAll(filepath.Join(m.paths.Data, "i2p", "site")); e != nil {
		m.mu.Unlock()
		return "", e
	}
	m.mu.Unlock()
	if e := m.restart(); e != nil {
		return "", e
	}
	return m.Status().Address, nil
}
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.service != nil {
		e := m.service.Close()
		m.service = nil
		m.status = Status{State: "disabled"}
		return e
	}
	m.status = Status{State: "disabled"}
	return nil
}

// Linux parent-death protection is implemented in platform-specific files.
