// Package tor manages the application's dedicated Tor hidden service process.
package tor

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cretz/bine/control"
	"golang.org/x/net/proxy"
	"math/big"
	"net/http"
)

// Paths are the three application-owned roots used by the overlay services.
type Paths struct{ Config, Data, Log string }

// Config mirrors server.tor configuration.
type Config struct {
	Enabled                   bool   `yaml:"enabled" json:"enabled"`
	Binary                    string `yaml:"binary" json:"binary"`
	Expose                    bool   `yaml:"expose" json:"expose"`
	ContactEmail              string `yaml:"contact_email" json:"contact_email"`
	UseNetwork                bool   `yaml:"use_network" json:"use_network"`
	AllowUserPreference       bool   `yaml:"allow_user_preference" json:"allow_user_preference"`
	MaxCircuits               int    `yaml:"max_circuits" json:"max_circuits"`
	StartupTimeout            int    `yaml:"startup_timeout" json:"startup_timeout"`
	CircuitTimeout            int    `yaml:"circuit_timeout" json:"circuit_timeout"`
	BootstrapTimeout          int    `yaml:"bootstrap_timeout" json:"bootstrap_timeout"`
	SafeLogging               bool   `yaml:"safe_logging" json:"safe_logging"`
	MaxStreamsPerCircuit      int    `yaml:"max_streams_per_circuit" json:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `yaml:"close_circuit_on_stream_limit" json:"close_circuit_on_stream_limit"`
	BandwidthRate             string `yaml:"bandwidth_rate" json:"bandwidth_rate"`
	BandwidthBurst            string `yaml:"bandwidth_burst" json:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `yaml:"max_monthly_bandwidth" json:"max_monthly_bandwidth"`
	NumIntroPoints            int    `yaml:"num_intro_points" json:"num_intro_points"`
	VirtualPort               int    `yaml:"virtual_port" json:"virtual_port"`
}

func DefaultConfig() Config {
	return Config{Enabled: true, AllowUserPreference: true, MaxCircuits: 32, StartupTimeout: 60, CircuitTimeout: 60, BootstrapTimeout: 180, SafeLogging: true, MaxStreamsPerCircuit: 100, CloseCircuitOnStreamLimit: true, BandwidthRate: "1 MB", BandwidthBurst: "2 MB", MaxMonthlyBandwidth: "100 GB", NumIntroPoints: 3, VirtualPort: 80}
}

type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

var bandwidth = regexp.MustCompile(`^\d+\s*(KB|MB)$`)
var monthly = regexp.MustCompile(`^(\d+\s*(GB|TB)|unlimited)$`)

func parseBandwidth(s string) (uint64, bool) {
	m := bandwidth.FindStringSubmatch(strings.ToUpper(strings.TrimSpace(s)))
	if m == nil {
		return 0, false
	}
	f := strings.Fields(strings.ToUpper(strings.TrimSpace(s)))
	if len(f) == 1 {
		unit := strings.TrimLeft(f[0], "0123456789")
		f = []string{strings.TrimRight(f[0], unit), unit}
	}
	n, err := strconv.ParseUint(f[0], 10, 64)
	if err != nil {
		return 0, false
	}
	if f[1] == "MB" {
		n *= 1024
	}
	return n, true
}

func Validate(c Config) []ValidationError {
	var out []ValidationError
	add := func(field, msg string) { out = append(out, ValidationError{field, msg}) }
	if c.MaxCircuits < 1 || c.MaxCircuits > 128 {
		add("max_circuits", "Must be between 1 and 128")
	}
	if c.CircuitTimeout < 10 || c.CircuitTimeout > 300 {
		add("circuit_timeout", "Must be between 10 and 300 seconds")
	}
	if c.StartupTimeout < 10 || c.StartupTimeout > 300 {
		add("startup_timeout", "Must be between 10 and 300 seconds")
	}
	if c.BootstrapTimeout < 30 || c.BootstrapTimeout > 600 {
		add("bootstrap_timeout", "Must be between 30 and 600 seconds")
	}
	if c.MaxStreamsPerCircuit < 10 || c.MaxStreamsPerCircuit > 500 {
		add("max_streams_per_circuit", "Must be between 10 and 500")
	}
	r, rok := parseBandwidth(c.BandwidthRate)
	if !rok {
		add("bandwidth_rate", "Format: number + KB or MB (e.g., '1 MB')")
	}
	b, bok := parseBandwidth(c.BandwidthBurst)
	if !bok {
		add("bandwidth_burst", "Format: number + KB or MB (e.g., '2 MB')")
	} else if rok && b < r {
		add("bandwidth_burst", "Must be greater than or equal to bandwidth_rate")
	}
	if !monthly.MatchString(strings.TrimSpace(c.MaxMonthlyBandwidth)) {
		add("max_monthly_bandwidth", "Format: number + GB/TB or 'unlimited'")
	}
	if c.NumIntroPoints < 3 || c.NumIntroPoints > 10 {
		add("num_intro_points", "Must be between 3 and 10")
	}
	if c.VirtualPort < 1 || c.VirtualPort > 65535 {
		add("virtual_port", "Must be a valid port (1-65535)")
	}
	return out
}

func ResolveBinary(configured string) (string, error) {
	if configured != "" {
		st, e := os.Stat(configured)
		if e != nil || st.IsDir() {
			return "", fmt.Errorf("configured tor binary not found: %s", configured)
		}
		return configured, nil
	}
	for _, p := range []string{"/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/opt/homebrew/bin/tor", "C:\\Program Files\\Tor\\tor.exe"} {
		if st, e := os.Stat(p); e == nil && !st.IsDir() {
			return p, nil
		}
	}
	if p, e := exec.LookPath("tor"); e == nil {
		return p, nil
	}
	return "", errors.New("tor binary not found")
}

func EnsureDirs(p Paths) error {
	for _, d := range []string{filepath.Join(p.Config, "tor"), filepath.Join(p.Data, "tor"), filepath.Join(p.Data, "tor", "site")} {
		if e := os.MkdirAll(d, 0700); e != nil {
			return e
		}
		if e := privatePath(d, 0700); e != nil {
			return e
		}
	}
	return nil
}
func privatePath(p string, mode os.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	st, e := os.Stat(p)
	if e != nil {
		return e
	}
	if st.Mode().Perm() != mode {
		if e = os.Chmod(p, mode); e != nil && (st.Mode().Perm()&0077 != 0 || !errors.Is(e, fs.ErrPermission)) {
			return e
		}
	}
	if st.IsDir() {
		f, e := os.CreateTemp(p, ".probe-")
		if e != nil {
			return fmt.Errorf("%s is not writable by server: %w", p, e)
		}
		_ = f.Close()
		return os.Remove(f.Name())
	}
	f, e := os.OpenFile(p, os.O_RDWR, 0)
	if e != nil {
		return fmt.Errorf("%s is not usable by server: %w", p, e)
	}
	return f.Close()
}

// Backend binds a dedicated loopback port for Tor's PROXY-protocol listener.
type Backend struct {
	Listener net.Listener
	Port     int
}

func ListenBackend() (*Backend, error) {
	for i := 0; i < 100; i++ {
		n, e := rand.Int(rand.Reader, big.NewInt(1000))
		if e != nil {
			return nil, e
		}
		port := 64000 + int(n.Int64())
		l, e := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if e == nil {
			return &Backend{Listener: l, Port: port}, nil
		}
	}
	return nil, errors.New("no available Tor backend port in 64000-64999")
}

// RenderTorrc emits the hardened, application-scoped Tor configuration.
func RenderTorrc(c Config, dataDir, siteDir string, backendPort int, pid int) string {
	socks := "SocksPort 0"
	if c.UseNetwork || c.AllowUserPreference {
		socks = "SocksPort 127.0.0.1:auto\nSocksPolicy accept 127.0.0.1"
	}
	safe := "1"
	if !c.SafeLogging {
		safe = "0"
	}
	closeCircuit := "0"
	if c.CloseCircuitOnStreamLimit {
		closeCircuit = "1"
	}
	accounting := ""
	if c.MaxMonthlyBandwidth != "" && c.MaxMonthlyBandwidth != "unlimited" {
		accounting = fmt.Sprintf("AccountingStart month 1 00:00\nAccountingMax %s", c.MaxMonthlyBandwidth)
	}
	return fmt.Sprintf("DataDirectory %s\nPidFile %s\nControlPort 127.0.0.1:auto\nControlPortWriteToFile %s\nCookieAuthentication 1\nDisableNetwork 1\n__OwningControllerProcess %d\n%s\nSafeLogging %s\nMaxCircuitDirtiness 600\nMaxClientCircuitsPending %d\nLearnCircuitBuildTimeout 0\nCircuitBuildTimeout %d\nBandwidthRate %s\nBandwidthBurst %s\n%s\nExitRelay 0\nExitPolicy reject *:*\nORPort 0\nPublishServerDescriptor 0\nDirPort 0\nVanguardsLiteEnabled 1\nHiddenServiceSingleHopMode 0\nFetchDirInfoEarly 1\nFetchDirInfoExtraEarly 1\nDisableDebuggerAttachment 1\nHiddenServiceDir %s\nHiddenServiceVersion 3\nHiddenServiceNumIntroductionPoints %d\nHiddenServiceMaxStreams %d\nHiddenServiceMaxStreamsCloseCircuit %s\nHiddenServicePort %d 127.0.0.1:%d\nHiddenServiceExportCircuitID haproxy\n", filepath.Join(dataDir, "tor"), filepath.Join(dataDir, "tor", "tor.pid"), filepath.Join(dataDir, "tor", "control_port"), pid, socks, safe, c.MaxCircuits, c.CircuitTimeout, c.BandwidthRate, c.BandwidthBurst, accounting, siteDir, c.NumIntroPoints, c.MaxStreamsPerCircuit, closeCircuit, c.VirtualPort, backendPort)
}

type Status struct {
	State          string `json:"state"`
	BinaryFound    bool   `json:"binary_found"`
	BinaryPath     string `json:"binary_path,omitempty"`
	BinaryVersion  string `json:"binary_version,omitempty"`
	OnionAddress   string `json:"onion_address,omitempty"`
	UptimeSeconds  int64  `json:"uptime_seconds,omitempty"`
	CircuitsActive int    `json:"circuits_active"`
	BackendPort    int    `json:"-"`
	Error          string `json:"-"`
}
type Service struct {
	Cmd          *exec.Cmd
	Control      *control.Conn
	Backend      *Backend
	Status       Status
	statusMu     sync.RWMutex
	Started      time.Time
	exited       <-chan struct{}
	eventCancel  context.CancelFunc
	socksAddress string
}

func (s *Service) Healthy() bool {
	return s != nil && s.Cmd != nil && s.Cmd.Process != nil && s.SnapshotStatus().State == "connected"
}
func (s *Service) Listener() net.Listener {
	if s == nil || s.Backend == nil {
		return nil
	}
	return s.Backend.Listener
}
func (s *Service) OnionAddress() string {
	if s == nil {
		return ""
	}
	return s.SnapshotStatus().OnionAddress
}
func (s *Service) SnapshotStatus() Status {
	if s == nil {
		return Status{}
	}
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	return s.Status
}
func (s *Service) GetHTTPClient(useTor bool) *http.Client {
	if !useTor || s == nil || s.socksAddress == "" {
		return &http.Client{Timeout: 30 * time.Second}
	}
	d, e := proxy.SOCKS5("tcp", s.socksAddress, nil, proxy.Direct)
	if e != nil {
		return &http.Client{Timeout: 30 * time.Second}
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return &http.Client{Timeout: 30 * time.Second}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialContext: cd.DialContext}}
}
func ShouldUseTor(serverSetting bool, userPreference *bool, allowUserPreference bool) bool {
	if !allowUserPreference || userPreference == nil {
		return serverSetting
	}
	return *userPreference
}
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	if s.eventCancel != nil {
		s.eventCancel()
	}
	if s.Control != nil {
		_ = s.Control.Signal("SHUTDOWN")
		_ = s.Control.Close()
		s.Control = nil
	}
	if s.Backend != nil && s.Backend.Listener != nil {
		_ = s.Backend.Listener.Close()
	}
	if s.Cmd != nil && s.Cmd.Process != nil {
		_ = killTor(s.Cmd, nil, s.exited)
	}
	return nil
}

// WaitControlPort tolerates missing and partial files while Tor atomically
// publishes its runtime-selected loopback control port.
func WaitControlPort(ctx context.Context, cmd *exec.Cmd, file string, timeout time.Duration) (string, error) {
	re := regexp.MustCompile(`^PORT=(127\.0\.0\.1:[0-9]{1,5})\n$`)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		if cmd != nil && cmd.ProcessState != nil {
			return "", fmt.Errorf("tor exited before opening control port: %s", cmd.ProcessState)
		}
		if b, e := os.ReadFile(file); e == nil {
			if m := re.FindSubmatch(b); m != nil {
				_, p, e := net.SplitHostPort(string(m[1]))
				if e == nil {
					n, _ := strconv.Atoi(p)
					if n > 0 && n <= 65535 {
						return string(m[1]), nil
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			return "", fmt.Errorf("control_port file not ready after %s", timeout)
		case <-tick.C:
		}
	}
}

// Start creates and bootstraps an app-owned Tor child. It deliberately does
// not create a Tor listener on the virtual hidden-service port.
func Start(ctx context.Context, c Config, p Paths) (*Service, error) {
	binary, err := ResolveBinary(c.Binary)
	if err != nil {
		return nil, err
	}
	if errs := Validate(c); len(errs) != 0 {
		return nil, fmt.Errorf("invalid Tor configuration: %s", errs[0].Field)
	}
	if err = EnsureDirs(p); err != nil {
		return nil, err
	}
	backend, err := ListenBackend()
	if err != nil {
		return nil, err
	}
	dataDir := filepath.Join(p.Data, "tor")
	siteDir := filepath.Join(dataDir, "site")
	configPath := filepath.Join(p.Config, "tor", "torrc")
	if err = writePrivate(configPath, []byte(RenderTorrc(c, p.Data, siteDir, backend.Port, os.Getpid())), 0600); err != nil {
		_ = backend.Listener.Close()
		return nil, err
	}
	controlFile := filepath.Join(dataDir, "control_port")
	service, err := startWithCookieRecovery(filepath.Join(dataDir, "control_auth_cookie"), func() (*Service, error) {
		return startTorChild(ctx, c, binary, configPath, controlFile, siteDir, backend)
	})
	if err != nil {
		_ = backend.Listener.Close()
		return nil, err
	}
	return service, nil
}

func startWithCookieRecovery(cookiePath string, attempt func() (*Service, error)) (*Service, error) {
	service, err := attempt()
	if err == nil || !strings.Contains(err.Error(), "authenticate tor control port") {
		return service, err
	}
	if removeErr := os.Remove(cookiePath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale Tor authentication cookie: %w", removeErr)
	}
	return attempt()
}

func startTorChild(ctx context.Context, c Config, binary, torrc, portFile, site string, backend *Backend) (*Service, error) {
	service, err := startTorChildOnce(ctx, c, binary, torrc, portFile, site, backend)
	if err == nil || !isDataDirectoryLockError(err) {
		return service, err
	}
	reaped, reapErr := reapStaleTor(filepath.Join(filepath.Dir(portFile), "tor.pid"), torrc)
	if reapErr != nil {
		return nil, fmt.Errorf("recover app-owned Tor data directory: %w", reapErr)
	}
	if !reaped {
		return nil, err
	}
	return startTorChildOnce(ctx, c, binary, torrc, portFile, site, backend)
}

func isDataDirectoryLockError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "could not bind") || strings.Contains(s, "already running") || strings.Contains(s, "data directory") && strings.Contains(s, "lock")
}

func startTorChildOnce(ctx context.Context, c Config, binary, torrc, portFile, site string, backend *Backend) (*Service, error) {
	if err := removeStaleControlPort(portFile); err != nil {
		return nil, fmt.Errorf("remove stale Tor control-port file: %w", err)
	}
	cmd := exec.Command(binary, "-f", torrc)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start tor: %w", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	service := &Service{Cmd: cmd, Backend: backend, Started: time.Now(), Status: Status{State: "starting", BinaryFound: true, BinaryPath: binary, BackendPort: backend.Port}, exited: exited}
	controlAddr, err := waitChildControl(ctx, cmd, exited, portFile, time.Duration(c.StartupTimeout)*time.Second)
	if err != nil {
		_ = killTor(cmd, nil, exited)
		return nil, fmt.Errorf("tor control port unavailable: %w; stderr: %s", err, strings.TrimSpace(stderr.String()))
	}
	conn, err := net.DialTimeout("tcp", controlAddr, 10*time.Second)
	if err != nil {
		_ = killTor(cmd, nil, exited)
		return nil, fmt.Errorf("dial tor control port: %w", err)
	}
	ctrl := control.NewConn(textproto.NewConn(conn))
	if err = ctrl.Authenticate(""); err != nil {
		_ = killTor(cmd, ctrl, exited)
		return nil, fmt.Errorf("authenticate tor control port: %w", err)
	}
	service.Control = ctrl
	events := make(chan control.Event, 64)
	if err = ctrl.AddEventListener(events, control.EventCodeStatusClient, control.EventCodeHSDesc); err != nil {
		_ = killTor(cmd, ctrl, exited)
		return nil, fmt.Errorf("subscribe to tor events: %w", err)
	}
	eventCtx, cancel := context.WithCancel(ctx)
	service.eventCancel = cancel
	go func() { _ = ctrl.HandleEvents(eventCtx) }()
	if err = ctrl.SetConf(control.KeyVals("DisableNetwork", "0")...); err != nil {
		_ = killTor(cmd, ctrl, exited)
		return nil, fmt.Errorf("enable Tor network: %w", err)
	}
	bootstrapDeadline := time.Now().Add(time.Duration(c.BootstrapTimeout) * time.Second)
	bootstrapped := getBootstrapComplete(ctrl)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for !bootstrapped {
		select {
		case <-ctx.Done():
			_ = killTor(cmd, ctrl, exited)
			return nil, ctx.Err()
		case <-exited:
			return nil, fmt.Errorf("tor exited during bootstrap: %v; stderr: %s", cmd.ProcessState, strings.TrimSpace(stderr.String()))
		case ev := <-events:
			if status, ok := ev.(*control.StatusEvent); ok && status.Type == control.EventCodeStatusClient {
				if status.Action == "BOOTSTRAP" && status.Arguments["PROGRESS"] == "100" {
					bootstrapped = true
				}
			}
		case <-ticker.C:
			if time.Now().After(bootstrapDeadline) {
				_ = killTor(cmd, ctrl, exited)
				return nil, fmt.Errorf("tor bootstrap timeout, hidden service unavailable")
			}
			bootstrapped = getBootstrapComplete(ctrl)
		}
	}
	remaining := time.Until(bootstrapDeadline)
	if remaining < 0 {
		remaining = 0
	}
	address, err := waitHostname(ctx, site, remaining)
	if err != nil {
		_ = killTor(cmd, ctrl, exited)
		return nil, err
	}
	uploadTimer := time.NewTimer(60 * time.Second)
	for {
		select {
		case ev := <-events:
			if hs, ok := ev.(*control.HSDescEvent); ok && hs.Action == "UPLOADED" {
				goto uploaded
			}
		case <-uploadTimer.C:
			log.Printf("WARN: Tor hidden-service descriptor upload not yet confirmed")
			goto uploaded
		case <-ctx.Done():
			uploadTimer.Stop()
			_ = killTor(cmd, ctrl, exited)
			return nil, ctx.Err()
		case <-exited:
			uploadTimer.Stop()
			return nil, fmt.Errorf("tor exited before hidden-service descriptor upload: %v", cmd.ProcessState)
		}
	}
uploaded:
	uploadTimer.Stop()
	go func() {
		for range events {
		}
	}()
	service.Status = Status{State: "connected", BinaryFound: true, BinaryPath: binary, OnionAddress: address, BackendPort: backend.Port}
	service.Status.UptimeSeconds = 0
	service.refreshControlStatus()
	if c.UseNetwork || c.AllowUserPreference {
		if vals, e := ctrl.GetInfo("net/listeners/socks"); e == nil {
			for _, v := range vals {
				candidate := strings.Trim(strings.TrimSpace(v.Val), "\"[]")
				if h, p, e := net.SplitHostPort(candidate); e == nil && h == "127.0.0.1" && p != "0" {
					service.socksAddress = candidate
					break
				}
			}
		}
	}
	return service, nil
}

func removeStaleControlPort(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Service) refreshControlStatus() {
	if s == nil || s.Control == nil {
		return
	}
	vals, e := s.Control.GetInfo("version", "circuit-status")
	if e != nil {
		return
	}
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	for _, v := range vals {
		switch v.Key {
		case "version":
			s.Status.BinaryVersion = v.Val
		case "circuit-status":
			s.Status.CircuitsActive = 0
			for _, line := range strings.Split(v.Val, "\n") {
				if strings.TrimSpace(line) != "" {
					s.Status.CircuitsActive++
				}
			}
		}
	}
}

func waitChildControl(ctx context.Context, cmd *exec.Cmd, exited <-chan struct{}, file string, timeout time.Duration) (string, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	re := regexp.MustCompile(`^PORT=(127\.0\.0\.1:[0-9]{1,5})\n$`)
	for {
		select {
		case <-exited:
			return "", fmt.Errorf("tor exited before control port: %v", cmd.ProcessState)
		default:
		}
		if b, e := os.ReadFile(file); e == nil {
			if m := re.FindSubmatch(b); m != nil {
				_, p, e := net.SplitHostPort(string(m[1]))
				if e == nil {
					n, _ := strconv.Atoi(p)
					if n > 0 && n <= 65535 {
						return string(m[1]), nil
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			return "", errors.New("control_port timeout")
		case <-tick.C:
		}
	}
}

func getBootstrapComplete(c *control.Conn) bool {
	values, err := c.GetInfo("status/bootstrap-phase")
	if err != nil {
		return false
	}
	for _, v := range values {
		if strings.Contains(v.Val, "PROGRESS=100") {
			return true
		}
	}
	return false
}

func waitHostname(ctx context.Context, dir string, timeout time.Duration) (string, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		if b, e := os.ReadFile(filepath.Join(dir, "hostname")); e == nil {
			a := strings.TrimSpace(string(b))
			if len(a) == 62 && strings.HasSuffix(a, ".onion") && regexp.MustCompile(`^[a-z2-7]{56}\.onion$`).MatchString(a) {
				return a, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", errors.New("tor bootstrap completed but hidden-service hostname was not ready")
		case <-tick.C:
		}
	}
}

func killTor(cmd *exec.Cmd, ctrl *control.Conn, exited <-chan struct{}) error {
	if ctrl != nil {
		_ = ctrl.Signal("SHUTDOWN")
		_ = ctrl.Close()
	}
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	select {
	case <-exited:
		return nil
	case <-time.After(10 * time.Second):
	}
	_ = cmd.Process.Signal(os.Interrupt)
	select {
	case <-exited:
		return nil
	case <-time.After(5 * time.Second):
	}
	_ = cmd.Process.Kill()
	<-exited
	return nil
}

func writePrivate(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(path, b, mode); err != nil {
		return err
	}
	return privatePath(path, mode)
}

// Manager owns the Tor service and serializes restarts.
type Manager struct {
	mu      sync.RWMutex
	ctx     context.Context
	paths   Paths
	config  Config
	service *Service
	status  Status
	vanity  *Vanity
}

func NewManager(ctx context.Context, c Config, p Paths) *Manager {
	return &Manager{ctx: ctx, config: c, paths: p, status: Status{State: "unavailable"}, vanity: NewVanity(p.Data)}
}
func (m *Manager) Start() error {
	m.mu.Lock()
	c := m.config
	if !c.Enabled {
		m.status = Status{State: "disabled"}
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	binary, e := ResolveBinary(c.Binary)
	m.mu.Lock()
	if e != nil {
		m.status = Status{State: "disabled", BinaryFound: false}
		m.mu.Unlock()
		return nil
	}
	c.Binary = binary
	m.config = c
	m.status = Status{State: "starting", BinaryFound: true, BinaryPath: binary}
	m.mu.Unlock()
	go func() { _ = m.restart() }()
	return nil
}
func (m *Manager) restart() error {
	m.mu.Lock()
	c := m.config
	p := m.paths
	if !c.Enabled {
		m.status = Status{State: "disabled"}
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	binary, e := ResolveBinary(c.Binary)
	if e != nil {
		m.mu.Lock()
		m.status = Status{State: "disabled", BinaryFound: false}
		m.mu.Unlock()
		return nil
	}
	c.Binary = binary
	m.mu.Lock()
	m.config = c
	m.status = Status{State: "starting", BinaryFound: true, BinaryPath: binary}
	m.mu.Unlock()
	s, e := Start(m.ctx, c, p)
	m.mu.Lock()
	defer m.mu.Unlock()
	if e != nil {
		m.status = Status{State: "unavailable", BinaryFound: true, BinaryPath: binary, Error: e.Error()}
		return e
	}
	m.service = s
	m.status = s.Status
	go m.monitor(s)
	return nil
}
func (m *Manager) monitor(s *Service) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.mu.RLock()
			current := m.service == s
			if current {
				s.refreshControlStatus()
			}
			m.mu.RUnlock()
			if !current {
				return
			}
			alive := s.Control != nil
			if alive {
				_, e := s.Control.GetInfo("version")
				alive = e == nil
			}
			if !alive {
				_ = s.Close()
				m.mu.Lock()
				if m.service == s {
					m.service = nil
					m.status = Status{State: "unavailable"}
				}
				m.mu.Unlock()
				_ = m.restart()
				return
			}
			m.mu.Lock()
			if m.service == s {
				m.status = s.Status
			}
			m.mu.Unlock()
		}
	}
}
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.status
	if m.service != nil {
		s = m.service.SnapshotStatus()
		s.UptimeSeconds = int64(time.Since(m.service.Started).Seconds())
	}
	return s
}
func (m *Manager) Listener() net.Listener {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.service == nil {
		return nil
	}
	return m.service.Listener()
}
func (m *Manager) OnionAddress() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.service == nil {
		return ""
	}
	return m.service.OnionAddress()
}
func (m *Manager) GetHTTPClient(useTor bool) *http.Client {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.service != nil {
		return m.service.GetHTTPClient(useTor)
	}
	return &http.Client{Timeout: 30 * time.Second}
}
func (m *Manager) Healthy() bool { return m.Status().State == "connected" }
func (m *Manager) Restart() error {
	m.mu.Lock()
	if m.service != nil {
		_ = m.service.Close()
		m.service = nil
	}
	m.mu.Unlock()
	return m.restart()
}
func (m *Manager) UpdateConfig(c Config) error {
	if v := Validate(c); len(v) > 0 {
		return fmt.Errorf("invalid Tor configuration: %s", v[0].Field)
	}
	m.mu.Lock()
	m.config = c
	if m.service != nil {
		_ = m.service.Close()
		m.service = nil
	}
	m.mu.Unlock()
	return m.restart()
}
func (m *Manager) Update(c Config) error { return m.UpdateConfig(c) }
func (m *Manager) RegenerateAddress() (string, error) {
	m.mu.Lock()
	if m.service != nil {
		_ = m.service.Close()
		m.service = nil
	}
	site := filepath.Join(m.paths.Data, "tor", "site")
	if e := os.RemoveAll(site); e != nil {
		m.mu.Unlock()
		return "", e
	}
	m.mu.Unlock()
	if e := m.restart(); e != nil {
		return "", e
	}
	return m.OnionAddress(), nil
}
func (m *Manager) Close() error {
	m.vanity.Cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.service != nil {
		e := m.service.Close()
		m.service = nil
		m.status = Status{State: "disabled"}
		return e
	}
	m.status = Status{State: "disabled"}
	return nil
}
