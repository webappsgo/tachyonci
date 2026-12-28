package tor

import (
	"context"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"filippo.io/edwards25519"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const secretHeader = "== ed25519v1-secret: type0 ==\x00\x00\x00"
const publicHeader = "== ed25519v1-public: type0 ==\x00\x00\x00"

var onionAddressPattern = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)

type Candidate struct {
	Address                  string
	Secret, Public, Hostname []byte
}

func onionFromPublic(pub []byte) string {
	v := byte(3)
	sum := sha3.Sum256(append(append([]byte(".onion checksum"), pub...), v))
	raw := append(append(append([]byte{}, pub...), sum[:2]...), v)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)) + ".onion"
}

func makeCandidate() (Candidate, error) {
	seed := make([]byte, 32)
	if _, e := rand.Read(seed); e != nil {
		return Candidate{}, e
	}
	expanded := sha512.Sum512(seed)
	scalarBytes := expanded[:32]
	scalarBytes[0] &= 248
	scalarBytes[31] &= 63
	scalarBytes[31] |= 64
	scalar, e := edwards25519.NewScalar().SetBytesWithClamping(expanded[:32])
	if e != nil {
		return Candidate{}, e
	}
	// ScalarBaseMult yields the public key corresponding to Tor's expanded scalar.
	public := edwards25519.NewIdentityPoint().ScalarBaseMult(scalar).Bytes()
	secret := append([]byte(secretHeader), scalarBytes...)
	secret = append(secret, expanded[32:]...)
	pubFile := append([]byte(publicHeader), public...)
	address := onionFromPublic(public)
	return Candidate{Address: address, Secret: secret, Public: pubFile, Hostname: []byte(address + "\n")}, nil
}

func validatePrefix(prefix string) error {
	if len(prefix) < 1 || len(prefix) > 6 || !regexp.MustCompile(`^[a-z2-7]+$`).MatchString(prefix) {
		return errors.New("prefix must be 1-6 lowercase base32 characters (a-z, 2-7)")
	}
	return nil
}
func validateCandidateFiles(secret, public, hostname []byte) (Candidate, error) {
	var c Candidate
	if len(secret) != len(secretHeader)+64 || string(secret[:len(secretHeader)]) != secretHeader {
		return c, errors.New("invalid tor secret key file")
	}
	expanded := secret[len(secretHeader):]
	scalar, e := edwards25519.NewScalar().SetBytesWithClamping(expanded[:32])
	if e != nil {
		return c, errors.New("invalid tor secret key material")
	}
	pub := edwards25519.NewIdentityPoint().ScalarBaseMult(scalar).Bytes()
	wantPub := append([]byte(publicHeader), pub...)
	addr := onionFromPublic(pub)
	if public != nil && string(public) != string(wantPub) {
		return c, errors.New("tor public key does not match secret key")
	}
	if hostname != nil && strings.TrimSpace(string(hostname)) != addr {
		return c, errors.New("tor hostname does not match key material")
	}
	c = Candidate{Address: addr, Secret: append([]byte(nil), secret...), Public: wantPub, Hostname: []byte(addr + "\n")}
	return c, nil
}

type VanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts,omitempty"`
	Rate           uint64   `json:"rate,omitempty"`
	ElapsedSeconds int64    `json:"elapsed_seconds,omitempty"`
	Candidates     []string `json:"candidates"`
}
type vanityRun struct {
	cancel   func()
	prefix   string
	workers  int
	started  time.Time
	attempts atomic.Uint64
	found    bool
}
type Vanity struct {
	mu        sync.Mutex
	root      string
	running   *vanityRun
	completed *vanityRun
}

func NewVanity(dataDir string) *Vanity { return &Vanity{root: filepath.Join(dataDir, "tor", "vanity")} }
func (v *Vanity) Start(prefix string, workers int) (VanityStatus, error) {
	if e := validatePrefix(prefix); e != nil {
		return v.Status(), e
	}
	if workers == 0 {
		workers = runtime.NumCPU() - 1
		if workers < 1 {
			workers = 1
		}
	}
	if workers < 1 || workers > runtime.NumCPU() {
		return v.Status(), fmt.Errorf("workers must be 1 through %d", runtime.NumCPU())
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.running != nil {
		return v.statusLocked(), fmt.Errorf("vanity search already running for prefix %q", v.running.prefix)
	}
	if e := os.MkdirAll(v.root, 0700); e != nil {
		return v.statusLocked(), e
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &vanityRun{cancel: cancel, prefix: prefix, workers: workers, started: time.Now()}
	v.running = r
	v.completed = nil
	for i := 0; i < workers; i++ {
		go v.worker(ctx, r)
	}
	return v.statusLocked(), nil
}

func (v *Vanity) worker(ctx context.Context, r *vanityRun) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		c, e := makeCandidate()
		if e != nil {
			continue
		}
		r.attempts.Add(1)
		if strings.HasPrefix(c.Address, r.prefix) {
			if e = v.store(c); e == nil {
				v.mu.Lock()
				if v.running == r {
					r.found = true
					r.cancel()
					v.completed = r
					v.running = nil
				}
				v.mu.Unlock()
			}
			return
		}
	}
}
func (v *Vanity) store(c Candidate) error {
	if e := os.MkdirAll(v.root, 0700); e != nil {
		return e
	}
	tmp, e := os.MkdirTemp(v.root, ".candidate-")
	if e != nil {
		return e
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	for n, b := range map[string][]byte{"hs_ed25519_secret_key": c.Secret, "hs_ed25519_public_key": c.Public, "hostname": c.Hostname} {
		if e = os.WriteFile(filepath.Join(tmp, n), b, 0600); e != nil {
			return e
		}
	}
	target := filepath.Join(v.root, c.Address)
	if e = os.Rename(tmp, target); e != nil {
		return e
	}
	return nil
}

func (v *Vanity) Status() VanityStatus { v.mu.Lock(); defer v.mu.Unlock(); return v.statusLocked() }
func (v *Vanity) statusLocked() VanityStatus {
	candidates := []string{}
	entries, _ := os.ReadDir(v.root)
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			candidates = append(candidates, e.Name())
		}
	}
	s := VanityStatus{State: "idle", Candidates: candidates}
	if r := v.running; r != nil {
		s.State = "running"
		s.Prefix = r.prefix
		s.Workers = r.workers
		s.Attempts = r.attempts.Load()
		s.ElapsedSeconds = int64(time.Since(r.started).Seconds())
		if s.ElapsedSeconds > 0 {
			s.Rate = s.Attempts / uint64(s.ElapsedSeconds)
		}
	} else if v.completed != nil {
		s.State = "found"
		s.Prefix = v.completed.prefix
		s.Workers = v.completed.workers
		s.Attempts = v.completed.attempts.Load()
	}
	return s
}
func (v *Vanity) Cancel() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.running != nil {
		v.running.cancel()
		v.running = nil
	}
}

// ImportFiles validates a Tor secret key alone or a matching complete key set.
func ImportFiles(files map[string][]byte) (Candidate, error) {
	secret, ok := files["hs_ed25519_secret_key"]
	if !ok {
		return Candidate{}, errors.New("missing hs_ed25519_secret_key")
	}
	return validateCandidateFiles(secret, files["hs_ed25519_public_key"], files["hostname"])
}

// ApplyCandidate atomically stages a validated candidate in the live hidden-service directory.
func ReadCandidate(dataDir, address string) (Candidate, error) {
	if !onionAddressPattern.MatchString(address) {
		return Candidate{}, errors.New("invalid onion address")
	}
	base := filepath.Join(dataDir, "tor", "vanity", address)
	secret, e := os.ReadFile(filepath.Join(base, "hs_ed25519_secret_key"))
	if e != nil {
		return Candidate{}, e
	}
	pub, e := os.ReadFile(filepath.Join(base, "hs_ed25519_public_key"))
	if e != nil {
		return Candidate{}, e
	}
	host, e := os.ReadFile(filepath.Join(base, "hostname"))
	if e != nil {
		return Candidate{}, e
	}
	return validateCandidateFiles(secret, pub, host)
}
func ApplyCandidate(dataDir, address string) (Candidate, error) {
	candidate, e := ReadCandidate(dataDir, address)
	if e != nil {
		return Candidate{}, e
	}
	base := filepath.Join(dataDir, "tor", "vanity", address)
	site := filepath.Join(dataDir, "tor", "site")
	if e = os.RemoveAll(site); e != nil {
		return Candidate{}, e
	}
	if e = os.Rename(base, site); e != nil {
		return Candidate{}, e
	}
	if e = privatePath(site, 0700); e != nil {
		return Candidate{}, e
	}
	for _, n := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		if e = privatePath(filepath.Join(site, n), 0600); e != nil {
			return Candidate{}, e
		}
	}
	return candidate, nil
}

func (m *Manager) Vanity() *Vanity { return m.vanity }
func (m *Manager) ApplyVanity(address string) (string, error) {
	if _, e := ReadCandidate(m.paths.Data, address); e != nil {
		return "", e
	}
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
	candidate, e := ApplyCandidate(m.paths.Data, address)
	if e != nil {
		return "", e
	}
	if e = m.restart(); e != nil {
		return "", e
	}
	published := m.OnionAddress()
	if published != candidate.Address {
		return "", fmt.Errorf("tor published hostname %s does not match candidate %s", published, candidate.Address)
	}
	_ = os.RemoveAll(filepath.Join(m.paths.Data, "tor", "vanity", address))
	return published, nil
}
func (m *Manager) ImportFiles(files map[string][]byte) (Candidate, error) {
	candidate, e := ImportFiles(files)
	if e != nil {
		return Candidate{}, e
	}
	v := NewVanity(m.paths.Data)
	if e = v.store(candidate); e != nil {
		return Candidate{}, e
	}
	return candidate, nil
}
func (m *Manager) ImportAndApply(files map[string][]byte) (string, error) {
	c, e := m.ImportFiles(files)
	if e != nil {
		return "", e
	}
	return m.ApplyVanity(c.Address)
}
