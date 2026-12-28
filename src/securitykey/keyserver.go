package securitykey

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const keyserverStateName = "keyservers.state"

type keyserverRecord struct {
	Fingerprint string    `json:"fingerprint"`
	Host        string    `json:"host"`
	Status      string    `json:"status"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt,omitempty"`
	PublishedAt time.Time `json:"published_at,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
}

type keyserverState struct {
	Records []keyserverRecord `json:"records"`
}

func (m *Manager) PublishConfigured(ctx context.Context, hosts []string) error {
	return m.publish(ctx, hosts, false, time.Now().UTC())
}

func (m *Manager) RetryKeyservers(ctx context.Context, hosts []string, now time.Time) error {
	return m.publish(ctx, hosts, true, now.UTC())
}

// ExportKeyserverState returns the durable submission history for backup.
func (m *Manager) ExportKeyserverState() ([]byte, error) {
	state, err := m.readKeyserverState()
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(state, "", "  ")
}

// ImportKeyserverState validates and atomically restores durable submission history.
func (m *Manager) ImportKeyserverState(data []byte) error {
	state, err := decodeAndValidateKeyserverState(data)
	if err != nil {
		return err
	}
	return m.writeKeyserverState(state)
}

// ValidateKeyserverState checks the complete state document without writing it.
func (m *Manager) ValidateKeyserverState(data []byte) error {
	_, err := decodeAndValidateKeyserverState(data)
	return err
}

func decodeAndValidateKeyserverState(data []byte) (keyserverState, error) {
	if len(data) > 1<<20 {
		return keyserverState{}, errors.New("keyserver state exceeds the maximum size")
	}
	var state keyserverState
	if err := json.Unmarshal(data, &state); err != nil {
		return keyserverState{}, fmt.Errorf("decode keyserver state: %w", err)
	}
	if len(state.Records) > 4096 {
		return keyserverState{}, errors.New("keyserver state contains too many records")
	}
	seen := make(map[string]struct{}, len(state.Records))
	for i := range state.Records {
		record := &state.Records[i]
		host, err := normalizeKeyserverHost(record.Host)
		if err != nil || host != record.Host || len(record.Fingerprint) != 40 {
			return keyserverState{}, errors.New("keyserver state contains an invalid record")
		}
		if _, err := hex.DecodeString(record.Fingerprint); err != nil {
			return keyserverState{}, errors.New("keyserver state contains an invalid fingerprint")
		}
		if record.Status != "pending" && record.Status != "published" && record.Status != "failed" && record.Status != "final" {
			return keyserverState{}, errors.New("keyserver state contains an invalid status")
		}
		if record.Attempts < 0 || record.Attempts > 8 || (record.Status == "pending" && record.NextAttempt.IsZero()) {
			return keyserverState{}, errors.New("keyserver state contains invalid retry metadata")
		}
		key := record.Fingerprint + "\x00" + record.Host
		if _, exists := seen[key]; exists {
			return keyserverState{}, errors.New("keyserver state contains duplicate records")
		}
		seen[key] = struct{}{}
	}
	return state, nil
}

func (m *Manager) publish(ctx context.Context, hosts []string, dueOnly bool, now time.Time) error {
	publicKey, err := m.PublicKey()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	fingerprint, err := m.Fingerprint()
	if err != nil {
		return err
	}
	state, err := m.readKeyserverState()
	if err != nil {
		return err
	}
	var failures []error
	for _, rawHost := range hosts {
		host, err := normalizeKeyserverHost(rawHost)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		index := keyserverRecordIndex(state.Records, fingerprint, host)
		if index >= 0 {
			record := state.Records[index]
			if (record.Status != "pending" && record.Status != "failed") || (dueOnly && (record.Status != "pending" || record.NextAttempt.After(now))) || record.Attempts >= 8 {
				continue
			}
		} else {
			if dueOnly {
				continue
			}
			state.Records = append(state.Records, keyserverRecord{Fingerprint: fingerprint, Host: host, Status: "pending"})
			index = len(state.Records) - 1
		}
		record := &state.Records[index]
		if _, err := validateKeyserverHost(ctx, host); err != nil {
			record.Attempts++
			record.LastError = safeKeyserverError(err)
			if record.Attempts >= 8 {
				record.Status, record.NextAttempt = "failed", time.Time{}
			} else {
				record.Status = "pending"
				record.NextAttempt = now.Add(keyserverRetryDelay(record.Attempts))
			}
			if err := m.writeKeyserverState(state); err != nil {
				return errors.Join(append(failures, err)...)
			}
			failures = append(failures, fmt.Errorf("validate keyserver %s: %w", host, err))
			continue
		}
		publishErr := submitKeyserver(ctx, host, publicKey, fingerprint)
		if publishErr == nil {
			record.Status, record.PublishedAt, record.NextAttempt, record.LastError = "published", now, time.Time{}, ""
		} else {
			record.Attempts++
			record.LastError = safeKeyserverError(publishErr)
			var responseErr *keyserverResponseError
			if errors.As(publishErr, &responseErr) && responseErr.status >= 400 && responseErr.status < 500 && responseErr.status != http.StatusTooManyRequests {
				record.Status, record.NextAttempt = "final", time.Time{}
			} else if record.Attempts >= 8 {
				record.Status, record.NextAttempt = "failed", time.Time{}
			} else {
				record.Status = "pending"
				record.NextAttempt = now.Add(keyserverRetryDelay(record.Attempts))
			}
			failures = append(failures, fmt.Errorf("publish security key to %s: %w", host, publishErr))
		}
		if err := m.writeKeyserverState(state); err != nil {
			return errors.Join(append(failures, err)...)
		}
	}
	return errors.Join(failures...)
}

func keyserverRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := time.Minute << (attempt - 1)
	if delay > 6*time.Hour {
		return 6 * time.Hour
	}
	return delay
}

type keyserverResponseError struct{ status int }

func (e *keyserverResponseError) Error() string {
	return fmt.Sprintf("keyserver returned HTTP %d", e.status)
}

func submitKeyserver(ctx context.Context, host string, publicKey []byte, fingerprint string) (resultErr error) {
	var body io.Reader
	endpoint := "https://" + host + "/pks/add"
	contentType := "application/x-www-form-urlencoded"
	if host == "keys.openpgp.org" {
		endpoint = "https://keys.openpgp.org/vks/v1/upload"
		encoded, err := json.Marshal(map[string]string{"keytext": string(publicKey)})
		if err != nil {
			return err
		}
		body, contentType = bytes.NewReader(encoded), "application/json"
	} else {
		body = strings.NewReader("keytext=" + url.QueryEscape(string(publicKey)))
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("Accept", "application/json")
	client := keyserverHTTPClient(host)
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close keyserver response: %w", closeErr))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return &keyserverResponseError{status: response.StatusCode}
	}
	if host == "keys.openpgp.org" {
		var result struct {
			Fingerprint string `json:"key_fpr"`
			Status      string `json:"status"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&result); err != nil {
			return fmt.Errorf("decode keyserver response: %w", err)
		}
		if !strings.EqualFold(result.Fingerprint, fingerprint) || strings.TrimSpace(result.Status) == "" {
			return errors.New("keyserver response does not confirm the submitted fingerprint")
		}
	} else if _, err := io.Copy(io.Discard, io.LimitReader(response.Body, 16<<10)); err != nil {
		return err
	}
	return nil
}

func validateKeyserverHost(ctx context.Context, raw string) (string, error) {
	host, err := normalizeKeyserverHost(raw)
	if err != nil {
		return "", err
	}
	if _, err := resolvePublicKeyserverHost(ctx, host); err != nil {
		return "", errors.New("keyserver must resolve only to public addresses")
	}
	return host, nil
}

func normalizeKeyserverHost(raw string) (string, error) {
	host := strings.TrimSpace(strings.ToLower(raw))
	if host == "" || strings.ContainsAny(host, ":/@?#\\") || strings.Contains(host, "..") {
		return "", errors.New("keyserver must be a bare host name")
	}
	if net.ParseIP(host) != nil {
		return "", errors.New("keyserver must be a public host name")
	}
	return host, nil
}

func keyserverHTTPClient(expectedHost string) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || !strings.EqualFold(host, expectedHost) || port != "443" {
			return nil, errors.New("keyserver attempted an unexpected network destination")
		}
		addresses, err := resolvePublicKeyserverHost(ctx, expectedHost)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range addresses {
			connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return connection, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}}
	return &http.Client{Timeout: 15 * time.Second, Transport: transport, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) >= 3 || request.URL.Scheme != "https" || request.URL.User != nil || request.URL.Fragment != "" || !strings.EqualFold(request.URL.Hostname(), expectedHost) || request.URL.Port() != "" && request.URL.Port() != "443" {
			return errors.New("unsafe keyserver redirect")
		}
		if _, err := resolvePublicKeyserverHost(request.Context(), request.URL.Hostname()); err != nil {
			return err
		}
		return http.ErrUseLastResponse
	}}
}

func resolvePublicKeyserverHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(host); err == nil {
		if unsafeKeyserverAddress(literal) {
			return nil, errors.New("keyserver address is not public")
		}
		return []netip.Addr{literal}, nil
	}
	resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(resolved) == 0 {
		return nil, errors.New("keyserver host could not be resolved")
	}
	addresses := make([]netip.Addr, 0, len(resolved))
	for _, ip := range resolved {
		ip = ip.Unmap()
		if unsafeKeyserverAddress(ip) {
			return nil, errors.New("keyserver resolves to a non-public address")
		}
		addresses = append(addresses, ip)
	}
	return addresses, nil
}

func unsafeKeyserverAddress(ip netip.Addr) bool {
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() && (netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || ip == netip.MustParseAddr("168.63.129.16") || ip == netip.MustParseAddr("100.100.100.200")) {
		return true
	}
	return ip == netip.MustParseAddr("fd00:ec2::254")
}

func (m *Manager) readKeyserverState() (keyserverState, error) {
	data, err := os.ReadFile(filepath.Join(m.dir, keyserverStateName))
	if errors.Is(err, os.ErrNotExist) {
		return keyserverState{}, nil
	}
	if err != nil {
		return keyserverState{}, err
	}
	var state keyserverState
	if err := json.Unmarshal(data, &state); err != nil {
		return keyserverState{}, fmt.Errorf("decode keyserver state: %w", err)
	}
	return state, nil
}

func (m *Manager) writeKeyserverState(state keyserverState) error {
	if err := m.ensureDirectory(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(m.dir, keyserverStateName), append(data, '\n'), 0600)
}

func keyserverRecordIndex(records []keyserverRecord, fingerprint, host string) int {
	for index, record := range records {
		if record.Fingerprint == fingerprint && record.Host == host {
			return index
		}
	}
	return -1
}

func safeKeyserverError(err error) string {
	var responseErr *keyserverResponseError
	if errors.As(err, &responseErr) {
		return responseErr.Error()
	}
	return "network or response validation failure"
}
