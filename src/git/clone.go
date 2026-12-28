package git

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	goGit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	transportclient "github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

var cloneProtocolMu sync.Mutex

// ErrCloneResponseLimit marks repository data that exceeds the configured download cap.
var ErrCloneResponseLimit = errors.New("repository clone exceeded its configured response limit")

const defaultCloneResponseLimit int64 = 4 << 30

// ClonePublicHTTPS clones a public HTTPS repository while refusing local,
// private, link-local, and nonstandard-port destinations on every connection.
func ClonePublicHTTPS(ctx context.Context, workspacePath string, options CloneOptions) (*goGit.Repository, error) {
	if err := ValidatePublicHTTPSURL(options.URL); err != nil {
		return nil, err
	}
	endpoint, _ := url.Parse(strings.TrimSpace(options.URL))
	if endpoint == nil {
		return nil, fmt.Errorf("repository discovery requires an HTTPS URL without embedded credentials")
	}

	cloneProtocolMu.Lock()
	defer cloneProtocolMu.Unlock()
	previous := transportclient.Protocols["https"]
	maxBytes := options.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultCloneResponseLimit
	}
	dialContext := dialPublicHTTPS
	var proxy *url.URL
	if options.ProxyURL != "" {
		parsedProxy, proxyErr := url.Parse(options.ProxyURL)
		if proxyErr != nil || (parsedProxy.Scheme != "http" && parsedProxy.Scheme != "https") || parsedProxy.Host == "" || parsedProxy.User != nil || parsedProxy.Fragment != "" || parsedProxy.RawQuery != "" || (parsedProxy.Path != "" && parsedProxy.Path != "/") {
			return nil, fmt.Errorf("repository checkout proxy URL is invalid")
		}
		proxy = parsedProxy
		dialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != parsedProxy.Host {
				return nil, fmt.Errorf("repository checkout attempted a connection outside its configured proxy")
			}
			return (&net.Dialer{}).DialContext(ctx, network, parsedProxy.Host)
		}
	}
	transport := &http.Transport{DialContext: dialContext}
	if proxy != nil {
		transport.Proxy = http.ProxyURL(proxy)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: &limitedResponseTransport{
			base:   transport,
			budget: &responseBudget{remaining: maxBytes},
		},
		CheckRedirect: func(request *http.Request, _ []*http.Request) error {
			return ValidatePublicHTTPSURL(request.URL.String())
		},
	}
	transportclient.InstallProtocol("https", githttp.NewClient(client))
	defer transportclient.InstallProtocol("https", previous)

	cloneOptions := &goGit.CloneOptions{URL: endpoint.String(), Depth: options.Depth}
	if cloneOptions.Depth <= 0 {
		cloneOptions.Depth = 1
	}
	if options.Branch != "" {
		cloneOptions.ReferenceName = plumbing.NewBranchReferenceName(options.Branch)
		cloneOptions.SingleBranch = true
	}
	repository, err := goGit.PlainCloneContext(ctx, workspacePath, false, cloneOptions)
	if err != nil {
		return nil, err
	}
	if options.CommitSHA != "" {
		worktree, err := repository.Worktree()
		if err != nil {
			return nil, fmt.Errorf("failed to get worktree: %w", err)
		}
		if err := worktree.Checkout(&goGit.CheckoutOptions{Hash: plumbing.NewHash(options.CommitSHA)}); err != nil {
			return nil, fmt.Errorf("failed to checkout requested commit: %w", err)
		}
	}
	return repository, nil
}

type limitedResponseTransport struct {
	base   http.RoundTripper
	budget *responseBudget
}

func (t *limitedResponseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	response.Body = &limitedResponseBody{ReadCloser: response.Body, budget: t.budget}
	return response, nil
}

type responseBudget struct {
	mu        sync.Mutex
	remaining int64
}

type limitedResponseBody struct {
	io.ReadCloser
	budget *responseBudget
}

func (b *limitedResponseBody) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	b.budget.mu.Lock()
	defer b.budget.mu.Unlock()
	if b.budget.remaining == 0 {
		var probe [1]byte
		n, err := b.ReadCloser.Read(probe[:])
		if n > 0 {
			return 0, ErrCloneResponseLimit
		}
		return 0, err
	}
	if int64(len(buffer)) > b.budget.remaining {
		buffer = buffer[:b.budget.remaining]
	}
	n, err := b.ReadCloser.Read(buffer)
	b.budget.remaining -= int64(n)
	return n, err
}

// ValidatePublicHTTPSURL validates the repository URL policy without resolving
// DNS. The clone dialer revalidates all resolved addresses at connection time.
func ValidatePublicHTTPSURL(value string) error {
	endpoint, err := url.Parse(strings.TrimSpace(value))
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Opaque != "" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return fmt.Errorf("repository URL must be public HTTPS without credentials, query, or fragment")
	}
	if port := endpoint.Port(); port != "" && port != "443" {
		return fmt.Errorf("repository URL must use HTTPS port 443")
	}
	host := strings.TrimSuffix(strings.ToLower(endpoint.Hostname()), ".")
	if ip := net.ParseIP(host); ip != nil {
		if !publicUnicast(ip) {
			return fmt.Errorf("repository URL must not target a private or special-use address")
		}
	} else if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("repository URL must not target a local hostname")
	}
	return nil
}

func safeRepositoryURL(value string) string {
	endpoint, err := url.Parse(value)
	if err != nil {
		return "[redacted]"
	}
	endpoint.User = nil
	endpoint.RawQuery = ""
	endpoint.Fragment = ""
	return endpoint.String()
}

func dialPublicHTTPS(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port != 443 {
		return nil, fmt.Errorf("repository discovery only allows HTTPS on port 443")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !publicUnicast(ip) {
			return nil, fmt.Errorf("repository discovery destination is not public")
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), portText))
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	var lastErr error
	for _, address := range addresses {
		ip := address.IP
		if !publicUnicast(ip) {
			lastErr = fmt.Errorf("repository discovery destination resolved to a nonpublic address")
			continue
		}
		connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), portText))
		if dialErr == nil {
			return connection, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("repository host has no public addresses")
	}
	return nil, lastErr
}

func publicUnicast(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	for _, value := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"168.63.129.16/32",
		"64:ff9b::/96", "100::/64", "2001::/23", "2001:2::/48", "2001:db8::/32", "2002::/16", "3fff::/20",
	} {
		prefix, err := netip.ParsePrefix(value)
		if err == nil && prefix.Contains(address) {
			return false
		}
	}
	return true
}
