package notification

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type webhookLookup func(context.Context, string, string) ([]netip.Addr, error)
type webhookDial func(context.Context, string, string) (net.Conn, error)

var webhookBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func webhookHTTPClient(rawURL string, timeout time.Duration, testClient *http.Client) (*http.Client, error) {
	target, err := validateWebhookURL(rawURL)
	if err != nil {
		return nil, err
	}
	if testClient != nil {
		return testClient, nil
	}
	return newPublicWebhookHTTPClient(target, timeout, nil, nil), nil
}

func webhookRequestError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return errors.New("failed to send webhook request")
}

func validateWebhookURL(rawURL string) (*url.URL, error) {
	target, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || target == nil || target.Opaque != "" || !strings.EqualFold(target.Scheme, "https") || target.Hostname() == "" || target.User != nil || target.Fragment != "" {
		return nil, errors.New("webhook URL must use HTTPS with a public host and no credentials or fragment")
	}
	if port := target.Port(); port != "" && port != "443" {
		return nil, errors.New("webhook URL must use HTTPS port 443")
	}
	host := strings.TrimSuffix(strings.ToLower(target.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return nil, errors.New("webhook URL host must be public")
	}
	if address, parseErr := netip.ParseAddr(host); parseErr == nil && !publicWebhookAddress(address) {
		return nil, errors.New("webhook URL host must be public")
	}
	return target, nil
}

// publicWebhookAddress accepts routable unicast addresses and rejects special-use ranges.
func publicWebhookAddress(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() || address.IsMulticast() {
		return false
	}
	for _, prefix := range webhookBlockedPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

// newPublicWebhookHTTPClient pins each connection to freshly validated DNS results.
func newPublicWebhookHTTPClient(target *url.URL, timeout time.Duration, lookup webhookLookup, dial webhookDial) *http.Client {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			addresses, err := resolvePublicWebhookAddresses(ctx, host, lookup)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, resolved := range addresses {
				connection, dialErr := dial(ctx, network, net.JoinHostPort(resolved.String(), port))
				if dialErr == nil {
					return connection, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many webhook redirects")
			}
			if len(via) == 0 {
				return errors.New("webhook redirect has no originating request")
			}
			redirect, err := validateWebhookURL(request.URL.String())
			if err != nil {
				return err
			}
			if !sameWebhookOrigin(via[0].URL, redirect) {
				return errors.New("webhook redirects must keep the same HTTPS origin")
			}
			return nil
		},
	}
}

func resolvePublicWebhookAddresses(ctx context.Context, host string, lookup webhookLookup) ([]netip.Addr, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		if !publicWebhookAddress(address) {
			return nil, errors.New("webhook URL host must be public")
		}
		return []netip.Addr{address}, nil
	}
	addresses, err := lookup(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, fmt.Errorf("webhook host resolution failed")
	}
	for _, address := range addresses {
		if !publicWebhookAddress(address) {
			return nil, errors.New("webhook host resolves to a non-public address")
		}
	}
	return addresses, nil
}

func sameWebhookOrigin(left, right *url.URL) bool {
	return strings.EqualFold(left.Scheme, "https") && strings.EqualFold(right.Scheme, "https") &&
		strings.EqualFold(strings.TrimSuffix(left.Hostname(), "."), strings.TrimSuffix(right.Hostname(), ".")) &&
		webhookPort(left) == webhookPort(right)
}

func webhookPort(target *url.URL) string {
	if target.Port() == "" {
		return "443"
	}
	return target.Port()
}
