package publicip

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/common/urlresolve"
)

var services = []string{
	"http://ifcfg.us",
	"http://ifconfig.co",
	"http://ifconfig.me/ip",
	"http://api.ipify.org",
	"http://icanhazip.com",
	"http://checkip.amazonaws.com",
}

var cached struct {
	sync.RWMutex
	addresses []netip.Addr
	checkedAt time.Time
}

// Current returns the most recently discovered public addresses.
func Current() []netip.Addr {
	cached.RLock()
	defer cached.RUnlock()
	return append([]netip.Addr(nil), cached.addresses...)
}

// Snapshot returns the last successful discovery and its completion time.
func Snapshot() ([]netip.Addr, time.Time) {
	cached.RLock()
	defer cached.RUnlock()
	return append([]netip.Addr(nil), cached.addresses...), cached.checkedAt
}

// Refresh discovers one public address per family and replaces the cache.
func Refresh(ctx context.Context) error {
	addresses, err := Discover(ctx, services, net.InterfaceAddrs, requestAddress)
	if err != nil {
		return err
	}
	cached.Lock()
	cached.addresses = append([]netip.Addr(nil), addresses...)
	cached.checkedAt = time.Now().UTC().Truncate(time.Second)
	cached.Unlock()
	return nil
}

type interfaceAddressFunc func() ([]net.Addr, error)
type lookupFunc func(context.Context, string, string) (netip.Addr, error)

// Discover tries each service in order over IPv4 and IPv6 independently.
// Local global IPv6 is used only when no external IPv6 lookup succeeds.
func Discover(ctx context.Context, endpoints []string, interfaces interfaceAddressFunc, lookup lookupFunc) ([]netip.Addr, error) {
	var result []netip.Addr
	for _, family := range []string{"tcp4", "tcp6"} {
		for _, endpoint := range endpoints {
			address, err := lookup(ctx, endpoint, family)
			if err != nil || !urlresolve.IsPublicAddress(address) || (family == "tcp4") != address.Is4() {
				continue
			}
			result = append(result, address)
			break
		}
	}
	if !hasFamily(result, false) && interfaces != nil {
		values, err := interfaces()
		if err == nil {
			for _, value := range values {
				prefix, parseErr := netip.ParsePrefix(value.String())
				if parseErr != nil {
					continue
				}
				address := prefix.Addr().Unmap()
				if address.Is6() && address.IsGlobalUnicast() && !address.IsLinkLocalUnicast() && !address.IsPrivate() {
					result = append(result, address)
					break
				}
			}
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no public IP address could be discovered")
	}
	return result, nil
}

func hasFamily(addresses []netip.Addr, ipv4 bool) bool {
	for _, address := range addresses {
		if address.Is4() == ipv4 {
			return true
		}
	}
	return false
}

func requestAddress(ctx context.Context, endpoint, family string) (address netip.Addr, resultErr error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, family, address)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() {
		if err := response.Body.Close(); err != nil && resultErr == nil {
			resultErr = err
		}
	}()
	if response.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("IP lookup returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 129))
	if err != nil {
		return netip.Addr{}, err
	}
	if len(body) > 128 {
		return netip.Addr{}, fmt.Errorf("IP lookup response is too large")
	}
	value := strings.TrimSpace(string(body))
	parsedAddress, err := netip.ParseAddr(value)
	if err != nil || value == "" {
		return netip.Addr{}, fmt.Errorf("IP lookup returned a non-address response")
	}
	return parsedAddress.Unmap(), nil
}
