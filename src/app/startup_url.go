package app

import (
	"net"
	"net/netip"

	"github.com/webappsgo/tachyonci/src/common/publicip"
	"github.com/webappsgo/tachyonci/src/common/urlresolve"
)

func resolveStartupHostname(domainEnv, systemHostname, hostnameEnv string, development bool, addresses []netip.Addr) (string, bool) {
	return urlresolve.ResolveHostname(domainEnv, systemHostname, hostnameEnv, development, addresses)
}

func validStartupHostname(host string, development bool) bool {
	_, valid := urlresolve.NormalizeHostname(host, development)
	return valid
}

func startupAbsoluteURL(protocol, hostname string, port int, baseURL string) string {
	return urlresolve.AbsoluteURL(protocol, hostname, port, baseURL)
}

func startupInterfaceAddresses() []netip.Addr {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var addresses []netip.Addr
	for _, item := range interfaces {
		values, err := item.Addrs()
		if err != nil {
			continue
		}
		for _, value := range values {
			prefix, err := netip.ParsePrefix(value.String())
			if err == nil {
				addresses = append(addresses, prefix.Addr().Unmap())
			}
		}
	}
	addresses = append(addresses, publicip.Current()...)
	return addresses
}
