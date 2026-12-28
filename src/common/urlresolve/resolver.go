package urlresolve

import (
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

func ResolveHostname(domainEnv, systemHostname, hostnameEnv string, development bool, addresses []netip.Addr) (string, bool) {
	invalidEnvironment := false
	selectedDomain := ""
	for _, candidate := range strings.Split(domainEnv, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		candidate, _, valid := NormalizeDomainEntry(candidate)
		if !valid {
			invalidEnvironment = true
			continue
		}
		if normalized, ok := NormalizeHostname(candidate, development); ok {
			if selectedDomain == "" {
				selectedDomain = normalized
			}
		} else {
			invalidEnvironment = true
		}
	}
	normalizedHostname, validHostname := NormalizeHostname(hostnameEnv, development)
	if strings.TrimSpace(hostnameEnv) != "" && !validHostname {
		invalidEnvironment = true
	}
	if selectedDomain != "" {
		return selectedDomain, invalidEnvironment
	}
	if normalized, ok := NormalizeHostname(systemHostname, development); ok {
		return normalized, invalidEnvironment
	}
	if validHostname {
		return normalizedHostname, invalidEnvironment
	}
	for _, family := range []bool{false, true} {
		var candidates []netip.Addr
		for _, address := range addresses {
			if IsPublicAddress(address) && address.Is4() == family {
				candidates = append(candidates, address)
			}
		}
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].Less(candidates[j]) })
		if len(candidates) > 0 {
			return candidates[0].String(), invalidEnvironment
		}
	}
	return "", invalidEnvironment
}

func NormalizeDomainEntry(entry string) (string, bool, bool) {
	original := strings.TrimSpace(entry)
	if original == "" {
		return "", false, false
	}
	host := original
	lower := strings.ToLower(original)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		parsed, err := url.Parse(original)
		if err != nil || parsed.User != nil || parsed.Hostname() == "" {
			return "", false, false
		}
		if port := parsed.Port(); port != "" && !validDomainPort(port) {
			return "", false, false
		}
		host = parsed.Hostname()
	} else {
		if strings.Contains(original, "://") || strings.Contains(original, "@") {
			return "", false, false
		}
		if index := strings.IndexAny(host, "/?#"); index >= 0 {
			host = host[:index]
		}
		if parsedHost, port, err := net.SplitHostPort(host); err == nil {
			if !validDomainPort(port) {
				return "", false, false
			}
			host = parsedHost
		} else if index := strings.LastIndexByte(host, ':'); index >= 0 {
			if index == len(host)-1 {
				return "", false, false
			}
			for _, char := range host[index+1:] {
				if char < '0' || char > '9' {
					return "", false, false
				}
			}
			host = host[:index]
		}
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", false, false
	}
	return host, host != original, true
}

func validDomainPort(value string) bool {
	port, err := strconv.Atoi(value)
	return err == nil && port > 0 && port <= 65535
}

func NormalizeHostname(host string, development bool) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || strings.ContainsAny(host, "/\\:@[]\r\n\t ") || net.ParseIP(host) != nil {
		return "", false
	}
	lower, err := idna.Lookup.ToASCII(host)
	if err != nil || len(lower) > 253 || strings.HasSuffix(lower, ".onion") || strings.HasSuffix(lower, ".i2p") || strings.HasSuffix(lower, ".exit") {
		return "", false
	}
	for _, label := range strings.Split(lower, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", false
			}
		}
	}
	if development {
		if lower == "localhost" || lower == "tachyonci" {
			return lower, true
		}
		_, err := publicsuffix.EffectiveTLDPlusOne(lower)
		return lower, err == nil
	}
	_, icann := publicsuffix.PublicSuffix(lower)
	return lower, icann
}

func IsPublicAddress(address netip.Addr) bool {
	return address.IsValid() && address.IsGlobalUnicast() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast() && !address.IsLinkLocalMulticast() && !address.IsMulticast() && !address.IsUnspecified()
}

func AbsoluteURL(protocol, hostname string, port int, baseURL string) string {
	if hostname == "" || port <= 0 {
		return ""
	}
	authority := net.JoinHostPort(hostname, strconv.Itoa(port))
	if (protocol == "http" && port == 80) || (protocol == "https" && port == 443) {
		authority = hostname
		if address := net.ParseIP(hostname); address != nil && address.To4() == nil {
			authority = "[" + hostname + "]"
		}
	}
	return protocol + "://" + authority + strings.TrimRight(baseURL, "/")
}
