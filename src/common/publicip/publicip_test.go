package publicip

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"
)

func TestDiscoverFallsThroughServicesIndependentlyByFamily(t *testing.T) {
	endpoints := []string{"default", "fallback"}
	var calls []string
	lookup := func(_ context.Context, endpoint, family string) (netip.Addr, error) {
		calls = append(calls, family+":"+endpoint)
		if endpoint == "default" || family == "tcp6" {
			return netip.Addr{}, errors.New("lookup failed")
		}
		return netip.ParseAddr("8.8.8.8")
	}
	addresses, err := Discover(context.Background(), endpoints, nil, lookup)
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}
	wantCalls := []string{"tcp4:default", "tcp4:fallback", "tcp6:default", "tcp6:fallback"}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("lookup order = %v, want %v", calls, wantCalls)
	}
	if len(addresses) != 1 || addresses[0].String() != "8.8.8.8" {
		t.Fatalf("addresses = %v, want [8.8.8.8]", addresses)
	}
}

func TestDiscoverUsesOnlyPublicAddressForMatchingFamily(t *testing.T) {
	lookup := func(_ context.Context, endpoint, family string) (netip.Addr, error) {
		switch endpoint {
		case "private":
			return netip.ParseAddr("192.168.1.4")
		case "wrong-family":
			return netip.ParseAddr("2001:4860:4860::8888")
		default:
			if family == "tcp4" {
				return netip.ParseAddr("1.1.1.1")
			}
			return netip.ParseAddr("2001:4860:4860::8888")
		}
	}
	addresses, err := Discover(context.Background(), []string{"private", "wrong-family", "public"}, nil, lookup)
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}
	want := []string{"1.1.1.1", "2001:4860:4860::8888"}
	got := []string{addresses[0].String(), addresses[1].String()}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("addresses = %v, want %v", got, want)
	}
}

func TestDiscoverUsesLocalIPv6OnlyWhenExternalIPv6Fails(t *testing.T) {
	local := net.ParseIP("2001:4860:4860::8844")
	lookup := func(_ context.Context, _ string, family string) (netip.Addr, error) {
		if family == "tcp4" {
			return netip.Addr{}, errors.New("no IPv4")
		}
		return netip.Addr{}, errors.New("no IPv6")
	}
	interfaces := func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: local, Mask: net.CIDRMask(64, 128)}}, nil
	}
	addresses, err := Discover(context.Background(), []string{"service"}, interfaces, lookup)
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}
	if len(addresses) != 1 || addresses[0].String() != "2001:4860:4860::8844" {
		t.Fatalf("addresses = %v, want local public IPv6 fallback", addresses)
	}
}

func TestRequestAddressRejectsNonOKResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	if _, err := requestAddress(context.Background(), server.URL, "tcp4"); err == nil {
		t.Fatal("requestAddress() accepted a non-200 response")
	}
}
