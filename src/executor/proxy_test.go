package executor

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestUpstreamBuildProxyForwardsHTTPUsingConfiguredBearer(t *testing.T) {
	upstreamRequest := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamRequest <- r.RequestURI
		if got := r.Header.Get("Proxy-Authorization"); got != "Bearer operator-token" {
			t.Errorf("upstream Proxy-Authorization = %q", got)
		}
		if got := r.Header.Get("X-Build-Header"); got != "preserved" {
			t.Errorf("upstream request omitted application header: %q", got)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "proxied")
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := upstreamBuildProxy{upstream: upstreamURL, token: "operator-token"}
	request := httptest.NewRequest(http.MethodGet, "http://packages.example.test/archive", nil)
	request.Header.Set("Proxy-Authorization", "Bearer build-controlled-value")
	request.Header.Set("X-Build-Header", "preserved")
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || response.Body.String() != "proxied" {
		t.Fatalf("proxy response = %d %q", response.Code, response.Body.String())
	}
	if got := <-upstreamRequest; got != "http://packages.example.test/archive" {
		t.Fatalf("upstream request target = %q", got)
	}
}

func TestUpstreamBuildProxyTunnelsCONNECTThroughUpstream(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	upstreamRequests := make(chan *http.Request, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		request, readErr := http.ReadRequest(bufio.NewReader(connection))
		if readErr != nil {
			return
		}
		upstreamRequests <- request
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		buffer := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, buffer); readErr == nil {
			_, _ = connection.Write([]byte(strings.ToUpper(string(buffer))))
		}
	}()
	upstreamURL, err := url.Parse("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	proxyServer := httptest.NewServer(upstreamBuildProxy{upstream: upstreamURL, token: "operator-token"})
	defer proxyServer.Close()
	proxyAddress := strings.TrimPrefix(proxyServer.URL, "http://")
	clientConn, err := net.Dial("tcp", proxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = clientConn.Close() }()
	if _, err := fmt.Fprintf(clientConn, "CONNECT packages.example.test:443 HTTP/1.1\r\nHost: packages.example.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(clientConn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", response.StatusCode)
	}
	if _, err := io.WriteString(clientConn, "ping"); err != nil {
		t.Fatal(err)
	}
	result := make([]byte, 4)
	if _, err := io.ReadFull(reader, result); err != nil {
		t.Fatal(err)
	}
	if string(result) != "PING" {
		t.Fatalf("tunnel response = %q", result)
	}
	select {
	case request := <-upstreamRequests:
		if request.Method != http.MethodConnect || request.Host != "packages.example.test:443" || request.Header.Get("Proxy-Authorization") != "Bearer operator-token" {
			t.Fatalf("upstream CONNECT request = %#v", request)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream proxy did not receive CONNECT")
	}
}

func TestBuildProxyErrorsUseRequestLanguage(t *testing.T) {
	proxy := upstreamBuildProxy{upstream: &url.URL{Scheme: "http", Host: "proxy.example.test"}, token: "operator-token"}
	request := httptest.NewRequest(http.MethodGet, "/relative-path", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("proxy request status = %d", response.Code)
	}
	if got, want := strings.TrimSpace(response.Body.String()), "Une cible de proxy HTTP ou HTTPS absolue est requise."; got != want {
		t.Fatalf("localized proxy error = %q, want %q", got, want)
	}
}

func TestBuildProxyRejectsOriginFormRequests(t *testing.T) {
	proxy := upstreamBuildProxy{upstream: &url.URL{Scheme: "http", Host: "proxy.example.test"}, token: "operator-token"}
	request := httptest.NewRequest(http.MethodGet, "/relative-path", nil)
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("origin-form proxy request status = %d", response.Code)
	}
}
