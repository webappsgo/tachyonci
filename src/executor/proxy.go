package executor

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
)

const (
	buildProxyUpstreamEnv       = "TACHYONCI_BUILD_PROXY_UPSTREAM"
	buildProxyTokenEnv          = "TACHYONCI_BUILD_PROXY_TOKEN"
	legacyBuildProxyUpstreamEnv = "CASCI_BUILD_PROXY_UPSTREAM"
	legacyBuildProxyTokenEnv    = "CASCI_BUILD_PROXY_TOKEN"
	buildProxyListenAddr        = ":3128"
)

type upstreamBuildProxy struct {
	upstream *url.URL
	token    string
}

// RunBuildEgressProxy serves as the private per-build forward-proxy sidecar.
func RunBuildEgressProxy() error {
	upstreamAddress := os.Getenv(buildProxyUpstreamEnv)
	if upstreamAddress == "" {
		upstreamAddress = os.Getenv(legacyBuildProxyUpstreamEnv)
	}
	upstream, err := url.Parse(upstreamAddress)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" || upstream.User != nil || upstream.Fragment != "" || (upstream.Path != "" && upstream.Path != "/") || upstream.RawQuery != "" {
		return fmt.Errorf("invalid build proxy configuration")
	}
	token := os.Getenv(buildProxyTokenEnv)
	if token == "" {
		token = os.Getenv(legacyBuildProxyTokenEnv)
	}
	if strings.TrimSpace(token) == "" || strings.ContainsAny(token, "\r\n\x00") {
		return fmt.Errorf("invalid build proxy configuration")
	}
	server := &http.Server{
		Addr:              buildProxyListenAddr,
		Handler:           upstreamBuildProxy{upstream: upstream, token: token},
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("build proxy server failed")
	}
	return nil
}

func (p upstreamBuildProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	if !r.URL.IsAbs() || (r.URL.Scheme != "http" && r.URL.Scheme != "https") || r.URL.Host == "" {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_target_invalid"), http.StatusBadRequest)
		return
	}
	upstreamConn, err := dialUpstreamProxy(r.Context(), p.upstream)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_upstream_unavailable"), http.StatusBadGateway)
		return
	}
	defer func() { _ = upstreamConn.Close() }()

	request := r.Clone(r.Context())
	request.RequestURI = ""
	request.Header = r.Header.Clone()
	stripProxyHopHeaders(request.Header)
	request.Header.Set("Proxy-Authorization", "Bearer "+p.token)
	request.Close = true
	writer := bufio.NewWriter(upstreamConn)
	if err := request.WriteProxy(writer); err != nil {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_request_failed"), http.StatusBadGateway)
		return
	}
	if err := writer.Flush(); err != nil {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_request_failed"), http.StatusBadGateway)
		return
	}
	response, err := http.ReadResponse(bufio.NewReader(upstreamConn), request)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_response_failed"), http.StatusBadGateway)
		return
	}
	defer func() { _ = response.Body.Close() }()
	copyProxyResponseHeaders(w.Header(), response.Header)
	w.WriteHeader(response.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, response.Body)
	}
}

func (p upstreamBuildProxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	if _, _, err := net.SplitHostPort(r.Host); err != nil {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_connect_port_required"), http.StatusBadRequest)
		return
	}
	upstreamConn, err := dialUpstreamProxy(r.Context(), p.upstream)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_upstream_unavailable"), http.StatusBadGateway)
		return
	}
	defer func() { _ = upstreamConn.Close() }()

	request := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: r.Host}, Host: r.Host, Header: make(http.Header)}
	request.Header.Set("Host", r.Host)
	request.Header.Set("Proxy-Authorization", "Bearer "+p.token)
	request.Header.Set("Proxy-Connection", "Keep-Alive")
	if _, err := fmt.Fprintf(upstreamConn, "%s %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", http.MethodConnect, r.Host, r.Host, "Bearer "+p.token); err != nil {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_request_failed"), http.StatusBadGateway)
		return
	}
	reader := bufio.NewReader(upstreamConn)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_response_failed"), http.StatusBadGateway)
		return
	}
	if response.StatusCode != http.StatusOK {
		defer func() { _ = response.Body.Close() }()
		copyProxyResponseHeaders(w.Header(), response.Header)
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, i18n.T(i18n.LangFromRequest(r), "errors.proxy_connect_unavailable"), http.StatusInternalServerError)
		return
	}
	clientConn, clientRW, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = clientConn.Close() }()
	if _, err := clientRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := clientRW.Flush(); err != nil {
		return
	}
	copyTunnel(clientConn, clientRW.Reader, upstreamConn, reader)
}

func dialUpstreamProxy(ctx context.Context, upstream *url.URL) (net.Conn, error) {
	address := upstream.Host
	if _, _, err := net.SplitHostPort(address); err != nil {
		if upstream.Scheme == "https" {
			address = net.JoinHostPort(upstream.Hostname(), "443")
		} else {
			address = net.JoinHostPort(upstream.Hostname(), "80")
		}
	}
	connection, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	if upstream.Scheme != "https" {
		return connection, nil
	}
	tlsConnection := tls.Client(connection, &tls.Config{ServerName: upstream.Hostname(), MinVersion: tls.VersionTLS12})
	if err := tlsConnection.HandshakeContext(ctx); err != nil {
		_ = connection.Close()
		return nil, err
	}
	return tlsConnection, nil
}

func copyProxyResponseHeaders(destination, source http.Header) {
	filtered := source.Clone()
	stripProxyHopHeaders(filtered)
	filtered.Del("Proxy-Authenticate")
	filtered.Del("Proxy-Authorization")
	for name, values := range filtered {
		for _, value := range values {
			destination.Add(name, value)
		}
	}
}

func stripProxyHopHeaders(headers http.Header) {
	for _, connectionValue := range headers.Values("Connection") {
		for _, name := range strings.Split(connectionValue, ",") {
			headers.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		headers.Del(name)
	}
}

func copyTunnel(client net.Conn, clientReader io.Reader, upstream net.Conn, upstreamReader io.Reader) {
	finished := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		if connection, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = connection.CloseWrite()
		}
		finished <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstreamReader)
		if connection, ok := client.(interface{ CloseWrite() error }); ok {
			_ = connection.CloseWrite()
		}
		finished <- struct{}{}
	}()
	<-finished
	_ = client.Close()
	_ = upstream.Close()
	<-finished
}
