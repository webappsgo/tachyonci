package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/ssl"
)

type handlerValue struct{ handler http.Handler }

// HandlerSwitch allows a listener to move from startup maintenance to the full
// application without releasing a privileged or prebound socket.
type HandlerSwitch struct{ current atomic.Pointer[handlerValue] }

func NewHandlerSwitch(initial http.Handler) *HandlerSwitch {
	switcher := &HandlerSwitch{}
	switcher.Replace(initial)
	return switcher
}

func (s *HandlerSwitch) Replace(handler http.Handler) {
	if handler == nil {
		panic("server: cannot install a nil HTTP handler")
	}
	s.current.Store(&handlerValue{handler: handler})
}

func (s *HandlerSwitch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.current.Load().handler.ServeHTTP(w, r)
}

// StartRuntimeHTTPServer serves a switchable handler on the prebound listener.
// The caller owns retries and eventually replaces the startup handler.
func StartRuntimeHTTPServer(cfg *config.Config, listener net.Listener, initial http.Handler) (*http.Server, *HandlerSwitch, <-chan error, error) {
	switcher := NewHandlerSwitch(initial)
	runtimeServer := &http.Server{
		Addr: fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port), Handler: switcher,
		ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
		TLSConfig: &tls.Config{MinVersion: config.TLSVersion(cfg.Server.TLSMinVersion)},
	}
	serveListener := listener
	if cfg.Server.TLSEnabled {
		fqdn := configuredTLSHost(cfg.Server.Domain)
		certificate, checked, err := ssl.Resolve(paths.ConfigDir(), fqdn, time.Now())
		if err != nil {
			certificate, err = ssl.LoadConfigured(cfg.Server.TLSCertPath, cfg.Server.TLSKeyPath, fqdn, time.Now())
		}
		if err != nil && cfg.Server.TLSLetsEncrypt.Enabled && strings.EqualFold(cfg.Server.TLSLetsEncrypt.Challenge, ssl.ChallengeDNS01) {
			settings := cfg.Server.TLSLetsEncrypt
			manager := settings.Manager
			var managerErr error
			if manager == nil {
				manager, managerErr = ssl.NewManager(ssl.ACMEConfig{
					ConfigDir: paths.ConfigDir(), Email: settings.Email, Domains: strings.Split(cfg.Server.Domain, ","),
					Challenge: settings.Challenge, DNSProvider: settings.DNSProvider, Credentials: settings.DNSCredentials,
				})
			}
			if managerErr != nil {
				return nil, nil, nil, fmt.Errorf("initialize Let's Encrypt certificate issuance: %w", managerErr)
			}
			issueCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			certificate, managerErr = manager.EnsureCertificate(issueCtx)
			cancel()
			if managerErr != nil {
				return nil, nil, nil, fmt.Errorf("request Let's Encrypt certificate: %w", managerErr)
			}
			err = nil
		}
		if err != nil {
			if len(checked) > 0 {
				return nil, nil, nil, fmt.Errorf("TLS is enabled but no valid certificate was found; paths checked: %s: %w", strings.Join(checked, ", "), err)
			}
			return nil, nil, nil, fmt.Errorf("TLS is enabled but no valid certificate is configured: %w", err)
		}
		tlsConfig := runtimeServer.TLSConfig.Clone()
		if cfg.Server.TLSLetsEncrypt.Challenges != nil {
			tlsConfig.NextProtos = append(tlsConfig.NextProtos, "h2", "http/1.1", "acme-tls/1")
		}
		tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cfg.Server.TLSLetsEncrypt.Challenges != nil {
				challengeCertificate, handled, challengeErr := cfg.Server.TLSLetsEncrypt.Challenges.TLSCertificate(hello)
				if handled {
					if challengeErr != nil {
						return nil, challengeErr
					}
					if challengeCertificate == nil {
						return nil, fmt.Errorf("TLS-ALPN challenge is not active for requested host")
					}
					return challengeCertificate, nil
				}
			}
			host := hello.ServerName
			if host == "" {
				host = fqdn
			}
			resolved, _, resolveErr := ssl.Resolve(paths.ConfigDir(), host, time.Now())
			if resolveErr == nil {
				return &resolved.Pair, nil
			}
			configured, configuredErr := ssl.LoadConfigured(cfg.Server.TLSCertPath, cfg.Server.TLSKeyPath, host, time.Now())
			if configuredErr == nil {
				return &configured.Pair, nil
			}
			return nil, fmt.Errorf("no valid TLS certificate for %q: %w", host, resolveErr)
		}
		if fqdn == "" {
			tlsConfig.Certificates = append(tlsConfig.Certificates, certificate.Pair)
		}
		serveListener = tls.NewListener(listener, tlsConfig)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- runtimeServer.Serve(serveListener) }()
	return runtimeServer, switcher, errCh, nil
}

// StartRuntimeHTTPServers serves startup maintenance on both configured listeners.
func StartRuntimeHTTPServers(cfg *config.Config, httpListener, httpsListener net.Listener, initial http.Handler) (*http.Server, *http.Server, *HandlerSwitch, <-chan error, error) {
	if httpsListener == nil {
		runtimeServer, switcher, errCh, err := StartRuntimeHTTPServer(cfg, httpListener, initial)
		return runtimeServer, nil, switcher, errCh, err
	}
	if httpListener == nil || !cfg.Server.TLSEnabled || cfg.Server.HTTPSPort == 0 {
		return nil, nil, nil, nil, fmt.Errorf("dual runtime listeners require HTTP and enabled HTTPS ports")
	}
	switcher := NewHandlerSwitch(initial)
	newRuntimeServer := func(port int) *http.Server {
		return &http.Server{
			Addr: fmt.Sprintf("%s:%d", cfg.Server.Host, port), Handler: switcher,
			ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 30 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
			TLSConfig: &tls.Config{MinVersion: config.TLSVersion(cfg.Server.TLSMinVersion)},
		}
	}
	httpServer := newRuntimeServer(cfg.Server.Port)
	httpsServer := newRuntimeServer(cfg.Server.HTTPSPort)
	tlsBuilder := &Server{config: cfg, server: httpsServer}
	tlsConfig, err := tlsBuilder.serverTLSConfig()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	httpsServer.TLSConfig = tlsConfig
	errCh := make(chan error, 2)
	go func() { errCh <- httpServer.Serve(httpListener) }()
	go func() { errCh <- httpsServer.Serve(tls.NewListener(httpsListener, tlsConfig)) }()
	return httpServer, httpsServer, switcher, errCh, nil
}

func configuredTLSHost(domain string) string {
	for _, candidate := range strings.Split(domain, ",") {
		if host := strings.TrimSpace(candidate); host != "" {
			return host
		}
	}
	return ""
}
