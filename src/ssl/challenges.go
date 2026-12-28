package ssl

import (
	"context"
	"crypto/tls"
	"net/http"
	"strings"
	"sync"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/http01"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
)

// ChallengeResponders serves lego's HTTP-01 and TLS-ALPN-01 challenges through
// the application's existing listeners. It never creates a network listener.
type ChallengeResponders struct {
	httpMu sync.RWMutex
	http   map[string]string
	tlsMu  sync.RWMutex
	tls    map[string]string
}

// NewChallengeResponders creates empty challenge stores for one server.
func NewChallengeResponders() *ChallengeResponders {
	return &ChallengeResponders{http: make(map[string]string), tls: make(map[string]string)}
}

// HTTP01Provider returns the provider registered with lego.
func (c *ChallengeResponders) HTTP01Provider() challenge.Provider {
	return httpChallengeProvider{responders: c}
}

// TLSALPN01Provider returns the provider registered with lego.
func (c *ChallengeResponders) TLSALPN01Provider() challenge.Provider {
	return tlsALPNChallengeProvider{responders: c}
}

// HTTPHandler answers only exact HTTP-01 challenge requests from the server's
// normal HTTP listener.
func (c *ChallengeResponders) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, http01.PathPrefix) {
			http.NotFound(w, r)
			return
		}
		token := strings.TrimPrefix(r.URL.Path, http01.PathPrefix)
		if token == "" || strings.Contains(token, "/") {
			http.NotFound(w, r)
			return
		}
		c.httpMu.RLock()
		value, ok := c.http[token]
		c.httpMu.RUnlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(value))
	})
}

// TLSCertificate returns the active ACME TLS-ALPN challenge certificate when
// the ClientHello negotiates the reserved protocol.
func (c *ChallengeResponders) TLSCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, bool, error) {
	if hello == nil {
		return nil, false, nil
	}
	acmeProtocol := false
	for _, protocol := range hello.SupportedProtos {
		if protocol == tlsalpn01.ACMETLS1Protocol {
			acmeProtocol = true
			break
		}
	}
	if !acmeProtocol {
		return nil, false, nil
	}
	name := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
	c.tlsMu.RLock()
	keyAuth, ok := c.tls[name]
	c.tlsMu.RUnlock()
	if !ok {
		return nil, true, nil
	}
	certificate, err := tlsalpn01.ChallengeCert(name, keyAuth)
	return certificate, true, err
}

type httpChallengeProvider struct{ responders *ChallengeResponders }

func (p httpChallengeProvider) Present(_ context.Context, _ string, token, keyAuth string) error {
	p.responders.httpMu.Lock()
	p.responders.http[token] = keyAuth
	p.responders.httpMu.Unlock()
	return nil
}

func (p httpChallengeProvider) CleanUp(_ context.Context, _ string, token, _ string) error {
	p.responders.httpMu.Lock()
	delete(p.responders.http, token)
	p.responders.httpMu.Unlock()
	return nil
}

type tlsALPNChallengeProvider struct{ responders *ChallengeResponders }

func (p tlsALPNChallengeProvider) Present(_ context.Context, domain, _ string, keyAuth string) error {
	name := strings.TrimSuffix(strings.ToLower(domain), ".")
	p.responders.tlsMu.Lock()
	p.responders.tls[name] = keyAuth
	p.responders.tlsMu.Unlock()
	return nil
}

func (p tlsALPNChallengeProvider) CleanUp(_ context.Context, domain, _ string, _ string) error {
	name := strings.TrimSuffix(strings.ToLower(domain), ".")
	p.responders.tlsMu.Lock()
	delete(p.responders.tls, name)
	p.responders.tlsMu.Unlock()
	return nil
}
