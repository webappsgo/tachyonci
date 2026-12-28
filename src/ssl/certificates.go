// Package ssl resolves and validates server certificates.
package ssl

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Source describes who owns renewal of a certificate.
type Source string

const (
	SourceSystem      Source = "system"
	SourceLetsEncrypt Source = "letsencrypt"
	SourceLocal       Source = "local"
)

// Certificate is a validated key pair and its lifecycle owner.
type Certificate struct {
	Pair   tls.Certificate
	Cert   string
	Key    string
	Source Source
}

// Candidate is one certificate location in the documented lookup order.
type Candidate struct {
	Cert   string
	Key    string
	Source Source
}

// Candidates returns the certificate paths in the order specified by PART 15.
func Candidates(configDir, fqdn string) []Candidate {
	if strings.TrimSpace(fqdn) == "" {
		return nil
	}
	return []Candidate{
		{Cert: filepath.Join("/etc/letsencrypt/live/domain", "fullchain.pem"), Key: filepath.Join("/etc/letsencrypt/live/domain", "privkey.pem"), Source: SourceSystem},
		{Cert: filepath.Join("/etc/letsencrypt/live", fqdn, "fullchain.pem"), Key: filepath.Join("/etc/letsencrypt/live", fqdn, "privkey.pem"), Source: SourceSystem},
		{Cert: filepath.Join(configDir, "ssl", "letsencrypt", fqdn, "fullchain.pem"), Key: filepath.Join(configDir, "ssl", "letsencrypt", fqdn, "privkey.pem"), Source: SourceLetsEncrypt},
		{Cert: filepath.Join(configDir, "ssl", "local", fqdn, "cert.pem"), Key: filepath.Join(configDir, "ssl", "local", fqdn, "key.pem"), Source: SourceLocal},
	}
}

// Resolve finds the first readable, unexpired certificate valid for fqdn.
// Invalid candidates are skipped so a later configured source can be used.
func Resolve(configDir, fqdn string, now time.Time) (Certificate, []string, error) {
	checked := Candidates(configDir, fqdn)
	if len(checked) == 0 {
		return Certificate{}, nil, errors.New("server FQDN is empty; cannot select a TLS certificate")
	}
	paths := make([]string, 0, len(checked)*2)
	var reasons []string
	for _, candidate := range checked {
		paths = append(paths, candidate.Cert, candidate.Key)
		pair, err := tls.LoadX509KeyPair(candidate.Cert, candidate.Key)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				reasons = append(reasons, fmt.Sprintf("%s: %v", candidate.Cert, err))
			}
			continue
		}
		if len(pair.Certificate) == 0 {
			reasons = append(reasons, fmt.Sprintf("%s: certificate chain is empty", candidate.Cert))
			continue
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("%s: certificate is invalid", candidate.Cert))
			continue
		}
		if err = leaf.VerifyHostname(fqdn); err != nil {
			reasons = append(reasons, fmt.Sprintf("%s: certificate does not match configured host", candidate.Cert))
			continue
		}
		if !now.Before(leaf.NotAfter) {
			reasons = append(reasons, fmt.Sprintf("%s: certificate is expired", candidate.Cert))
			continue
		}
		pair.Leaf = leaf
		return Certificate{Pair: pair, Cert: candidate.Cert, Key: candidate.Key, Source: candidate.Source}, paths, nil
	}
	message := "no usable TLS certificate found; paths checked: " + strings.Join(paths, ", ")
	if len(reasons) > 0 {
		message += " (" + strings.Join(reasons, "; ") + ")"
	}
	return Certificate{}, paths, errors.New(message)
}

// LoadConfigured validates an explicitly configured certificate and key pair.
func LoadConfigured(certPath, keyPath, fqdn string, now time.Time) (Certificate, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return Certificate{}, fmt.Errorf("load configured TLS certificate: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return Certificate{}, errors.New("configured TLS certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return Certificate{}, errors.New("configured TLS certificate is invalid")
	}
	if fqdn != "" {
		if err := leaf.VerifyHostname(fqdn); err != nil {
			return Certificate{}, errors.New("configured TLS certificate does not match configured host")
		}
	}
	if !now.Before(leaf.NotAfter) {
		return Certificate{}, errors.New("configured TLS certificate is expired")
	}
	pair.Leaf = leaf
	return Certificate{Pair: pair, Cert: certPath, Key: keyPath, Source: SourceLocal}, nil
}
