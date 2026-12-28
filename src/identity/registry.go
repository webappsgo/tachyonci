package identity

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"
)

type ProviderRegistry struct {
	mu        sync.RWMutex
	providers map[ProviderType]map[string]Provider
}

func NewProviderRegistry(providers []Provider) (*ProviderRegistry, error) {
	registry := &ProviderRegistry{providers: make(map[ProviderType]map[string]Provider)}
	for _, provider := range providers {
		provider = normalizeProviderConfig(provider)
		if provider.SAML != nil && provider.Enabled {
			if err := LoadOperatorSAMLKeypair(provider.SAML); err != nil {
				disableSAMLProvider(&provider, err)
			} else if err := EnsureSAMLSPKeypair(provider.SAML); err != nil {
				disableSAMLProvider(&provider, err)
			}
		}
		if err := validateProviderConfig(provider); err != nil {
			if provider.Type == ProviderSAML && provider.Enabled {
				disableSAMLProvider(&provider, err)
			} else if provider.Type != ProviderSAML || provider.DisabledReason == "" {
				return nil, err
			}
		}
		if registry.providers[provider.Type] == nil {
			registry.providers[provider.Type] = make(map[string]Provider)
		}
		if _, exists := registry.providers[provider.Type][provider.Name]; exists {
			return nil, fmt.Errorf("%w: duplicate provider %q", ErrInvalidProvider, provider.Name)
		}
		registry.providers[provider.Type][provider.Name] = cloneProvider(provider)
	}
	return registry, nil
}

func (r *ProviderRegistry) Create(provider Provider) error {
	provider = normalizeProviderConfig(provider)
	if provider.SAML != nil {
		if err := LoadOperatorSAMLKeypair(provider.SAML); err != nil {
			return err
		}
		if err := EnsureSAMLSPKeypair(provider.SAML); err != nil {
			return err
		}
	}
	if err := validateProviderConfig(provider); err != nil {
		return err
	}
	if err := r.check(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.providers[provider.Type] == nil {
		r.providers[provider.Type] = make(map[string]Provider)
	}
	if _, exists := r.providers[provider.Type][provider.Name]; exists {
		return fmt.Errorf("%w: provider already exists", ErrInvalidProvider)
	}
	r.providers[provider.Type][provider.Name] = cloneProvider(provider)
	return nil
}

func (r *ProviderRegistry) Update(provider Provider) error {
	provider = normalizeProviderConfig(provider)
	if err := r.check(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	previous, exists := r.providers[provider.Type][provider.Name]
	if !exists {
		return ErrProviderNotFound
	}
	if provider.SAML != nil {
		if previous.SAML != nil && provider.SAML.SPPrivateKeyPEM == "" {
			if provider.SAML.SPCertificatePEM == "" || provider.SAML.SPCertificatePEM == previous.SAML.SPCertificatePEM {
				provider.SAML.SPCertificatePEM = previous.SAML.SPCertificatePEM
				provider.SAML.SPPrivateKeyPEM = previous.SAML.SPPrivateKeyPEM
			} else {
				return fmt.Errorf("%w: SAML SP certificate and private key must be updated together", ErrInvalidProvider)
			}
		} else {
			if err := LoadOperatorSAMLKeypair(provider.SAML); err != nil {
				return err
			}
			if err := EnsureSAMLSPKeypair(provider.SAML); err != nil {
				return err
			}
		}
	}
	if err := validateProviderConfig(provider); err != nil {
		return err
	}
	r.providers[provider.Type][provider.Name] = cloneProvider(provider)
	return nil
}

func (r *ProviderRegistry) Delete(kind ProviderType, name string) error {
	if err := r.check(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.providers[kind][name]; !exists {
		return ErrProviderNotFound
	}
	delete(r.providers[kind], name)
	return nil
}

func (r *ProviderRegistry) Get(kind ProviderType, name string) (Provider, error) {
	if err := r.check(); err != nil {
		return Provider{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	provider, exists := r.providers[kind][name]
	if !exists {
		return Provider{}, ErrProviderNotFound
	}
	return cloneProvider(provider), nil
}

func (r *ProviderRegistry) GetPublic(kind ProviderType, name string) (Provider, error) {
	provider, err := r.Get(kind, name)
	if err != nil {
		return Provider{}, err
	}
	return PublicProvider(provider), nil
}

func (r *ProviderRegistry) List(kind ProviderType) []Provider {
	if r == nil {
		return []Provider{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	providers := make([]Provider, 0, len(r.providers[kind]))
	for _, provider := range r.providers[kind] {
		providers = append(providers, cloneProvider(provider))
	}
	sort.Slice(providers, func(i, j int) bool { return providers[i].Name < providers[j].Name })
	return providers
}

func (r *ProviderRegistry) ListPublic(kind ProviderType) []Provider {
	providers := r.List(kind)
	for i := range providers {
		providers[i] = PublicProvider(providers[i])
	}
	return providers
}

func (r *ProviderRegistry) check() error {
	if r == nil || r.providers == nil {
		return errors.New("identity provider registry is unavailable")
	}
	return nil
}

func validateProviderConfig(provider Provider) error {
	if err := provider.Validate(); err != nil {
		return err
	}
	configured := 0
	if provider.OIDC != nil {
		configured++
	}
	if provider.SAML != nil && provider.SAML.AutoGenerateCert == nil {
		enabled := true
		provider.SAML.AutoGenerateCert = &enabled
	}
	if provider.LDAP != nil {
		configured++
	}
	if provider.SAML != nil {
		configured++
	}
	if configured != 1 || (provider.Type == ProviderOIDC && provider.OIDC == nil) || (provider.Type == ProviderLDAP && provider.LDAP == nil) || (provider.Type == ProviderSAML && provider.SAML == nil) {
		return fmt.Errorf("%w: exactly one matching provider configuration is required", ErrInvalidProvider)
	}
	return nil
}

func normalizeProviderConfig(provider Provider) Provider {
	provider = cloneProvider(provider)
	provider.ConfiguredEnabled = provider.Enabled
	if provider.UsernameResolution.Mode == "" {
		provider.UsernameResolution.Mode = "prompt_on_first_login"
	}
	if provider.OIDC != nil {
		provider.OIDC.PKCE = true
		if len(provider.OIDC.Scopes) == 0 {
			provider.OIDC.Scopes = []string{"openid", "profile", "email"}
		}
		if provider.OIDC.DiscoveryCacheTTL <= 0 {
			provider.OIDC.DiscoveryCacheTTL = time.Hour
		}
		if provider.OIDC.ClockSkew <= 0 {
			provider.OIDC.ClockSkew = 2 * time.Minute
		}
	}
	if provider.LDAP != nil {
		provider.LDAP.TLSVerify = true
		if provider.LDAP.TLSMode == "" {
			provider.LDAP.TLSMode = "starttls"
		}
	}
	if provider.SAML != nil {
		if provider.SAML.ClockSkew <= 0 {
			provider.SAML.ClockSkew = 2 * time.Minute
		}
		if provider.SAML.CertExpiryDays <= 0 {
			provider.SAML.CertExpiryDays = 3650
		}
	}
	return provider
}

func disableSAMLProvider(provider *Provider, err error) {
	provider.Enabled = false
	provider.DisabledReason = err.Error()
	slog.Error("SAML identity provider disabled", "provider", provider.Name, "path", provider.SAML.SPKeyPath, "error", err)
}
