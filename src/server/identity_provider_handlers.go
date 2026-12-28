package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/supatype/saml"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/identity"
)

func configuredIdentityProviders(groups map[string][]map[string]any) ([]identity.Provider, error) {
	var providers []identity.Provider
	for _, kind := range []identity.ProviderType{identity.ProviderOIDC, identity.ProviderLDAP, identity.ProviderSAML} {
		for _, entry := range groups[string(kind)] {
			data, err := json.Marshal(entry)
			if err != nil {
				return nil, err
			}
			var provider identity.Provider
			if err := json.Unmarshal(data, &provider); err != nil {
				// YAML durations are commonly written as strings such as "5s".
				var values map[string]any
				if err := json.Unmarshal(data, &values); err != nil {
					return nil, err
				}
				if err := normalizeProviderDurations(values); err != nil {
					return nil, err
				}
				data, _ = json.Marshal(values)
				if err := json.Unmarshal(data, &provider); err != nil {
					return nil, err
				}
			}
			provider.Type = kind
			providers = append(providers, provider)
		}
	}
	return providers, nil
}

func samlProviderNeedsKeyPersistence(providers []map[string]any) bool {
	for _, provider := range providers {
		section, _ := provider["saml"].(map[string]any)
		if enabled, configured := section["auto_generate_cert"].(bool); configured && !enabled {
			continue
		}
		key, _ := section["sp_private_key_pem"].(string)
		if key == "" {
			return true
		}
	}
	return false
}

func reconcileSAMLProviderConfigs(cfg *config.Config, now time.Time) error {
	if cfg == nil || len(cfg.Server.IdentityProviders["saml"]) == 0 {
		return nil
	}
	entries := cfg.Server.IdentityProviders["saml"]
	changed := false
	var failures []error
	for index, entry := range entries {
		data, err := json.Marshal(entry)
		if err != nil {
			failures = append(failures, fmt.Errorf("encode SAML provider configuration: %w", err))
			continue
		}
		var provider identity.Provider
		if err := json.Unmarshal(data, &provider); err != nil {
			failures = append(failures, fmt.Errorf("decode SAML provider configuration: %w", err))
			continue
		}
		if provider.SAML == nil {
			continue
		}
		updated, err := identity.RotateSAMLSPKeypair(provider.SAML, now)
		if err != nil {
			failures = append(failures, fmt.Errorf("recover SAML provider %q: %w", provider.Name, err))
			continue
		}
		if !updated {
			continue
		}
		data, err = json.Marshal(provider)
		if err != nil {
			failures = append(failures, fmt.Errorf("encode recovered SAML provider %q: %w", provider.Name, err))
			continue
		}
		var replacement map[string]any
		if err := json.Unmarshal(data, &replacement); err != nil {
			failures = append(failures, fmt.Errorf("decode recovered SAML provider %q: %w", provider.Name, err))
			continue
		}
		delete(replacement, "type")
		entries[index] = replacement
		changed = true
	}
	if changed {
		cfg.Server.IdentityProviders["saml"] = entries
		if err := config.SaveIdentityProviders("saml", entries, cfg.EncryptionKey); err != nil {
			failures = append(failures, fmt.Errorf("persist recovered SAML provider configuration: %w", err))
		}
	}
	return errors.Join(failures...)
}

func normalizeProviderDurations(values map[string]any) error {
	fields := map[string][]string{"oidc": {"discovery_cache_ttl", "clock_skew"}, "ldap": {"connect_timeout", "request_timeout", "bind_failure_backoff"}, "saml": {"clock_skew"}}
	for section, names := range fields {
		config, ok := values[section].(map[string]any)
		if !ok {
			continue
		}
		for _, name := range names {
			value, ok := config[name].(string)
			if !ok || value == "" {
				continue
			}
			duration, err := time.ParseDuration(value)
			if err != nil {
				return fmt.Errorf("invalid %s.%s duration: %w", section, name, err)
			}
			config[name] = strconv.FormatInt(int64(duration), 10)
		}
	}
	return nil
}

func (s *Server) persistIdentityProviders(kind identity.ProviderType) error {
	entries := make([]map[string]any, 0)
	for _, provider := range s.identityProviders.List(kind) {
		if provider.DisabledReason != "" {
			provider.Enabled = provider.ConfiguredEnabled
		}
		data, err := json.Marshal(provider)
		if err != nil {
			return err
		}
		var entry map[string]any
		if err := json.Unmarshal(data, &entry); err != nil {
			return err
		}
		if provider.SAML != nil && provider.SAML.AutoGenerateCert != nil && !*provider.SAML.AutoGenerateCert {
			if section, ok := entry["saml"].(map[string]any); ok {
				delete(section, "sp_certificate_pem")
				delete(section, "sp_private_key_pem")
				delete(section, "sp_certificate_pem_next")
				delete(section, "sp_private_key_pem_next")
				delete(section, "sp_promote_at")
			}
		}
		delete(entry, "type")
		entries = append(entries, entry)
	}
	return config.SaveIdentityProviders(string(kind), entries, s.config.EncryptionKey)
}

func (s *Server) createIdentityProvider(provider identity.Provider) error {
	if err := s.identityProviders.Create(provider); err != nil {
		return err
	}
	if err := s.persistIdentityProviders(provider.Type); err != nil {
		_ = s.identityProviders.Delete(provider.Type, provider.Name)
		return err
	}
	return nil
}

func (s *Server) updateIdentityProvider(provider identity.Provider) error {
	previous, err := s.identityProviders.Get(provider.Type, provider.Name)
	if err != nil {
		return err
	}
	if err := s.identityProviders.Update(provider); err != nil {
		return err
	}
	if err := s.persistIdentityProviders(provider.Type); err != nil {
		_ = s.identityProviders.Update(previous)
		return err
	}
	return nil
}

func (s *Server) deleteIdentityProvider(kind identity.ProviderType, name string) error {
	previous, err := s.identityProviders.Get(kind, name)
	if err != nil {
		return err
	}
	if err := s.identityProviders.Delete(kind, name); err != nil {
		return err
	}
	if err := s.persistIdentityProviders(kind); err != nil {
		_ = s.identityProviders.Create(previous)
		return err
	}
	if err := s.identityLinks.DeleteProvider(context.Background(), kind, name); err != nil {
		_ = s.identityProviders.Create(previous)
		_ = s.persistIdentityProviders(kind)
		return err
	}
	return nil
}

type identityProviderPageData struct {
	PageData
	Kind                         string
	Provider                     string
	Providers                    []identity.Provider
	ConfigJSON                   string
	Error                        string
	Notice                       string
	Warning                      string
	SAMLSPCertificateFingerprint string
	SAMLSPCertificateExpiry      string
}

func samlSPCertificateSummary(provider identity.Provider) (string, string) {
	if provider.SAML == nil {
		return "", ""
	}
	block, _ := pem.Decode([]byte(provider.SAML.SPCertificatePEM))
	if block == nil {
		return "", ""
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", ""
	}
	fingerprint := sha256.Sum256(certificate.Raw)
	return hex.EncodeToString(fingerprint[:]), certificate.NotAfter.UTC().Format(time.RFC3339)
}

func (s *Server) registerIdentityProviderRoutes(api string, adminRoot string) {
	for _, kind := range []identity.ProviderType{identity.ProviderOIDC, identity.ProviderLDAP, identity.ProviderSAML} {
		name := string(kind)
		apiRoot := api + "/server/" + s.config.Server.AdminPath + "/security/auth/" + name + "/providers"
		adminAPI := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleIdentityProviderAPI(w, r, kind) })
		registerAPI := func(method, path, summary string, handler http.HandlerFunc) {
			s.addRegisteredRoute(Route{
				Method: method, Kind: string(RouteClassAPI), Path: path,
				OperationID: routeOperationID(method, path), Summary: summary,
				Auth: "operator", Handler: s.requireAdminUserAPI(handler).ServeHTTP,
			})
		}
		for _, route := range []struct {
			method  string
			path    string
			summary string
		}{
			{http.MethodGet, apiRoot, "List configured " + name + " providers"},
			{http.MethodPost, apiRoot, "Create an " + name + " provider"},
			{http.MethodGet, apiRoot + "/{provider}", "Get one " + name + " provider"},
			{http.MethodPatch, apiRoot + "/{provider}", "Update one " + name + " provider"},
			{http.MethodDelete, apiRoot + "/{provider}", "Remove one " + name + " provider"},
			{http.MethodPost, apiRoot + "/{provider}/test", "Test one " + name + " provider"},
		} {
			registerAPI(route.method, route.path, route.summary, adminAPI)
		}
		if kind == identity.ProviderSAML {
			registerAPI(http.MethodGet, apiRoot+"/{provider}/metadata", "Download SAML service-provider metadata", s.handleSAMLMetadataAPI)
			registerAPI(http.MethodPost, apiRoot+"/{provider}/certificate", "Generate or upload a SAML service-provider keypair", s.handleIdentityProviderCertificateAPI)
		}
		page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleIdentityProviderPage(w, r, kind) })
		pageRoot := adminRoot + "/security/auth/" + name
		registerPage := func(method, path, summary string) {
			s.addRegisteredRoute(Route{
				Method: method, Kind: string(RouteClassPage), Path: path,
				OperationID: routeOperationID(method, path), Summary: summary,
				Auth: "operator", Handler: s.requireServerAdmin(page).ServeHTTP,
			})
		}
		registerPageHandler := func(method, path, summary string, handler http.HandlerFunc) {
			s.addRegisteredRoute(Route{
				Method: method, Kind: string(RouteClassPage), Path: path,
				OperationID: routeOperationID(method, path), Summary: summary,
				Auth: "operator", Handler: s.requireServerAdmin(handler).ServeHTTP,
			})
		}
		registerPage(http.MethodGet, pageRoot, "List and manage "+name+" identity providers")
		registerPage(http.MethodGet, pageRoot+"/new", "Add an "+name+" identity provider")
		registerPage(http.MethodPost, pageRoot+"/new", "Create an "+name+" identity provider")
		registerPage(http.MethodGet, pageRoot+"/{provider}", "Edit a "+name+" identity provider")
		registerPage(http.MethodPost, pageRoot+"/{provider}", "Update a "+name+" identity provider")
		for _, action := range []struct {
			path    string
			summary string
		}{
			{"enabled", "Enable or disable a " + name + " identity provider"},
			{"test", "Test a " + name + " identity provider"},
			{"remove", "Remove a " + name + " identity provider"},
		} {
			routeAction := action.path
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				s.handleIdentityProviderPageAction(w, r, kind, routeAction)
			})
			registerPageHandler(http.MethodPost, pageRoot+"/{provider}/"+action.path, action.summary, handler)
		}
		if kind == identity.ProviderSAML {
			certificatePage := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				s.handleIdentityProviderCertificatePage(w, r)
			})
			registerPageHandler(http.MethodPost, pageRoot+"/{provider}/certificate", "Generate or upload a SAML service-provider keypair", certificatePage)
			s.addRegisteredRoute(Route{
				Method: http.MethodGet, Kind: string(RouteClassPage), Path: pageRoot + "/{provider}/metadata",
				OperationID: routeOperationID(http.MethodGet, pageRoot+"/{provider}/metadata"), Summary: "Download SAML service-provider metadata",
				Auth: "none", Handler: s.handleSAMLMetadata,
			})
		}
	}
}

func (s *Server) handleIdentityProviderPageAction(w http.ResponseWriter, r *http.Request, kind identity.ProviderType, action string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	base := "/server/" + s.config.Server.AdminPath + "/security/auth/" + string(kind)
	name := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	name = strings.TrimSuffix(name, "/"+action)
	if name == "" || name == "new" || strings.Contains(name, "/") {
		localizedHTTPError(w, r, http.StatusNotFound, "errors.not_found")
		return
	}
	if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	switch action {
	case "test":
		r.Form.Set("action", "test")
		r.URL.Path = base + "/" + name
		s.handleIdentityProviderPage(w, r, kind)
	case "remove":
		if r.FormValue("confirm") != name {
			localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
			return
		}
		if err := s.deleteIdentityProvider(kind, name); err != nil {
			localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
			return
		}
		http.Redirect(w, r, base, http.StatusSeeOther)
	case "enabled":
		enabled := r.FormValue("enabled")
		if enabled != "0" && enabled != "1" {
			localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
			return
		}
		provider, err := s.identityProviders.Get(kind, name)
		if err != nil {
			localizedHTTPError(w, r, http.StatusNotFound, "errors.identity_provider_not_found")
			return
		}
		provider.Enabled = enabled == "1"
		if err := s.updateIdentityProvider(provider); err != nil {
			localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
			return
		}
		http.Redirect(w, r, base+"/"+name, http.StatusSeeOther)
	default:
		localizedHTTPError(w, r, http.StatusNotFound, "errors.not_found")
	}
}

func (s *Server) handleIdentityProviderCertificatePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/server/"+s.config.Server.AdminPath+"/security/auth/saml/"), "/certificate")
	if name == "" || name == "new" || strings.Contains(name, "/") {
		localizedHTTPError(w, r, http.StatusNotFound, "errors.not_found")
		return
	}
	if err := r.ParseMultipartForm(2 << 20); err != nil {
		localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
		return
	}
	if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	response := httptest.NewRecorder()
	r.SetPathValue("provider", name)
	s.handleIdentityProviderCertificateAPI(response, r)
	if response.Code < http.StatusOK || response.Code >= http.StatusMultipleChoices {
		localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
		return
	}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/security/auth/saml/"+name, http.StatusSeeOther)
}

func (s *Server) handleSAMLMetadataAPI(w http.ResponseWriter, r *http.Request) {
	s.handleSAMLMetadata(w, r)
}

func (s *Server) handleIdentityProviderCertificateAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	name := r.PathValue("provider")
	provider, err := s.identityProviders.Get(identity.ProviderSAML, name)
	if err != nil || provider.SAML == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.identity_provider_not_found")
		return
	}
	mode := ""
	var certificatePEM, privateKeyPEM string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		if err := r.ParseMultipartForm(2 << 20); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
			return
		}
		if r.MultipartForm != nil {
			defer func() {
				if err := r.MultipartForm.RemoveAll(); err != nil {
					log.Printf("WARN: SAML certificate upload multipart cleanup failed: %v", err)
				}
			}()
		}
		mode = r.FormValue("mode")
		if mode == "upload" {
			certificatePEM, err = readSAMLKeypairPart(r, "certificate")
			if err == nil {
				privateKeyPEM, err = readSAMLKeypairPart(r, "private_key")
			}
			if err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
				return
			}
		}
	} else {
		var request struct {
			Mode string `json:"mode"`
		}
		decoder := json.NewDecoder(io.LimitReader(r.Body, 4097))
		if decodeErr := decoder.Decode(&request); decodeErr != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
			return
		}
		mode = request.Mode
		if mode == "upload" {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
			return
		}
	}
	switch mode {
	case "generate":
		validityDays := provider.SAML.CertExpiryDays
		if validityDays <= 0 {
			validityDays = 3650
		}
		certificatePEM, privateKeyPEM, err = identity.GenerateSAMLSPKeypair(time.Duration(validityDays) * 24 * time.Hour)
	case "upload":
		if _, err = tls.X509KeyPair([]byte(certificatePEM), []byte(privateKeyPEM)); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
			return
		}
	default:
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
		return
	}
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
		return
	}
	provider.SAML.SPCertificatePEM = certificatePEM
	provider.SAML.SPPrivateKeyPEM = privateKeyPEM
	provider.SAML.SPCertificatePEMNext = ""
	provider.SAML.SPPrivateKeyPEMNext = ""
	provider.SAML.SPPromoteAt = ""
	if err := s.updateIdentityProvider(provider); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.identity_provider_config_invalid")
		return
	}
	apiresponse.Success(w, identity.PublicProvider(provider))
}

func readSAMLKeypairPart(r *http.Request, name string) (string, error) {
	file, _, err := r.FormFile(name)
	if err != nil {
		return "", err
	}
	defer func() {
		if err := file.Close(); err != nil {
			log.Printf("WARN: close SAML keypair upload: %v", err)
		}
	}()
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(data) == 0 || len(data) > 1<<20 {
		return "", errors.New("SAML keypair part is empty or too large")
	}
	return string(data), nil
}

func (s *Server) handleIdentityProviderAPI(w http.ResponseWriter, r *http.Request, kind identity.ProviderType) {
	w.Header().Set("Cache-Control", "no-store")
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/security/auth/" + string(kind) + "/providers"
	relative := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	if relative == "" {
		switch r.Method {
		case http.MethodGet:
			apiresponse.Success(w, s.identityProviders.ListPublic(kind))
		case http.MethodPost:
			var provider identity.Provider
			if !decodeLifecycleJSON(w, r, &provider) {
				return
			}
			provider.Type = kind
			if err := s.createIdentityProvider(provider); err != nil {
				apiresponse.ErrorForStatusKey(w, r, 400, "errors.identity_provider_config_invalid")
				return
			}
			apiresponse.Write(w, http.StatusCreated, identity.PublicProvider(provider))
		default:
			w.Header().Set("Allow", "GET, POST")
			apiresponse.ErrorForStatusKey(w, r, 405, "errors.method_not_allowed")
		}
		return
	}
	name, test := strings.TrimSuffix(relative, "/test"), strings.HasSuffix(relative, "/test")
	name = strings.Trim(name, "/")
	if name == "" || strings.Contains(name, "/") {
		apiresponse.ErrorForStatusKey(w, r, 404, "errors.identity_provider_not_found")
		return
	}
	if test {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			apiresponse.ErrorForStatusKey(w, r, 405, "errors.method_not_allowed")
			return
		}
		if err := s.testIdentityProvider(r.Context(), kind, name, r); err != nil {
			apiresponse.ErrorForStatus(w, 502, "identity provider test failed")
			return
		}
		apiresponse.Success(w, map[string]string{"status": "connected"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		provider, err := s.identityProviders.GetPublic(kind, name)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, 404, "errors.identity_provider_not_found")
			return
		}
		apiresponse.Success(w, provider)
	case http.MethodPatch:
		var provider identity.Provider
		if !decodeLifecycleJSON(w, r, &provider) {
			return
		}
		previous, err := s.identityProviders.Get(kind, name)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, 404, "errors.identity_provider_not_found")
			return
		}
		mergeIdentityProviderSecrets(&provider, previous)
		provider.Type, provider.Name = kind, name
		if err := s.updateIdentityProvider(provider); err != nil {
			apiresponse.ErrorForStatusKey(w, r, 400, "errors.identity_provider_config_invalid")
			return
		}
		apiresponse.Success(w, identity.PublicProvider(provider))
	case http.MethodDelete:
		if err := s.deleteIdentityProvider(kind, name); err != nil {
			apiresponse.ErrorForStatusKey(w, r, 404, "errors.identity_provider_not_found")
			return
		}
		apiresponse.Success(w, map[string]bool{"deleted": true})
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		apiresponse.ErrorForStatusKey(w, r, 405, "errors.method_not_allowed")
	}
}

func mergeIdentityProviderSecrets(next *identity.Provider, previous identity.Provider) {
	if next.OIDC != nil && next.OIDC.ClientSecret == "" && previous.OIDC != nil {
		next.OIDC.ClientSecret = previous.OIDC.ClientSecret
	}
	if next.LDAP != nil && next.LDAP.BindPassword == "" && previous.LDAP != nil {
		next.LDAP.BindPassword = previous.LDAP.BindPassword
	}
	if next.SAML != nil && next.SAML.SPPrivateKeyPEM == "" && previous.SAML != nil && (next.SAML.AutoGenerateCert == nil || *next.SAML.AutoGenerateCert) {
		next.SAML.SPPrivateKeyPEM = previous.SAML.SPPrivateKeyPEM
	}
	if next.SAML != nil && previous.SAML != nil && (next.SAML.AutoGenerateCert == nil || *next.SAML.AutoGenerateCert) {
		if next.SAML.SPPrivateKeyPEMNext == "" {
			next.SAML.SPPrivateKeyPEMNext = previous.SAML.SPPrivateKeyPEMNext
		}
		if next.SAML.SPCertificatePEMNext == "" {
			next.SAML.SPCertificatePEMNext = previous.SAML.SPCertificatePEMNext
		}
		if next.SAML.SPPromoteAt == "" {
			next.SAML.SPPromoteAt = previous.SAML.SPPromoteAt
		}
	}
}

func (s *Server) testIdentityProvider(ctx context.Context, kind identity.ProviderType, name string, r *http.Request) error {
	provider, err := s.identityProviders.Get(kind, name)
	if err != nil {
		return err
	}
	switch kind {
	case identity.ProviderOIDC:
		base := s.authLifecycleBaseURL(r)
		if base == "" {
			return fmt.Errorf("canonical server domain is unavailable")
		}
		_, err = identity.NewOIDCClient(ctx, name, *provider.OIDC, base+"/server/auth/oidc/"+name+"/callback", nil)
		return err
	case identity.ProviderLDAP:
		_, err = identity.NewLDAPAuthenticator(name, *provider.LDAP)
		return err
	case identity.ProviderSAML:
		metadata, err := s.loadSAMLMetadata(ctx, *provider.SAML)
		if err != nil {
			return err
		}
		_, err = identity.NewSAMLServiceProvider(name, *provider.SAML, metadata, nil)
		return err
	default:
		return identity.ErrInvalidProvider
	}
}

func (s *Server) loadSAMLMetadata(ctx context.Context, cfg identity.SAMLConfig) (*saml.EntityDescriptor, error) {
	if cfg.IDPMetadataXML != "" {
		return identity.ParseSAMLMetadata([]byte(cfg.IDPMetadataXML))
	}
	return identity.FetchSAMLMetadata(ctx, nil, cfg.IDPMetadataURL)
}

func (s *Server) handleIdentityProviderPage(w http.ResponseWriter, r *http.Request, kind identity.ProviderType) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	base := "/server/" + s.config.Server.AdminPath + "/security/auth/" + string(kind)
	name := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	newProvider := name == "new"
	if newProvider {
		name = ""
	}
	data := identityProviderPageData{PageData: PageData{Active: "auth"}, Kind: string(kind), Provider: name}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "identity_provider_admin.title") + " · " + i18n.T(data.Lang, "identity_provider_admin.kind_"+string(kind))
	data.NoIndex = true
	token := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, token, r)
	data.CSRFToken = token
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		}
		switch r.FormValue("action") {
		case "test":
			if err := s.testIdentityProvider(r.Context(), kind, name, r); err != nil {
				data.Error = "identity_provider_admin.test_failed"
			} else {
				data.Notice = "identity_provider_admin.test_succeeded"
			}
		case "delete":
			if err := s.deleteIdentityProvider(kind, name); err != nil {
				data.Error = "identity_provider_admin.delete_failed"
			} else {
				http.Redirect(w, r, base, http.StatusSeeOther)
				return
			}
		default:
			var provider identity.Provider
			if err := json.Unmarshal([]byte(r.FormValue("config_json")), &provider); err != nil {
				data.Error = "identity_provider_admin.config_json_invalid"
			} else {
				provider.Type = kind
				if newProvider {
					if err := s.createIdentityProvider(provider); err != nil {
						data.Error = "identity_provider_admin.config_invalid_or_name_used"
					} else {
						data.Notice = "identity_provider_admin.created"
						name = provider.Name
						data.Provider = name
					}
				} else {
					old, err := s.identityProviders.Get(kind, name)
					if err != nil {
						data.Error = "identity_provider_admin.load_failed"
					} else {
						mergeIdentityProviderSecrets(&provider, old)
						provider.Name = name
						if err := s.updateIdentityProvider(provider); err != nil {
							data.Error = "identity_provider_admin.save_failed"
						} else {
							data.Notice = "identity_provider_admin.settings_saved"
						}
					}
				}
			}
		}
	}
	if name == "" {
		data.Providers = s.identityProviders.ListPublic(kind)
		if newProvider {
			defaults := identity.Provider{Type: kind, Enabled: true, DisplayName: strings.ToUpper(string(kind))}
			switch kind {
			case identity.ProviderOIDC:
				defaults.OIDC = &identity.OIDCConfig{Scopes: []string{"openid", "profile", "email"}, PKCE: true}
			case identity.ProviderLDAP:
				defaults.LDAP = &identity.LDAPConfig{TLSMode: "starttls", TLSVerify: true, UserFilter: "(uid={username})"}
			case identity.ProviderSAML:
				defaults.SAML = &identity.SAMLConfig{WantAssertionsSigned: true, SignRequests: true, SLOEnabled: true}
			}
			encoded, _ := json.MarshalIndent(defaults, "", "  ")
			data.ConfigJSON = string(encoded)
		}
	} else if provider, err := s.identityProviders.GetPublic(kind, name); err == nil {
		if kind == identity.ProviderSAML {
			data.SAMLSPCertificateFingerprint, data.SAMLSPCertificateExpiry = samlSPCertificateSummary(provider)
		}
		if provider.DisabledReason != "" {
			data.Warning = "identity_provider_admin.disabled_warning"
		}
		if provider.DisabledReason != "" {
			provider.Enabled = provider.ConfiguredEnabled
		}
		encoded, _ := json.MarshalIndent(provider, "", "  ")
		data.ConfigJSON = string(encoded)
	} else if !newProvider {
		data.Error = "identity_provider_admin.not_found"
	}
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/identity_providers.tmpl", data); err != nil {
		s.handleError(w, r, 500, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}
