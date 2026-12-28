package identity

import (
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type ProviderType string

const (
	ProviderOIDC ProviderType = "oidc"
	ProviderLDAP ProviderType = "ldap"
	ProviderSAML ProviderType = "saml"
)

type Provider struct {
	Type               ProviderType        `json:"type" yaml:"type"`
	Name               string              `json:"name" yaml:"name"`
	DisplayName        string              `json:"display_name" yaml:"display_name"`
	Enabled            bool                `json:"enabled" yaml:"enabled"`
	ConfiguredEnabled  bool                `json:"-" yaml:"-"`
	DisabledReason     string              `json:"-" yaml:"-"`
	OIDC               *OIDCConfig         `json:"oidc,omitempty" yaml:"oidc,omitempty"`
	LDAP               *LDAPConfig         `json:"ldap,omitempty" yaml:"ldap,omitempty"`
	SAML               *SAMLConfig         `json:"saml,omitempty" yaml:"saml,omitempty"`
	AutoRegister       bool                `json:"auto_register" yaml:"auto_register"`
	UsernameResolution UsernameResolution  `json:"username_resolution" yaml:"username_resolution"`
	AdminGroups        []string            `json:"admin_groups,omitempty" yaml:"admin_groups,omitempty"`
	RoleMapping        map[string][]string `json:"role_mapping,omitempty" yaml:"role_mapping,omitempty"`
}

type UsernameResolution struct {
	Mode                    string `json:"mode" yaml:"mode"`
	AllowCustomOnFirstLogin bool   `json:"allow_custom_on_first_login" yaml:"allow_custom_on_first_login"`
}

type OIDCConfig struct {
	Issuer            string            `json:"issuer" yaml:"issuer"`
	ClientID          string            `json:"client_id" yaml:"client_id"`
	ClientSecret      string            `json:"client_secret,omitempty" yaml:"client_secret,omitempty"`
	Scopes            []string          `json:"scopes" yaml:"scopes"`
	ClaimsMapping     map[string]string `json:"claims_mapping" yaml:"claims_mapping"`
	PKCE              bool              `json:"pkce" yaml:"pkce"`
	DiscoveryCacheTTL time.Duration     `json:"discovery_cache_ttl" yaml:"discovery_cache_ttl"`
	ClockSkew         time.Duration     `json:"clock_skew" yaml:"clock_skew"`
	RPInitiatedLogout bool              `json:"rp_initiated_logout" yaml:"rp_initiated_logout"`
	BackchannelLogout bool              `json:"backchannel_logout" yaml:"backchannel_logout"`
}

type LDAPConfig struct {
	Server               string            `json:"server" yaml:"server"`
	FailoverServers      []string          `json:"failover_servers,omitempty" yaml:"failover_servers,omitempty"`
	BindDN               string            `json:"bind_dn" yaml:"bind_dn"`
	BindPassword         string            `json:"bind_password,omitempty" yaml:"bind_password,omitempty"`
	BaseDN               string            `json:"base_dn" yaml:"base_dn"`
	GroupBaseDN          string            `json:"group_base_dn,omitempty" yaml:"group_base_dn,omitempty"`
	UserFilter           string            `json:"user_filter" yaml:"user_filter"`
	GroupFilter          string            `json:"group_filter,omitempty" yaml:"group_filter,omitempty"`
	GroupMemberAttribute string            `json:"group_member_attribute,omitempty" yaml:"group_member_attribute,omitempty"`
	Attributes           map[string]string `json:"attributes" yaml:"attributes"`
	TLSMode              string            `json:"tls_mode" yaml:"tls_mode"`
	TLSVerify            bool              `json:"tls_verify" yaml:"tls_verify"`
	ConnectTimeout       time.Duration     `json:"connect_timeout" yaml:"connect_timeout"`
	RequestTimeout       time.Duration     `json:"request_timeout" yaml:"request_timeout"`
	PageSize             uint32            `json:"page_size" yaml:"page_size"`
	FollowReferrals      bool              `json:"follow_referrals" yaml:"follow_referrals"`
	NestedGroups         bool              `json:"nested_groups" yaml:"nested_groups"`
	BindFailureBackoff   time.Duration     `json:"bind_failure_backoff" yaml:"bind_failure_backoff"`
}

type SAMLConfig struct {
	AutoGenerateCert     *bool             `json:"auto_generate_cert,omitempty" yaml:"auto_generate_cert,omitempty"`
	SPCertPath           string            `json:"sp_cert_path,omitempty" yaml:"sp_cert_path,omitempty"`
	SPKeyPath            string            `json:"sp_key_path,omitempty" yaml:"sp_key_path,omitempty"`
	IDPMetadataURL       string            `json:"idp_metadata_url" yaml:"idp_metadata_url"`
	IDPMetadataXML       string            `json:"idp_metadata_xml,omitempty" yaml:"idp_metadata_xml,omitempty"`
	SPEntityID           string            `json:"sp_entity_id" yaml:"sp_entity_id"`
	ACSURL               string            `json:"acs_url" yaml:"acs_url"`
	SLOURL               string            `json:"slo_url" yaml:"slo_url"`
	WantAssertionsSigned bool              `json:"want_assertions_signed" yaml:"want_assertions_signed"`
	SignRequests         bool              `json:"sign_requests" yaml:"sign_requests"`
	AllowIDPInitiated    bool              `json:"allow_idp_initiated" yaml:"allow_idp_initiated"`
	ClockSkew            time.Duration     `json:"clock_skew" yaml:"clock_skew"`
	AttributeMapping     map[string]string `json:"attribute_mapping" yaml:"attribute_mapping"`
	NameIDFormat         string            `json:"nameid_format" yaml:"nameid_format"`
	SLOEnabled           bool              `json:"slo_enabled" yaml:"slo_enabled"`
	CertExpiryDays       int               `json:"cert_expiry_days" yaml:"cert_expiry_days"`
	SPCertificatePEM     string            `json:"sp_certificate_pem,omitempty" yaml:"sp_certificate_pem,omitempty"`
	SPPrivateKeyPEM      string            `json:"sp_private_key_pem,omitempty" yaml:"sp_private_key_pem,omitempty"`
	SPCertificatePEMNext string            `json:"sp_certificate_pem_next,omitempty" yaml:"sp_certificate_pem_next,omitempty"`
	SPPrivateKeyPEMNext  string            `json:"sp_private_key_pem_next,omitempty" yaml:"sp_private_key_pem_next,omitempty"`
	SPPromoteAt          string            `json:"sp_promote_at,omitempty" yaml:"sp_promote_at,omitempty"`
}

type ExternalIdentity struct {
	Provider string
	Type     ProviderType
	Subject  string
	Username string
	Email    string
	Name     string
	Groups   []string
	Claims   map[string]any
}

var ErrInvalidProvider = errors.New("invalid identity provider configuration")
var ErrProviderNotFound = errors.New("identity provider not found")

func (p Provider) Validate() error {
	if !validProviderName(p.Name) || strings.TrimSpace(p.DisplayName) == "" {
		return fmt.Errorf("%w: provider name or display name is invalid", ErrInvalidProvider)
	}
	if p.UsernameResolution.Mode == "" {
		p.UsernameResolution.Mode = "prompt_on_first_login"
	}
	if p.UsernameResolution.Mode != "prompt_on_first_login" && p.UsernameResolution.Mode != "reject_if_conflict" {
		return fmt.Errorf("%w: unsupported username resolution mode", ErrInvalidProvider)
	}
	switch p.Type {
	case ProviderOIDC:
		if p.OIDC == nil || !validHTTPSURL(p.OIDC.Issuer) || strings.TrimSpace(p.OIDC.ClientID) == "" || strings.TrimSpace(p.OIDC.ClientSecret) == "" {
			return fmt.Errorf("%w: OIDC issuer and client credentials are required", ErrInvalidProvider)
		}
	case ProviderLDAP:
		if p.LDAP == nil || !validLDAPURL(p.LDAP.Server) || strings.TrimSpace(p.LDAP.BaseDN) == "" || !strings.Contains(p.LDAP.UserFilter, "{username}") {
			return fmt.Errorf("%w: LDAP server, base DN and username filter are required", ErrInvalidProvider)
		}
		if p.LDAP.TLSMode != "ldaps" && p.LDAP.TLSMode != "starttls" && p.LDAP.TLSMode != "none" {
			return fmt.Errorf("%w: LDAP tls_mode must be ldaps, starttls or none", ErrInvalidProvider)
		}
		if p.LDAP.TLSMode == "none" && !ldapHostIsLocal(p.LDAP.Server) {
			return fmt.Errorf("%w: plaintext LDAP is allowed only on localhost", ErrInvalidProvider)
		}
		for _, server := range p.LDAP.FailoverServers {
			if err := validateLDAPTransportURL(server, p.LDAP.TLSMode); err != nil {
				return err
			}
			if p.LDAP.TLSMode == "none" && !ldapHostIsLocal(server) {
				return fmt.Errorf("%w: plaintext LDAP failover is allowed only on localhost", ErrInvalidProvider)
			}
		}
	case ProviderSAML:
		if p.SAML == nil || !validHTTPSURL(p.SAML.SPEntityID) || !validHTTPSURL(p.SAML.ACSURL) || (p.SAML.IDPMetadataURL == "" && p.SAML.IDPMetadataXML == "") {
			return fmt.Errorf("%w: SAML metadata, SP entity ID and ACS URL are required", ErrInvalidProvider)
		}
		if p.SAML.IDPMetadataURL != "" && !validHTTPSURL(p.SAML.IDPMetadataURL) {
			return fmt.Errorf("%w: SAML metadata URL must use HTTPS", ErrInvalidProvider)
		}
		if p.SAML.SLOURL != "" && !validHTTPSURL(p.SAML.SLOURL) {
			return fmt.Errorf("%w: SAML SLO URL must use HTTPS", ErrInvalidProvider)
		}
		if (p.SAML.SPCertificatePEM == "") != (p.SAML.SPPrivateKeyPEM == "") {
			return fmt.Errorf("%w: SAML SP certificate and private key must be configured together", ErrInvalidProvider)
		}
		if p.SAML.SPCertificatePEM != "" {
			pair, err := tls.X509KeyPair([]byte(p.SAML.SPCertificatePEM), []byte(p.SAML.SPPrivateKeyPEM))
			if err != nil {
				return fmt.Errorf("%w: SAML SP certificate and private key are invalid", ErrInvalidProvider)
			}
			if p.SAML.SignRequests || p.SAML.SLOEnabled {
				if _, ok := pair.PrivateKey.(*rsa.PrivateKey); !ok {
					return fmt.Errorf("%w: SAML request signing requires an RSA private key", ErrInvalidProvider)
				}
			}
		}
	default:
		return fmt.Errorf("%w: provider type must be oidc, ldap or saml", ErrInvalidProvider)
	}
	return nil
}

func validProviderName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func validHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

func validLDAPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "ldap" || u.Scheme == "ldaps") && u.Host != "" && u.User == nil
}
