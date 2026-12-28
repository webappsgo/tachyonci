package identity

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	"github.com/supatype/saml/samlsp"
)

type SAMLServiceProvider struct {
	Provider    string
	Config      SAMLConfig
	SP          *saml.ServiceProvider
	ReplayCache saml.AssertionReplayCache
}

var ErrSAMLExternalIDUnavailable = errors.New("SAML stable external ID is unavailable")

type SAMLLogoutIdentity struct {
	RequestID      string
	NameID         string
	SessionIndexes []string
}

type MemoryReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

var samlClockSkewMu sync.Mutex

func NewMemoryReplayCache() *MemoryReplayCache {
	return &MemoryReplayCache{seen: make(map[string]time.Time)}
}

func (c *MemoryReplayCache) Consume(id string, expiresAt time.Time) error {
	if id == "" {
		return errors.New("empty SAML assertion ID")
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, expiry := range c.seen {
		if !now.Before(expiry) {
			delete(c.seen, key)
		}
	}
	if expiry, ok := c.seen[id]; ok && now.Before(expiry) {
		return saml.ErrAssertionReplayed
	}
	c.seen[id] = expiresAt
	return nil
}

func FetchSAMLMetadata(ctx context.Context, client *http.Client, metadataURL string) (*saml.EntityDescriptor, error) {
	if !validHTTPSURL(metadataURL) {
		return nil, errors.New("SAML metadata URL must use HTTPS")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch SAML IdP metadata: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch SAML IdP metadata: HTTP %d", response.StatusCode)
	}
	if response.Request == nil || response.Request.URL == nil || response.Request.URL.Scheme != "https" {
		return nil, errors.New("SAML metadata redirect left HTTPS")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if len(data) >= 2<<20 {
		return nil, errors.New("SAML metadata exceeds 2 MiB")
	}
	metadata, err := samlsp.ParseMetadata(data)
	if err != nil {
		return nil, fmt.Errorf("parse SAML IdP metadata: %w", err)
	}
	if metadata.EntityID == "" || len(metadata.IDPSSODescriptors) == 0 {
		return nil, errors.New("SAML metadata does not describe an identity provider")
	}
	return metadata, nil
}

func ParseSAMLMetadata(data []byte) (*saml.EntityDescriptor, error) {
	metadata, err := samlsp.ParseMetadata(data)
	if err != nil {
		return nil, err
	}
	if metadata.EntityID == "" || len(metadata.IDPSSODescriptors) == 0 {
		return nil, errors.New("SAML metadata does not describe an identity provider")
	}
	return metadata, nil
}

func NewSAMLServiceProvider(name string, cfg SAMLConfig, metadata *saml.EntityDescriptor, httpClient *http.Client) (*SAMLServiceProvider, error) {
	if !validProviderName(name) || metadata == nil || metadata.EntityID == "" {
		return nil, fmt.Errorf("%w: SAML provider name or metadata is invalid", ErrInvalidProvider)
	}
	if !validHTTPSURL(cfg.SPEntityID) || !validHTTPSURL(cfg.ACSURL) {
		return nil, fmt.Errorf("%w: SAML entity ID and ACS URL must use HTTPS", ErrInvalidProvider)
	}
	var err error
	acs, _ := url.Parse(cfg.ACSURL)
	entity, _ := url.Parse(cfg.SPEntityID)
	if cfg.IDPMetadataURL == "" {
		cfg.IDPMetadataURL = metadata.EntityID
	}
	if cfg.SPCertificatePEM == "" && cfg.SPPrivateKeyPEM == "" {
		validity := cfg.CertExpiryDays
		if validity <= 0 {
			validity = 3650
		}
		cfg.SPCertificatePEM, cfg.SPPrivateKeyPEM, err = GenerateSAMLSPKeypair(time.Duration(validity) * 24 * time.Hour)
		if err != nil {
			return nil, fmt.Errorf("generate SAML SP keypair: %w", err)
		}
	}
	if cfg.SPCertificatePEM == "" || cfg.SPPrivateKeyPEM == "" {
		return nil, errors.New("SAML SP certificate and private key must be provided together")
	}
	certificate, err := tls.X509KeyPair([]byte(cfg.SPCertificatePEM), []byte(cfg.SPPrivateKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("parse SAML SP keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse SAML SP certificate: %w", err)
	}
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("SAML SP private key cannot sign requests")
	}
	cache := NewMemoryReplayCache()
	sp := &saml.ServiceProvider{EntityID: cfg.SPEntityID, MetadataURL: *entity, AcsURL: *acs, IDPMetadata: metadata, HTTPClient: httpClient, AllowIDPInitiated: cfg.AllowIDPInitiated, ReplayCache: cache, Certificate: leaf, Key: signer}
	if cfg.SLOURL != "" {
		if !validHTTPSURL(cfg.SLOURL) {
			return nil, fmt.Errorf("%w: SAML SLO URL must use HTTPS", ErrInvalidProvider)
		}
		parsedSLO, _ := url.Parse(cfg.SLOURL)
		sp.SloURL = *parsedSLO
	}
	if cfg.NameIDFormat != "" {
		sp.AuthnNameIDFormat = saml.NameIDFormat(cfg.NameIDFormat)
	} else {
		sp.AuthnNameIDFormat = saml.PersistentNameIDFormat
	}
	if cfg.SignRequests || cfg.SLOEnabled {
		if _, ok := certificate.PrivateKey.(*rsa.PrivateKey); !ok {
			return nil, errors.New("SAML request signing requires an RSA key")
		}
		sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	}
	return &SAMLServiceProvider{Provider: name, Config: cfg, SP: sp, ReplayCache: cache}, nil
}

func GenerateSAMLSPKeypair(validity time.Duration) (certificatePEM, privateKeyPEM string, err error) {
	return generateSAMLSPKeypair(validity, time.Now().UTC())
}

func generateSAMLSPKeypair(validity time.Duration, now time.Time) (certificatePEM, privateKeyPEM string, err error) {
	if validity <= 0 {
		validity = 10 * 365 * 24 * time.Hour
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return "", "", err
	}
	certificatePEM, err = generateSAMLSPCertificate(&key.PublicKey, key, validity, now)
	if err != nil {
		return "", "", err
	}
	privateDER := x509.MarshalPKCS1PrivateKey(key)
	return certificatePEM, string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privateDER})), nil
}

func generateSAMLSPCertificate(publicKey any, signer crypto.Signer, validity time.Duration, now time.Time) (string, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	certificate := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "TachyonCI SAML Service Provider"}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(validity), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, publicKey, signer)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// RotateSAMLSPKeypair stages or promotes an auto-generated SP certificate.
// The caller persists private-key fields before the public configuration.
func RotateSAMLSPKeypair(config *SAMLConfig, now time.Time) (bool, error) {
	if config == nil || config.AutoGenerateCert != nil && !*config.AutoGenerateCert {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	validityDays := config.CertExpiryDays
	if validityDays <= 0 {
		validityDays = 3650
	}
	validity := time.Duration(validityDays) * 24 * time.Hour
	if config.SPPrivateKeyPEMNext != "" && config.SPCertificatePEMNext == "" {
		key, err := parseSAMLPrivateKey(config.SPPrivateKeyPEMNext)
		if err != nil {
			return false, fmt.Errorf("recover staged SAML private key: %w", err)
		}
		certificate, err := generateSAMLSPCertificate(&key.PublicKey, key, validity, now)
		if err != nil {
			return false, fmt.Errorf("recover staged SAML certificate: %w", err)
		}
		config.SPCertificatePEMNext = certificate
		if config.SPPromoteAt == "" {
			config.SPPromoteAt = now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
		}
		return true, nil
	}
	if config.SPCertificatePEMNext != "" && config.SPPrivateKeyPEMNext == "" && config.SPPrivateKeyPEM != "" {
		if _, err := tls.X509KeyPair([]byte(config.SPCertificatePEMNext), []byte(config.SPPrivateKeyPEM)); err == nil && config.SPCertificatePEM != config.SPCertificatePEMNext {
			config.SPCertificatePEM = config.SPCertificatePEMNext
			config.SPCertificatePEMNext, config.SPPromoteAt = "", ""
			return true, nil
		}
	}
	if config.SPCertificatePEMNext != "" && config.SPPrivateKeyPEMNext == "" {
		config.SPCertificatePEMNext, config.SPPromoteAt = "", ""
		return true, nil
	}
	if config.SPPrivateKeyPEMNext != "" {
		if _, err := tls.X509KeyPair([]byte(config.SPCertificatePEMNext), []byte(config.SPPrivateKeyPEMNext)); err != nil {
			return false, fmt.Errorf("staged SAML SP keypair is invalid: %w", err)
		}
		if config.SPPrivateKeyPEM == config.SPPrivateKeyPEMNext && config.SPCertificatePEM == config.SPCertificatePEMNext {
			config.SPPrivateKeyPEMNext, config.SPCertificatePEMNext, config.SPPromoteAt = "", "", ""
			return true, nil
		}
		promoteAt, err := time.Parse(time.RFC3339, config.SPPromoteAt)
		if err != nil {
			return false, fmt.Errorf("invalid staged SAML promotion time: %w", err)
		}
		if now.Before(promoteAt) {
			return false, nil
		}
		config.SPPrivateKeyPEM = config.SPPrivateKeyPEMNext
		config.SPCertificatePEM = config.SPCertificatePEMNext
		config.SPPrivateKeyPEMNext, config.SPCertificatePEMNext, config.SPPromoteAt = "", "", ""
		return true, nil
	}
	if config.SPCertificatePEM == "" || config.SPPrivateKeyPEM == "" {
		return false, nil
	}
	pair, err := tls.X509KeyPair([]byte(config.SPCertificatePEM), []byte(config.SPPrivateKeyPEM))
	if err != nil {
		return false, fmt.Errorf("current SAML SP keypair is invalid: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false, fmt.Errorf("parse current SAML SP certificate: %w", err)
	}
	window := min(30*24*time.Hour, validity/10)
	if leaf.NotAfter.Sub(now) > window {
		return false, nil
	}
	certificate, privateKey, err := generateSAMLSPKeypair(validity, now)
	if err != nil {
		return false, fmt.Errorf("generate staged SAML SP keypair: %w", err)
	}
	config.SPPrivateKeyPEMNext = privateKey
	config.SPCertificatePEMNext = certificate
	config.SPPromoteAt = now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
	return true, nil
}

func parseSAMLPrivateKey(value string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(value))
	if block == nil {
		return nil, errors.New("private key PEM is invalid")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not RSA")
	}
	return key, nil
}

// EnsureSAMLSPKeypair generates a self-signed SP keypair when neither PEM value is configured.
func EnsureSAMLSPKeypair(config *SAMLConfig) error {
	if config == nil {
		return errors.New("SAML configuration is unavailable")
	}
	if config.SPCertificatePEM != "" || config.SPPrivateKeyPEM != "" {
		return nil
	}
	if config.AutoGenerateCert != nil && !*config.AutoGenerateCert {
		return fmt.Errorf("operator-managed SAML SP certificate and private key are required")
	}
	validityDays := config.CertExpiryDays
	if validityDays <= 0 {
		validityDays = 3650
	}
	certificate, privateKey, err := GenerateSAMLSPKeypair(time.Duration(validityDays) * 24 * time.Hour)
	if err != nil {
		return fmt.Errorf("generate SAML SP keypair: %w", err)
	}
	config.SPCertificatePEM = certificate
	config.SPPrivateKeyPEM = privateKey
	return nil
}

func (s *SAMLServiceProvider) Metadata() (*saml.EntityDescriptor, error) {
	if s == nil || s.SP == nil {
		return nil, errors.New("SAML service provider is unavailable")
	}
	metadata := s.SP.Metadata()
	if s.Config.SPCertificatePEMNext == "" {
		return metadata, nil
	}
	block, _ := pem.Decode([]byte(s.Config.SPCertificatePEMNext))
	if block == nil {
		return nil, errors.New("staged SAML SP certificate PEM is invalid")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, fmt.Errorf("parse staged SAML SP certificate: %w", err)
	}
	if len(metadata.SPSSODescriptors) == 0 {
		return nil, errors.New("SAML metadata has no SP descriptor")
	}
	encoded := base64.StdEncoding.EncodeToString(block.Bytes)
	for _, descriptor := range metadata.SPSSODescriptors {
		for _, key := range descriptor.KeyDescriptors {
			for _, certificate := range key.KeyInfo.X509Data.X509Certificates {
				if certificate.Data == encoded {
					return metadata, nil
				}
			}
		}
	}
	metadata.SPSSODescriptors[0].KeyDescriptors = append(metadata.SPSSODescriptors[0].KeyDescriptors, saml.KeyDescriptor{
		Use:     "signing",
		KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: encoded}}}},
	})
	return metadata, nil
}

func (s *SAMLServiceProvider) Begin(relayState string) (string, string, error) {
	if s == nil || s.SP == nil || len(relayState) < 16 || len(relayState) > 80 || strings.Trim(relayState, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
		return "", "", errors.New("invalid SAML authentication request")
	}
	request, err := s.SP.MakeAuthenticationRequest(s.SP.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", "", err
	}
	redirect, err := request.Redirect(relayState, s.SP)
	if err != nil {
		return "", "", err
	}
	return redirect.String(), request.ID, nil
}

func (s *SAMLServiceProvider) ParseResponse(r *http.Request, requestIDs []string) (*ExternalIdentity, error) {
	if s == nil || s.SP == nil {
		return nil, errors.New("SAML service provider is unavailable")
	}
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	if s.Config.ClockSkew > 0 {
		samlClockSkewMu.Lock()
		previousSkew := saml.MaxClockSkew
		saml.MaxClockSkew = s.Config.ClockSkew
		defer func() { saml.MaxClockSkew = previousSkew; samlClockSkewMu.Unlock() }()
	}
	assertion, err := s.SP.ParseResponse(r, requestIDs)
	if err != nil {
		return nil, err
	}
	claims := make(map[string]any)
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			values := make([]string, 0, len(attribute.Values))
			for _, value := range attribute.Values {
				values = append(values, value.Value)
			}
			claims[attribute.Name] = values
		}
	}
	if assertion.Subject != nil && assertion.Subject.NameID != nil {
		claims["nameid"] = assertion.Subject.NameID.Value
		claims["nameid_format"] = assertion.Subject.NameID.Format
	}
	identity := identityFromClaims(ProviderSAML, s.Provider, claims, s.Config.AttributeMapping)
	identity.Subject = mappedSAMLSubject(assertion, claims, s.Config.AttributeMapping)
	if identity.Subject == "" {
		return nil, ErrSAMLExternalIDUnavailable
	}
	identity.Provider = s.Provider
	return identity, nil
}

func mappedSAMLSubject(assertion *saml.Assertion, claims map[string]any, mapping map[string]string) string {
	if assertion.Subject != nil && assertion.Subject.NameID != nil && assertion.Subject.NameID.Format == string(saml.PersistentNameIDFormat) {
		return assertion.Subject.NameID.Value
	}
	key := mapping["external_id"]
	if key == "" {
		return ""
	}
	value, _ := claims[key].([]string)
	if len(value) == 0 {
		return ""
	}
	return value[0]
}

func SAMLAttributeGroups(claims map[string]any, mapping map[string]string) []string {
	key := mapping["groups"]
	value, _ := claims[key].([]string)
	return append([]string(nil), value...)
}

func (s *SAMLServiceProvider) LogoutURL(nameID string) (string, error) {
	if s == nil || s.SP == nil || !s.Config.SLOEnabled {
		return "", errors.New("SAML single logout is disabled")
	}
	if strings.TrimSpace(nameID) == "" {
		return "", errors.New("SAML NameID is required for logout")
	}
	redirect, err := s.SP.MakeRedirectLogoutRequest(nameID, "")
	if err != nil {
		return "", err
	}
	return redirect.String(), nil
}

func (s *SAMLServiceProvider) ValidateLogoutResponse(r *http.Request) error {
	if s == nil || s.SP == nil || r == nil || !s.Config.SLOEnabled {
		return errors.New("SAML single logout is disabled")
	}
	if err := r.ParseForm(); err != nil {
		return err
	}
	return s.SP.ValidateLogoutResponseRequest(r)
}

func (s *SAMLServiceProvider) ParseLogoutRequest(r *http.Request) (*SAMLLogoutIdentity, error) {
	if s == nil || s.SP == nil || r == nil || r.URL == nil || !s.Config.SLOEnabled || s.SP.SloURL.String() == "" {
		return nil, errors.New("SAML single logout is unavailable")
	}
	form, err := readSAMLRequestForm(r)
	if err != nil {
		return nil, err
	}
	if len(form["SAMLRequest"]) != 1 {
		return nil, errors.New("SAML LogoutRequest must contain exactly one SAMLRequest")
	}
	encoded := form.Get("SAMLRequest")
	if encoded == "" {
		return nil, errors.New("SAML LogoutRequest is missing")
	}
	var message []byte
	switch r.Method {
	case http.MethodGet:
		if err := s.verifyRedirectSignature(r.URL.RawQuery, form); err != nil {
			return nil, fmt.Errorf("verify SAML Redirect binding signature: %w", err)
		}
		message, err = decodeSAMLMessage(encoded, true)
	case http.MethodPost:
		message, err = decodeSAMLMessage(encoded, false)
	default:
		return nil, errors.New("SAML LogoutRequest must use GET or POST")
	}
	if err != nil {
		return nil, fmt.Errorf("decode SAML LogoutRequest: %w", err)
	}
	if len(message) > 1<<20 {
		return nil, errors.New("SAML LogoutRequest exceeds 1 MiB")
	}
	document := etree.NewDocument()
	if err := document.ReadFromBytes(message); err != nil {
		return nil, fmt.Errorf("parse SAML LogoutRequest XML: %w", err)
	}
	root := document.Root()
	if root == nil || root.Tag != "LogoutRequest" || !isSAMLProtocolElement(root) {
		return nil, errors.New("SAML message is not a protocol LogoutRequest")
	}
	if err := ensureUniqueSAMLRequestID(document, root); err != nil {
		return nil, err
	}
	if r.Method == http.MethodPost {
		if err := s.verifyXMLSignature(root); err != nil {
			return nil, fmt.Errorf("verify SAML LogoutRequest signature: %w", err)
		}
	}
	var request saml.LogoutRequest
	if err := xml.Unmarshal(message, &request); err != nil {
		return nil, fmt.Errorf("decode SAML LogoutRequest fields: %w", err)
	}
	if request.ID == "" || request.Version != "2.0" || request.Destination != s.SP.SloURL.String() || request.Issuer == nil || request.Issuer.Value != s.SP.IDPMetadata.EntityID || request.NameID == nil || request.NameID.Value == "" {
		return nil, errors.New("SAML LogoutRequest issuer, destination, version, ID or NameID is invalid")
	}
	now := time.Now()
	skew := s.Config.ClockSkew
	if skew <= 0 {
		skew = 2 * time.Minute
	}
	if request.IssueInstant.IsZero() || request.IssueInstant.After(now.Add(skew)) || now.Sub(request.IssueInstant) > 5*time.Minute+skew {
		return nil, errors.New("SAML LogoutRequest issue time is invalid or expired")
	}
	expires := now.Add(5 * time.Minute)
	if request.NotOnOrAfter != nil {
		if !now.Before(request.NotOnOrAfter.Add(skew)) {
			return nil, errors.New("SAML LogoutRequest is expired")
		}
		expires = request.NotOnOrAfter.Add(skew)
	}
	replayCache := s.ReplayCache
	if replayCache == nil {
		replayCache = s.SP.ReplayCache
	}
	if replayCache == nil {
		return nil, errors.New("SAML LogoutRequest replay protection is unavailable")
	}
	if err := replayCache.Consume(request.ID, expires); err != nil {
		return nil, err
	}
	result := &SAMLLogoutIdentity{RequestID: request.ID, NameID: request.NameID.Value}
	for _, child := range root.ChildElements() {
		if child.Tag == "SessionIndex" && isSAMLProtocolElement(child) {
			if sessionIndex := strings.TrimSpace(child.Text()); sessionIndex != "" {
				result.SessionIndexes = append(result.SessionIndexes, sessionIndex)
			}
		}
	}
	return result, nil
}

func isSAMLProtocolElement(element *etree.Element) bool {
	if element == nil {
		return false
	}
	if element.Space == "urn:oasis:names:tc:SAML:2.0:protocol" {
		return true
	}
	if element.Space != "samlp" {
		return false
	}
	for current := element; current != nil; current = current.Parent() {
		if current.SelectAttrValue("xmlns:samlp", "") == "urn:oasis:names:tc:SAML:2.0:protocol" {
			return true
		}
	}
	return false
}

func (s *SAMLServiceProvider) RedirectLogoutResponse(requestID string) (string, error) {
	if s == nil || s.SP == nil || !s.Config.SLOEnabled || requestID == "" {
		return "", errors.New("SAML single logout is unavailable")
	}
	redirect, err := s.SP.MakeRedirectLogoutResponse(requestID, "")
	if err != nil {
		return "", err
	}
	return redirect.String(), nil
}

func (s *SAMLServiceProvider) PostLogoutResponse(requestID string) ([]byte, error) {
	if s == nil || s.SP == nil || !s.Config.SLOEnabled || requestID == "" {
		return nil, errors.New("SAML single logout is unavailable")
	}
	return s.SP.MakePostLogoutResponse(requestID, "")
}

func (s *SAMLServiceProvider) verifyXMLSignature(root *etree.Element) error {
	if root == nil {
		return errors.New("SAML LogoutRequest root is missing")
	}
	signatureCount := 0
	for _, child := range root.ChildElements() {
		if child.Tag == "Signature" && child.Space == "http://www.w3.org/2000/09/xmldsig#" {
			signatureCount++
		}
	}
	if signatureCount != 1 {
		return errors.New("SAML LogoutRequest must have exactly one direct XML signature")
	}
	var countNestedSignatures func(*etree.Element) int
	countNestedSignatures = func(element *etree.Element) int {
		count := 0
		for _, child := range element.ChildElements() {
			if child.Tag == "Signature" && child.Space == "http://www.w3.org/2000/09/xmldsig#" {
				count++
			}
			count += countNestedSignatures(child)
		}
		return count
	}
	if countNestedSignatures(root) != signatureCount {
		return errors.New("SAML LogoutRequest contains a misplaced XML signature")
	}
	certs, err := s.idpSigningCertificates()
	if err != nil {
		return err
	}
	store := dsig.MemoryX509CertificateStore{Roots: certs}
	validation := dsig.NewDefaultValidationContext(&store)
	validation.IdAttribute = "ID"
	if _, err := validation.Validate(root); err != nil {
		return err
	}
	return nil
}

func (s *SAMLServiceProvider) verifyRedirectSignature(rawQuery string, form url.Values) error {
	if form.Get("Signature") == "" || form.Get("SigAlg") == "" {
		return errors.New("redirect binding signature is required")
	}
	query, err := rawSAMLQueryValues(rawQuery)
	if err != nil {
		return err
	}
	requestValue, hasRequest := query["SAMLRequest"]
	signatureValue, hasSignature := query["Signature"]
	algorithmValue, hasAlgorithm := query["SigAlg"]
	if !hasRequest || !hasSignature || !hasAlgorithm || len(requestValue) != 1 || len(signatureValue) != 1 || len(algorithmValue) != 1 {
		return errors.New("redirect binding signature parameters are incomplete or duplicated")
	}
	signed := "SAMLRequest=" + requestValue[0]
	if relay, exists := query["RelayState"]; exists {
		if len(relay) != 1 {
			return errors.New("redirect binding RelayState is duplicated")
		}
		signed += "&RelayState=" + relay[0]
	}
	signed += "&SigAlg=" + algorithmValue[0]
	sig, err := base64.StdEncoding.DecodeString(form.Get("Signature"))
	if err != nil {
		return errors.New("redirect binding signature encoding is invalid")
	}
	hash, hashID, err := samlRedirectHash(form.Get("SigAlg"))
	if err != nil {
		return err
	}
	if _, err := hash.Write([]byte(signed)); err != nil {
		return err
	}
	digest := hash.Sum(nil)
	certificates, err := s.idpSigningCertificates()
	if err != nil {
		return err
	}
	for _, cert := range certificates {
		switch key := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			if hashID == crypto.SHA1 {
				continue
			}
			if err := rsa.VerifyPKCS1v15(key, hashID, digest, sig); err == nil {
				return nil
			}
		case *ecdsa.PublicKey:
			if hashID == crypto.SHA1 {
				continue
			}
			if ecdsa.VerifyASN1(key, digest, sig) {
				return nil
			}
		}
	}
	return errors.New("redirect binding signature does not match a trusted IdP signing certificate")
}

func (s *SAMLServiceProvider) idpSigningCertificates() ([]*x509.Certificate, error) {
	if s == nil || s.SP == nil || s.SP.IDPMetadata == nil {
		return nil, errors.New("SAML IdP metadata is unavailable")
	}
	certificates := make([]*x509.Certificate, 0)
	for _, descriptor := range s.SP.IDPMetadata.IDPSSODescriptors {
		for _, keyDescriptor := range descriptor.KeyDescriptors {
			if keyDescriptor.Use != "" && keyDescriptor.Use != "signing" {
				continue
			}
			for _, certificate := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(certificate.Data), ""))
				if err != nil {
					return nil, errors.New("SAML IdP signing certificate in metadata is invalid")
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return nil, errors.New("SAML IdP signing certificate in metadata is invalid")
				}
				certificates = append(certificates, cert)
			}
		}
	}
	if len(certificates) == 0 {
		return nil, errors.New("SAML IdP metadata has no signing certificate")
	}
	return certificates, nil
}

func readSAMLRequestForm(r *http.Request) (url.Values, error) {
	var raw string
	switch r.Method {
	case http.MethodGet:
		raw = r.URL.RawQuery
	case http.MethodPost:
		if r.Body == nil {
			return nil, errors.New("SAML LogoutRequest body is missing")
		}
		if r.ContentLength > 1<<20 {
			return nil, errors.New("SAML LogoutRequest form exceeds 1 MiB")
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
		if err != nil {
			return nil, err
		}
		if len(body) > 1<<20 {
			return nil, errors.New("SAML LogoutRequest form exceeds 1 MiB")
		}
		raw = string(body)
	default:
		return nil, errors.New("SAML LogoutRequest must use GET or POST")
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return nil, errors.New("SAML LogoutRequest form is invalid")
	}
	return values, nil
}

func decodeSAMLMessage(encoded string, compressed bool) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if !compressed {
		if len(decoded) > 1<<20 {
			return nil, errors.New("message exceeds 1 MiB")
		}
		return decoded, nil
	}
	reader := flate.NewReader(bytes.NewReader(decoded))
	defer func() { _ = reader.Close() }()
	message, err := io.ReadAll(io.LimitReader(reader, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(message) > 1<<20 {
		return nil, errors.New("inflated message exceeds 1 MiB")
	}
	return message, nil
}

func rawSAMLQueryValues(rawQuery string) (map[string][]string, error) {
	values := make(map[string][]string)
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		name, value, found := strings.Cut(pair, "=")
		if !found {
			value = ""
		}
		decodedName, err := url.QueryUnescape(name)
		if err != nil {
			return nil, err
		}
		if decodedName == "SAMLRequest" || decodedName == "RelayState" || decodedName == "SigAlg" || decodedName == "Signature" {
			values[decodedName] = append(values[decodedName], value)
		}
	}
	return values, nil
}

func samlRedirectHash(algorithm string) (hash.Hash, crypto.Hash, error) {
	switch algorithm {
	case dsig.RSASHA256SignatureMethod, dsig.ECDSASHA256SignatureMethod:
		return sha256.New(), crypto.SHA256, nil
	case dsig.RSASHA384SignatureMethod, dsig.ECDSASHA384SignatureMethod:
		return sha512.New384(), crypto.SHA384, nil
	case dsig.RSASHA512SignatureMethod, dsig.ECDSASHA512SignatureMethod:
		return sha512.New(), crypto.SHA512, nil
	default:
		return nil, 0, errors.New("redirect binding signature algorithm is not allowed")
	}
}

func ensureUniqueSAMLRequestID(document *etree.Document, root *etree.Element) error {
	id := root.SelectAttrValue("ID", "")
	if id == "" {
		return errors.New("SAML LogoutRequest ID is required")
	}
	count := 0
	var visit func(*etree.Element)
	visit = func(element *etree.Element) {
		for _, attribute := range element.Attr {
			if attribute.Key == "ID" && attribute.Value == id {
				count++
			}
		}
		for _, child := range element.ChildElements() {
			visit(child)
		}
	}
	visit(document.Root())
	if count != 1 {
		return errors.New("SAML LogoutRequest contains duplicate ID values")
	}
	return nil
}
