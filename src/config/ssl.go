package config

import (
	"fmt"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

// SaveServerSSLSettings persists listener and ACME settings while storing DNS
// credentials only in the encrypted secrets file.
func SaveServerSSLSettings(enabled bool, domains []string, letsEncrypt TLSLetsEncryptConfig, encryptionKey string) error {
	normalizedDomains := make([]string, 0, len(domains))
	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		if len(domain) > 253 || strings.ContainsAny(domain, "/\\\r\n\x00 \t") {
			return fmt.Errorf("invalid server FQDN")
		}
		normalizedDomains = append(normalizedDomains, domain)
	}
	if len(normalizedDomains) > 20 {
		return fmt.Errorf("too many server FQDNs")
	}
	letsEncrypt.Challenge = strings.ToLower(strings.TrimSpace(letsEncrypt.Challenge))
	if letsEncrypt.Challenge == "" {
		letsEncrypt.Challenge = "http-01"
	}
	if letsEncrypt.Challenge != "http-01" && letsEncrypt.Challenge != "tls-alpn-01" && letsEncrypt.Challenge != "dns-01" {
		return fmt.Errorf("unsupported TLS challenge type")
	}
	letsEncrypt.Email = strings.TrimSpace(letsEncrypt.Email)
	letsEncrypt.DNSProvider = strings.ToLower(strings.TrimSpace(letsEncrypt.DNSProvider))
	if letsEncrypt.Challenge == "dns-01" && letsEncrypt.Enabled && letsEncrypt.DNSProvider == "" {
		return fmt.Errorf("DNS provider is required for DNS-01")
	}
	if err := SaveTLSLetsEncryptCredentials(letsEncrypt.DNSCredentials, encryptionKey); err != nil {
		return err
	}

	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root, err := readYAMLDocument(path)
	if err != nil {
		return err
	}
	rootNode := root.Content[0]
	server := yamlMappingChild(rootNode, "server")
	setYAMLMappingValue(server, "fqdn", yamlScalar("!!str", strings.Join(normalizedDomains, ",")))
	ssl := yamlMappingChild(rootNode, "ssl")
	setYAMLMappingValue(ssl, "enabled", yamlScalar("!!bool", fmt.Sprintf("%t", enabled)))
	letsencrypt := yamlMappingChild(ssl, "letsencrypt")
	setYAMLMappingValue(letsencrypt, "enabled", yamlScalar("!!bool", fmt.Sprintf("%t", letsEncrypt.Enabled)))
	setYAMLMappingValue(letsencrypt, "challenge", yamlScalar("!!str", letsEncrypt.Challenge))
	setYAMLMappingValue(letsencrypt, "email", yamlScalar("!!str", letsEncrypt.Email))
	setYAMLMappingValue(letsencrypt, "dns_provider", yamlScalar("!!str", letsEncrypt.DNSProvider))
	yamlMappingDelete(letsencrypt, "dns_credentials")
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, encoded)
}
