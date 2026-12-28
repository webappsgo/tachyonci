package identity

import (
	"errors"

	credentials "github.com/webappsgo/tachyonci/src/credential"
)

func EncryptProviderSecrets(provider Provider, encryptor *credentials.Encryptor) (Provider, error) {
	if encryptor == nil {
		return Provider{}, errors.New("provider secret encryption is unavailable")
	}
	provider = cloneProvider(provider)
	var err error
	if provider.OIDC != nil && provider.OIDC.ClientSecret != "" {
		provider.OIDC.ClientSecret, err = encryptor.Encrypt(provider.OIDC.ClientSecret)
		if err != nil {
			return Provider{}, err
		}
	}
	if provider.LDAP != nil && provider.LDAP.BindPassword != "" {
		provider.LDAP.BindPassword, err = encryptor.Encrypt(provider.LDAP.BindPassword)
		if err != nil {
			return Provider{}, err
		}
	}
	if provider.SAML != nil && provider.SAML.SPPrivateKeyPEM != "" {
		provider.SAML.SPPrivateKeyPEM, err = encryptor.Encrypt(provider.SAML.SPPrivateKeyPEM)
		if err != nil {
			return Provider{}, err
		}
	}
	if provider.SAML != nil && provider.SAML.SPPrivateKeyPEMNext != "" {
		provider.SAML.SPPrivateKeyPEMNext, err = encryptor.Encrypt(provider.SAML.SPPrivateKeyPEMNext)
		if err != nil {
			return Provider{}, err
		}
	}
	return provider, nil
}

func DecryptProviderSecrets(provider Provider, encryptor *credentials.Encryptor) (Provider, error) {
	if encryptor == nil {
		return Provider{}, errors.New("provider secret decryption is unavailable")
	}
	provider = cloneProvider(provider)
	var err error
	if provider.OIDC != nil && provider.OIDC.ClientSecret != "" {
		provider.OIDC.ClientSecret, err = encryptor.Decrypt(provider.OIDC.ClientSecret)
		if err != nil {
			return Provider{}, err
		}
	}
	if provider.LDAP != nil && provider.LDAP.BindPassword != "" {
		provider.LDAP.BindPassword, err = encryptor.Decrypt(provider.LDAP.BindPassword)
		if err != nil {
			return Provider{}, err
		}
	}
	if provider.SAML != nil && provider.SAML.SPPrivateKeyPEM != "" {
		provider.SAML.SPPrivateKeyPEM, err = encryptor.Decrypt(provider.SAML.SPPrivateKeyPEM)
		if err != nil {
			return Provider{}, err
		}
	}
	if provider.SAML != nil && provider.SAML.SPPrivateKeyPEMNext != "" {
		provider.SAML.SPPrivateKeyPEMNext, err = encryptor.Decrypt(provider.SAML.SPPrivateKeyPEMNext)
		if err != nil {
			return Provider{}, err
		}
	}
	return provider, nil
}

func PublicProvider(provider Provider) Provider {
	provider = cloneProvider(provider)
	if provider.OIDC != nil {
		provider.OIDC.ClientSecret = ""
	}
	if provider.LDAP != nil {
		provider.LDAP.BindPassword = ""
	}
	if provider.SAML != nil {
		provider.SAML.SPPrivateKeyPEM = ""
		provider.SAML.SPPrivateKeyPEMNext = ""
	}
	return provider
}

func cloneProvider(provider Provider) Provider {
	if provider.OIDC != nil {
		copy := *provider.OIDC
		copy.Scopes = append([]string(nil), provider.OIDC.Scopes...)
		copy.ClaimsMapping = cloneStringMap(provider.OIDC.ClaimsMapping)
		provider.OIDC = &copy
	}
	if provider.LDAP != nil {
		copy := *provider.LDAP
		copy.FailoverServers = append([]string(nil), provider.LDAP.FailoverServers...)
		copy.Attributes = cloneStringMap(provider.LDAP.Attributes)
		provider.LDAP = &copy
	}
	if provider.SAML != nil {
		copy := *provider.SAML
		copy.AttributeMapping = cloneStringMap(provider.SAML.AttributeMapping)
		provider.SAML = &copy
	}
	provider.AdminGroups = append([]string(nil), provider.AdminGroups...)
	if provider.RoleMapping != nil {
		provider.RoleMapping = make(map[string][]string, len(provider.RoleMapping))
		for role, groups := range provider.RoleMapping {
			provider.RoleMapping[role] = append([]string(nil), groups...)
		}
	}
	return provider
}

func cloneStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	clone := make(map[string]string, len(values))
	for key, value := range values {
		clone[key] = value
	}
	return clone
}
