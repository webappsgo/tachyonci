package identity

import (
	"testing"

	"github.com/supatype/saml"
)

func TestMappedSAMLSubjectUsesOnlyPersistentNameIDOrMappedStableAttribute(t *testing.T) {
	for _, tc := range []struct {
		name    string
		format  string
		value   string
		claims  map[string]any
		mapping map[string]string
		want    string
	}{
		{name: "persistent NameID", format: string(saml.PersistentNameIDFormat), value: "persistent-42", want: "persistent-42"},
		{name: "transient NameID without mapping", format: string(saml.TransientNameIDFormat), value: "temporary", want: ""},
		{name: "email NameID without mapping", format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", value: "person@example.test", want: ""},
		{name: "mapped stable attribute", format: string(saml.TransientNameIDFormat), value: "temporary", claims: map[string]any{"stable_key": []string{"directory-42"}}, mapping: map[string]string{"external_id": "stable_key"}, want: "directory-42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertion := &saml.Assertion{Subject: &saml.Subject{NameID: &saml.NameID{Format: tc.format, Value: tc.value}}}
			if got := mappedSAMLSubject(assertion, tc.claims, tc.mapping); got != tc.want {
				t.Fatalf("mappedSAMLSubject() = %q, want %q", got, tc.want)
			}
		})
	}
}
