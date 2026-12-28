package urlresolve

import "testing"

func TestNormalizeDomainEntry(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		valid   bool
		changed bool
	}{
		{name: "url with path port and case", input: "https://MyApp.com:8443/path?q=1#top", want: "myapp.com", valid: true, changed: true},
		{name: "plain host with port and trailing dot", input: "MyApp.com.:8080", want: "myapp.com", valid: true, changed: true},
		{name: "path without scheme", input: "MyApp.com/path", want: "myapp.com", valid: true, changed: true},
		{name: "duplicate canonical form", input: "myapp.com", want: "myapp.com", valid: true},
		{name: "unsupported scheme", input: "ftp://myapp.com/path", valid: false},
		{name: "userinfo", input: "https://user@myapp.com/path", valid: false},
		{name: "invalid port", input: "myapp.com:service", valid: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, changed, valid := NormalizeDomainEntry(test.input)
			if got != test.want || valid != test.valid || changed != test.changed {
				t.Fatalf("NormalizeDomainEntry(%q) = (%q, %t, %t), want (%q, %t, %t)", test.input, got, changed, valid, test.want, test.changed, test.valid)
			}
		})
	}
}

func TestResolveHostnameNormalizesDomainEntries(t *testing.T) {
	got, invalid := ResolveHostname("https://MyApp.com:8443/path, myapp.com.", "", "", false, nil)
	if got != "myapp.com" || invalid {
		t.Fatalf("ResolveHostname() = (%q, %t), want (myapp.com, false)", got, invalid)
	}
}
