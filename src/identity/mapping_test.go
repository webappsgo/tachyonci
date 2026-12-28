package identity

import (
	"regexp"
	"testing"
)

func TestResolveGroupMappingUsesAdminGroupsAndRolePrecedence(t *testing.T) {
	admin, role := ResolveGroupMapping(
		[]string{"engineering", "moderators", "server-admins"},
		[]string{"server-admins"},
		map[string][]string{
			"admin":     {"engineering"},
			"moderator": {"moderators"},
			"user":      {"engineering"},
		},
	)
	if !admin || role != "admin" {
		t.Fatalf("group mapping got admin=%t role=%q", admin, role)
	}
}

func TestUsernameNormalizationAndSuggestion(t *testing.T) {
	if got := NormalizeUsernameCandidate("  @person@example.com  "); got != "person" {
		t.Fatalf("normalized username = %q", got)
	}
	got, err := SuggestUsername("person@example.com", func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if matched, _ := regexp.MatchString(`^person[0-9]{2,4}$`, got); !matched {
		t.Fatalf("suggested username has unexpected form: %q", got)
	}
}
