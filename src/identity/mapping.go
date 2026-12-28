package identity

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
)

func ResolveGroupMapping(groups, adminGroups []string, roleMapping map[string][]string) (bool, string) {
	groupSet := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		groupSet[group] = struct{}{}
	}
	admin := intersects(groupSet, adminGroups)
	for _, role := range []string{"admin", "moderator", "user"} {
		if intersects(groupSet, roleMapping[role]) {
			return admin, role
		}
	}
	return admin, "user"
}

func NormalizeUsernameCandidate(candidate string) string {
	candidate = strings.TrimSpace(candidate)
	candidate = strings.TrimPrefix(candidate, "@")
	if at := strings.IndexByte(candidate, '@'); at >= 0 {
		candidate = candidate[:at]
	}
	return candidate
}

func SuggestUsername(base string, available func(string) bool) (string, error) {
	base = NormalizeUsernameCandidate(base)
	if base == "" || available == nil {
		return "", fmt.Errorf("username suggestion requires a base and availability check")
	}
	for attempt := 0; attempt < 32; attempt++ {
		length, err := rand.Int(rand.Reader, big.NewInt(3))
		if err != nil {
			return "", err
		}
		digits := 2 + int(length.Int64())
		suffix, err := rand.Int(rand.Reader, new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil))
		if err != nil {
			return "", err
		}
		candidate := fmt.Sprintf("%s%0*d", base, digits, suffix.Int64())
		if available(candidate) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("could not find an available username suggestion")
}

func intersects(groups map[string]struct{}, configured []string) bool {
	for _, group := range configured {
		if _, ok := groups[group]; ok {
			return true
		}
	}
	return false
}
