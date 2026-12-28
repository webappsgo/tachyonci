package config

import (
	"fmt"
	"log/slog"
	"strings"

	"gopkg.in/yaml.v3"
)

// ColorPreference accepts YAML strings and boolean scalar spellings.
type ColorPreference string

func (value *ColorPreference) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || (node.Tag != "!!str" && node.Tag != "!!bool" && node.Tag != "!!int") {
		slog.Warn("invalid color preference; using default", "setting", "output.color", "default", "auto")
		*value = "auto"
		return nil
	}
	*value = ColorPreference(node.Value)
	return nil
}

// BoolPreference records a valid optional boolean YAML setting.
type BoolPreference struct {
	Value bool
	Set   bool
}

func (value *BoolPreference) UnmarshalYAML(node *yaml.Node) error {
	*value = BoolPreference{}
	if node.Tag == "!!null" {
		return nil
	}
	if node.Kind != yaml.ScalarNode || (node.Tag != "!!str" && node.Tag != "!!bool" && node.Tag != "!!int") {
		slog.Warn("invalid boolean preference; using automatic default", "setting", "output.emoji")
		return nil
	}
	parsed, err := ParseBool(node.Value, false)
	if err != nil {
		slog.Warn("invalid boolean preference; using automatic default", "setting", "output.emoji")
		return nil
	}
	value.Value = parsed
	value.Set = true
	return nil
}

// Pointer returns a copy of the configured value, or nil when unset.
func (value BoolPreference) Pointer() *bool {
	if !value.Set {
		return nil
	}
	copy := value.Value
	return &copy
}

// truthyValues enumerates every accepted true spelling (case-insensitive).
var truthyValues = map[string]bool{
	"1": true, "y": true, "t": true,
	"yes": true, "true": true, "on": true, "ok": true,
	"enable": true, "enabled": true,
	"yep": true, "yup": true, "yeah": true,
	"aye": true, "si": true, "oui": true, "da": true, "hai": true,
	"affirmative": true, "accept": true, "allow": true, "grant": true,
	"sure": true, "totally": true,
}

// falsyValues enumerates every accepted false spelling (case-insensitive).
var falsyValues = map[string]bool{
	"0": true, "n": true, "f": true,
	"no": true, "false": true, "off": true,
	"disable": true, "disabled": true,
	"nope": true, "nah": true, "nay": true,
	"nein": true, "non": true, "niet": true, "iie": true, "lie": true,
	"negative": true, "reject": true, "block": true, "revoke": true,
	"deny": true, "never": true, "noway": true,
}

// ParseBool parses a string into a boolean using truthy/falsy values.
// Returns the parsed value and nil on success.
// Returns false and an error for invalid values.
// Empty string returns the provided default value.
func ParseBool(s string, defaultVal bool) (bool, error) {
	s = strings.TrimSpace(strings.ToLower(s))

	if s == "" {
		return defaultVal, nil
	}

	if truthyValues[s] {
		return true, nil
	}

	if falsyValues[s] {
		return false, nil
	}

	return false, fmt.Errorf("invalid boolean value: %q", s)
}

// NormalizeColor accepts auto or any documented truthy/falsy value.
func NormalizeColor(value string) (string, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" || value == "auto" {
		return "auto", nil
	}
	enabled, err := ParseBool(value, false)
	if err != nil {
		return "", fmt.Errorf("invalid color value: %q", value)
	}
	if enabled {
		return "on", nil
	}
	return "off", nil
}

// NormalizeColorOrDefault uses auto for invalid configuration input.
func NormalizeColorOrDefault(name, value string) string {
	normalized, err := NormalizeColor(value)
	if err != nil {
		slog.Warn("invalid color preference; using default", "setting", name, "default", "auto")
		return "auto"
	}
	return normalized
}

// MustParseBool parses a string into a boolean, panics on invalid value.
// Use only during initialization where invalid config should halt startup.
func MustParseBool(s string, defaultVal bool) bool {
	val, err := ParseBool(s, defaultVal)
	if err != nil {
		panic(err)
	}
	return val
}

// IsTruthy returns true if the string is a truthy value.
// Returns false for empty, invalid, or falsy values (no error).
func IsTruthy(s string) bool {
	return truthyValues[strings.TrimSpace(strings.ToLower(s))]
}

// IsFalsy returns true if the string is a falsy value.
// Returns false for empty, invalid, or truthy values (no error).
func IsFalsy(s string) bool {
	return falsyValues[strings.TrimSpace(strings.ToLower(s))]
}
