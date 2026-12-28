package i18n

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

var interpolationPattern = regexp.MustCompile(`\{([a-zA-Z][a-zA-Z0-9_]*)\}`)

func TestLocalesFS(t *testing.T) {
	files, err := fs.Glob(localeFS, "locales/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 6 {
		t.Fatalf("embedded locale file count = %d, want at least the six required locales", len(files))
	}
	fileCodes := make(map[string]bool, len(files))
	for _, name := range files {
		code := strings.TrimSuffix(strings.TrimPrefix(name, "locales/"), ".json")
		fileCodes[code] = true
	}
	for _, code := range []string{"en", "es", "fr", "de", "it", "ar"} {
		if !fileCodes[code] {
			t.Errorf("required locale %q is not embedded", code)
		}
	}
	registry := SupportedLocales()
	if len(registry) != len(fileCodes) {
		t.Fatalf("registered locale count = %d, embedded file count = %d", len(registry), len(fileCodes))
	}
	wantPluralCategories := map[string][]string{
		"en": {"one", "other"}, "es": {"one", "other"}, "fr": {"one", "other"},
		"de": {"one", "other"}, "it": {"one", "many", "other"},
		"ar": {"zero", "one", "two", "few", "many", "other"},
	}
	for _, locale := range registry {
		if !fileCodes[locale.Language] {
			t.Errorf("locale registry contains %q without an embedded file", locale.Language)
		}
		if !fileCodes[locale.Language] || locale.Name == "" || locale.NativeName == "" || locale.Version == "" {
			t.Errorf("locale %q has incomplete metadata: %+v", locale.Language, locale)
		}
		if locale.Direction != "ltr" && locale.Direction != "rtl" {
			t.Errorf("locale %q has invalid direction %q", locale.Language, locale.Direction)
		}
		if expected, required := wantPluralCategories[locale.Language]; required && !reflect.DeepEqual(locale.PluralCategories, expected) {
			t.Errorf("locale %q plural categories = %v, want %v", locale.Language, locale.PluralCategories, expected)
		} else if !required && len(locale.PluralCategories) == 0 {
			t.Errorf("locale %q has no registered plural categories", locale.Language)
		}
	}
	if Direction("ar") != "rtl" || Direction("en") != "ltr" {
		t.Fatalf("locale directions: ar=%q en=%q", Direction("ar"), Direction("en"))
	}
}

func TestKeyConsistency(t *testing.T) {
	pluralCategories := make(map[string][]string)
	for _, locale := range SupportedLocales() {
		pluralCategories[locale.Language] = locale.PluralCategories
	}
	files, err := fs.Glob(localeFS, "locales/*.json")
	if err != nil {
		t.Fatal(err)
	}
	var english map[string]any
	var englishKeys []string
	var englishPlaceholders map[string][]string
	for _, name := range files {
		data, err := localeFS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]any
		if err := json.Unmarshal(data, &document); err != nil {
			t.Fatalf("decode %s: %v", name, err)
		}
		meta, ok := document["meta"].(map[string]any)
		if !ok {
			t.Fatalf("decode %s: locale metadata is missing", name)
		}
		language, ok := meta["language"].(string)
		if !ok || len(pluralCategories[language]) == 0 {
			t.Fatalf("decode %s: plural categories are not registered for %q", name, language)
		}
		delete(document, "meta")
		keys, placeholders, err := collectMessages(document, pluralCategories[language])
		if err != nil {
			t.Fatalf("validate %s: %v", name, err)
		}
		if english == nil && strings.HasSuffix(name, "/en.json") {
			english, englishKeys, englishPlaceholders = document, keys, placeholders
			continue
		}
		if english != nil && !reflect.DeepEqual(englishKeys, keys) {
			t.Errorf("%s message keys differ from en.json\nmissing/extra keys: got %v; want %v", name, keys, englishKeys)
		}
		if english != nil && !reflect.DeepEqual(englishPlaceholders, placeholders) {
			t.Errorf("%s interpolation variables differ from en.json", name)
		}
	}
	if english == nil {
		t.Fatal("en.json is missing")
	}
	for _, name := range files {
		if strings.HasSuffix(name, "/en.json") {
			continue
		}
		data, err := localeFS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]any
		if err := json.Unmarshal(data, &document); err != nil {
			t.Fatal(err)
		}
		meta, ok := document["meta"].(map[string]any)
		if !ok {
			t.Fatalf("decode %s: locale metadata is missing", name)
		}
		language, ok := meta["language"].(string)
		if !ok || len(pluralCategories[language]) == 0 {
			t.Fatalf("decode %s: plural categories are not registered for %q", name, language)
		}
		delete(document, "meta")
		keys, placeholders, err := collectMessages(document, pluralCategories[language])
		if err != nil {
			t.Fatalf("validate %s: %v", name, err)
		}
		if !reflect.DeepEqual(englishKeys, keys) {
			t.Errorf("%s message keys differ from en.json", name)
		}
		if !reflect.DeepEqual(englishPlaceholders, placeholders) {
			t.Errorf("%s interpolation variables differ from en.json", name)
		}
	}
}

func TestTranslationFallbackAndLanguageSelection(t *testing.T) {
	if got := T("es-MX", "admin.allowlist.title"); got != "Lista de permitidos" {
		t.Fatalf("Spanish translation = %q", got)
	}
	if got := T("zz", "admin.allowlist.title"); got != "Allowlist" {
		t.Fatalf("unsupported language fallback = %q", got)
	}
	if got := T("en", "missing.translation.key"); got != "" {
		t.Fatalf("missing translation key leaked as %q", got)
	}
	if got := AcceptLanguage("de;q=0.7, fr-CA;q=0.9, en;q=0.1"); got != "fr" {
		t.Fatalf("Accept-Language = %q, want fr", got)
	}
}

func TestFormatTimeInZoneUsesLocaleLayoutAndRequestedZone(t *testing.T) {
	value := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	formatted := FormatTimeInZone(value, "en", "America/New_York")
	if !strings.Contains(formatted, "07:00:00 EST") {
		t.Fatalf("FormatTimeInZone() = %q, want New York local time", formatted)
	}
}

func TestFormatDateInZoneUsesLocaleDateLayoutAndDigits(t *testing.T) {
	value := time.Date(2026, time.October, 1, 12, 0, 0, 0, time.UTC)
	if got := FormatDateInZone(value, "fr", "UTC"); got != "01/10/2026" {
		t.Fatalf("French date = %q, want 01/10/2026", got)
	}
	dateOnly := time.Date(2026, time.October, 1, 0, 0, 0, 0, time.UTC)
	if got := FormatDateInZone(dateOnly, "fr", "America/New_York"); got != "01/10/2026" {
		t.Fatalf("French date-only value shifted by timezone = %q, want 01/10/2026", got)
	}
	if got := FormatDateInZone(value, "ar", "UTC"); got != "٠١/١٠/٢٠٢٦" {
		t.Fatalf("Arabic date = %q, want localized Arabic-Indic digits", got)
	}
}

func TestFormatTimeWithPreferencesAppliesDateAndTimeFormats(t *testing.T) {
	value := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	if got := FormatTimeWithPreferences(value, "en", "UTC", "YYYY-MM-DD", "24h"); got != "2026-12-04 12:00" {
		t.Fatalf("ISO date and 24-hour time = %q", got)
	}
	if got := FormatTimeWithPreferences(value, "en", "UTC", "DD/MM/YYYY", "12h"); got != "04/12/2026 12:00 PM" {
		t.Fatalf("day-first date and 12-hour time = %q", got)
	}
}

func collectMessages(document map[string]any, requiredPluralCategories []string) ([]string, map[string][]string, error) {
	keys := make([]string, 0)
	placeholders := make(map[string][]string)
	var walk func(string, any) error
	walk = func(prefix string, value any) error {
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) == "" {
				return fs.ErrInvalid
			}
			keys = append(keys, prefix)
			matches := interpolationPattern.FindAllStringSubmatch(typed, -1)
			for _, match := range matches {
				placeholders[prefix] = append(placeholders[prefix], match[1])
			}
			sort.Strings(placeholders[prefix])
		case map[string]any:
			if strings.HasPrefix(prefix, "plurals.") && stringValuesOnly(typed) {
				pluralPlaceholders, err := collectPluralMessage(prefix, typed, requiredPluralCategories)
				if err != nil {
					return err
				}
				keys = append(keys, prefix)
				placeholders[prefix] = pluralPlaceholders
				return nil
			}
			for key, nested := range typed {
				child := key
				if prefix != "" {
					child = prefix + "." + key
				}
				if err := walk(child, nested); err != nil {
					return err
				}
			}
		default:
			return fs.ErrInvalid
		}
		return nil
	}
	if err := walk("", document); err != nil {
		return nil, nil, err
	}
	sort.Strings(keys)
	return keys, placeholders, nil
}

func stringValuesOnly(value map[string]any) bool {
	if len(value) == 0 {
		return false
	}
	for _, nested := range value {
		if _, ok := nested.(string); !ok {
			return false
		}
	}
	return true
}

func collectPluralMessage(prefix string, message map[string]any, requiredCategories []string) ([]string, error) {
	allowed := map[string]bool{"zero": true, "one": true, "two": true, "few": true, "many": true, "other": true}
	required := make(map[string]bool, len(requiredCategories))
	for _, category := range requiredCategories {
		required[category] = true
	}
	for category := range message {
		if !allowed[category] || !required[category] && category != "zero" {
			return nil, fmt.Errorf("%s has unsupported plural category %q", prefix, category)
		}
	}
	for category := range required {
		if _, ok := message[category]; !ok {
			return nil, fmt.Errorf("%s is missing required plural category %q", prefix, category)
		}
	}
	var expectedPlaceholders []string
	for category, raw := range message {
		text, ok := raw.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return nil, fmt.Errorf("%s has an empty or invalid %q plural message", prefix, category)
		}
		matches := interpolationPattern.FindAllStringSubmatch(text, -1)
		categoryPlaceholders := make([]string, 0, len(matches))
		for _, match := range matches {
			if match[1] != "count" {
				categoryPlaceholders = append(categoryPlaceholders, match[1])
			}
		}
		sort.Strings(categoryPlaceholders)
		if expectedPlaceholders == nil {
			expectedPlaceholders = categoryPlaceholders
		} else if !reflect.DeepEqual(expectedPlaceholders, categoryPlaceholders) {
			return nil, fmt.Errorf("%s has inconsistent interpolation variables across plural categories", prefix)
		}
	}
	return expectedPlaceholders, nil
}
