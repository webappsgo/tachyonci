package i18n

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

//go:embed locales/*.json
var localeFS embed.FS

// Locale describes a language embedded in the application.
type Locale struct {
	Language         string   `json:"language"`
	Name             string   `json:"name"`
	NativeName       string   `json:"native_name"`
	Direction        string   `json:"direction"`
	PluralCategories []string `json:"plural_categories"`
	Version          string   `json:"version"`
}

type bundle struct {
	meta     Locale
	messages map[string]any
}

type languageContextKey struct{}

// WithLanguage stores a normalized language in request context for handlers
// and server-rendered templates.
func WithLanguage(ctx context.Context, lang string) context.Context {
	return context.WithValue(ctx, languageContextKey{}, Normalize(lang))
}

// LangFromRequest returns the language selected by middleware or resolves the
// query, cookie, and Accept-Language fallbacks in that order.
func LangFromRequest(r *http.Request) string {
	if r == nil {
		return Normalize("en")
	}
	if lang, ok := r.Context().Value(languageContextKey{}).(string); ok && lang != "" {
		return Normalize(lang)
	}
	if query := r.URL.Query().Get("lang"); query != "" {
		return Normalize(query)
	}
	if cookie, err := r.Cookie("lang"); err == nil {
		if lang, ok := supportedLocale(cookie.Value); ok {
			return lang
		}
	}
	return AcceptLanguage(r.Header.Get("Accept-Language"))
}

// AcceptLanguage selects the highest-quality embedded locale from a request
// header, falling back to English when none is supported.
func AcceptLanguage(header string) string {
	type candidate struct {
		language string
		quality  float64
	}
	items := strings.Split(header, ",")
	preferences := make([]candidate, 0, len(items))
	for _, item := range items {
		parts := strings.Split(strings.TrimSpace(item), ";")
		lang := strings.TrimSpace(parts[0])
		quality := 1.0
		for _, parameter := range parts[1:] {
			key, value, found := strings.Cut(strings.TrimSpace(parameter), "=")
			if found && strings.EqualFold(key, "q") {
				if _, err := fmt.Sscanf(value, "%f", &quality); err != nil || quality < 0 || quality > 1 {
					quality = 0
				}
			}
		}
		preferences = append(preferences, candidate{language: lang, quality: quality})
	}
	sort.SliceStable(preferences, func(i, j int) bool { return preferences[i].quality > preferences[j].quality })
	for _, preference := range preferences {
		if preference.quality > 0 && preference.language != "*" {
			if lang, ok := supportedLocale(preference.language); ok {
				return lang
			}
		}
	}
	return Normalize("en")
}

var (
	loadOnce sync.Once
	locales  map[string]bundle
)

func load() {
	locales = make(map[string]bundle)
	files, err := fs.Glob(localeFS, "locales/*.json")
	if err != nil {
		return
	}
	for _, name := range files {
		data, err := localeFS.ReadFile(name)
		if err != nil {
			continue
		}
		var document map[string]any
		if json.Unmarshal(data, &document) != nil {
			continue
		}
		metaMap, ok := document["meta"].(map[string]any)
		if !ok {
			continue
		}
		meta := Locale{
			Language:         stringValue(metaMap["language"]),
			Name:             stringValue(metaMap["name"]),
			NativeName:       stringValue(metaMap["native_name"]),
			Direction:        stringValue(metaMap["direction"]),
			PluralCategories: stringSlice(metaMap["plural_categories"]),
			Version:          stringValue(metaMap["version"]),
		}
		if meta.Language == "" || meta.Language != path.Base(name[:len(name)-len(path.Ext(name))]) {
			continue
		}
		delete(document, "meta")
		locales[meta.Language] = bundle{meta: meta, messages: document}
	}
}

func stringSlice(value any) []string {
	items, _ := value.([]any)
	result := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			result = append(result, text)
		}
	}
	return result
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

// Normalize returns the best embedded language for a locale tag.
func Normalize(lang string) string {
	loadOnce.Do(load)
	if normalized, ok := supportedLocaleLoaded(lang); ok {
		return normalized
	}
	if _, ok := locales["en"]; ok {
		return "en"
	}
	return ""
}

func supportedLocale(lang string) (string, bool) {
	loadOnce.Do(load)
	return supportedLocaleLoaded(lang)
}

func supportedLocaleLoaded(lang string) (string, bool) {
	lang = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(lang), "_", "-"))
	if _, ok := locales[lang]; ok {
		return lang, true
	}
	if base, _, found := strings.Cut(lang, "-"); found {
		if _, ok := locales[base]; ok {
			return base, true
		}
	}
	return "", false
}

// T returns a translated message, falling back to English when the active
// locale does not contain the key. Unknown keys return an empty string so
// internal translation keys never leak into rendered UI.
func T(lang, key string) string {
	loadOnce.Do(load)
	lang = Normalize(lang)
	if value, ok := lookup(locales[lang].messages, key); ok {
		return value
	}
	if lang != "en" {
		if value, ok := lookup(locales["en"].messages, key); ok {
			return value
		}
	}
	return ""
}

// TranslateFormat substitutes named values without treating translated text
// as a format string.
func TranslateFormat(lang, key string, values map[string]string) string {
	text := T(lang, key)
	for name, value := range values {
		text = strings.ReplaceAll(text, "{"+name+"}", value)
	}
	return text
}

var pluralCategoryNames = map[plural.Form]string{
	plural.Zero:  "zero",
	plural.One:   "one",
	plural.Two:   "two",
	plural.Few:   "few",
	plural.Many:  "many",
	plural.Other: "other",
}

// TranslatePlural chooses the locale's CLDR cardinal category for a message
// stored as an object with category names under its translation key.
func TranslatePlural(lang, key string, count int) string {
	loadOnce.Do(load)
	lang = Normalize(lang)
	forms, ok := lookupObject(locales[lang].messages, key)
	if !ok {
		if lang != "en" {
			forms, ok = lookupObject(locales["en"].messages, key)
		}
		if !ok {
			return ""
		}
	}
	if count == 0 {
		if text, ok := forms["zero"].(string); ok && text != "" {
			return text
		}
	}
	tag, err := language.Parse(lang)
	if err != nil {
		tag = language.English
	}
	form := plural.Cardinal.MatchPlural(tag, count, 0, 0, 0, 0)
	category := pluralCategoryNames[form]
	if text, ok := forms[category].(string); ok && text != "" {
		return strings.ReplaceAll(text, "{count}", message.NewPrinter(tag).Sprintf("%d", count))
	}
	text, _ := forms["other"].(string)
	return strings.ReplaceAll(text, "{count}", message.NewPrinter(tag).Sprintf("%d", count))
}

func lookupObject(messages map[string]any, key string) (map[string]any, bool) {
	var current any = messages
	for _, part := range strings.Split(key, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[part]
		if !ok {
			return nil, false
		}
	}
	object, ok := current.(map[string]any)
	return object, ok
}

// FormatTime applies the locale's Go reference-time layout and substitutes
// translated day-period labels and localized digits when present.
func FormatTime(value time.Time, lang string) string {
	return FormatTimeInZone(value, lang, "UTC")
}

// FormatTimeInZone formats a timestamp using the locale layout and an explicit IANA time zone.
func FormatTimeInZone(value time.Time, lang, zone string) string {
	return FormatTimeWithPreferences(value, lang, zone, "auto", "auto")
}

// FormatTimeWithPreferences formats a timestamp with account display preferences.
func FormatTimeWithPreferences(value time.Time, lang, zone, dateFormat, timeFormat string) string {
	value = value.UTC()
	if location, err := time.LoadLocation(zone); err == nil {
		value = value.In(location)
	}
	layout := preferredLayout(T(lang, "format.date"), dateFormat, true) + " " + preferredLayout(T(lang, "format.time"), timeFormat, false)
	if dateFormat == "auto" && timeFormat == "auto" {
		layout = T(lang, "format.datetime")
	}
	if layout == "" {
		return value.Format(time.RFC3339)
	}
	formatted := value.Format(layout)
	formatted = strings.ReplaceAll(formatted, "AM", T(lang, "format.am"))
	formatted = strings.ReplaceAll(formatted, "PM", T(lang, "format.pm"))
	return localizeDigits(formatted, lang)
}

func preferredLayout(localeLayout, preference string, date bool) string {
	switch preference {
	case "YYYY-MM-DD":
		return "2006-01-02"
	case "MM/DD/YYYY":
		return "01/02/2006"
	case "DD/MM/YYYY":
		return "02/01/2006"
	case "12h":
		return "3:04 PM"
	case "24h":
		return "15:04"
	default:
		if localeLayout != "" {
			return localeLayout
		}
		if date {
			return "2006-01-02"
		}
		return "15:04"
	}
}

// FormatDateInZone formats a date-only value without shifting its calendar day.
func FormatDateInZone(value time.Time, lang, _ string) string {
	return FormatDateWithPreference(value, lang, "auto")
}

// FormatDateWithPreference formats a calendar date with an account preference.
func FormatDateWithPreference(value time.Time, lang, preference string) string {
	layout := preferredLayout(T(lang, "format.date"), preference, true)
	return localizeDigits(value.Format(layout), lang)
}

func localizeDigits(formatted, lang string) string {
	digits := []rune(T(lang, "format.digits"))
	if len(digits) == 10 {
		var result strings.Builder
		for _, char := range formatted {
			if char >= '0' && char <= '9' {
				result.WriteRune(digits[char-'0'])
			} else {
				result.WriteRune(char)
			}
		}
		formatted = result.String()
	}
	return formatted
}

// FormatNumber uses the locale's CLDR formatting rules.
func FormatNumber(value float64, lang string) string {
	lang = Normalize(lang)
	tag, err := language.Parse(lang)
	if err != nil {
		tag = language.English
	}
	return message.NewPrinter(tag).Sprintf("%.2f", value)
}

// Direction reports the text direction declared by the selected locale.
func Direction(lang string) string {
	loadOnce.Do(load)
	lang = Normalize(lang)
	if locale, ok := locales[lang]; ok && (locale.meta.Direction == "ltr" || locale.meta.Direction == "rtl") {
		return locale.meta.Direction
	}
	return "ltr"
}

// SupportedLocales returns the embedded locale registry in language-code order.
func SupportedLocales() []Locale {
	loadOnce.Do(load)
	result := make([]Locale, 0, len(locales))
	for _, locale := range locales {
		result = append(result, locale.meta)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Language < result[j].Language })
	return result
}

// LocaleFile returns the embedded JSON document for a supported language tag.
func LocaleFile(lang string) ([]byte, bool) {
	loadOnce.Do(load)
	code, ok := supportedLocaleLoaded(lang)
	if !ok {
		return nil, false
	}
	data, err := localeFS.ReadFile("locales/" + code + ".json")
	return data, err == nil
}

func lookup(messages map[string]any, key string) (string, bool) {
	var current any = messages
	for _, part := range strings.Split(key, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return "", false
		}
		current, ok = object[part]
		if !ok {
			return "", false
		}
	}
	value, ok := current.(string)
	return value, ok && value != ""
}
