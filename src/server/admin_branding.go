package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/config"
)

type adminSEOFormTag struct {
	Name     string
	Property string
	Content  string
}

type adminSEOPageData struct {
	Google     string
	Bing       string
	Yandex     string
	Baidu      string
	Pinterest  string
	Facebook   string
	CustomTags []adminSEOFormTag
}

func seoVerificationFormInput(r *http.Request, page *adminSEOPageData) config.SEOVerificationInput {
	page.Google = strings.TrimSpace(r.FormValue("google"))
	page.Bing = strings.TrimSpace(r.FormValue("bing"))
	page.Yandex = strings.TrimSpace(r.FormValue("yandex"))
	page.Baidu = strings.TrimSpace(r.FormValue("baidu"))
	page.Pinterest = strings.TrimSpace(r.FormValue("pinterest"))
	page.Facebook = strings.TrimSpace(r.FormValue("facebook"))
	names, properties, contents := r.Form["custom_name"], r.Form["custom_property"], r.Form["custom_content"]
	count := max(len(names), len(properties), len(contents))
	custom := make([]config.VerificationMetaTag, 0, count)
	for i := 0; i < count; i++ {
		var tag config.VerificationMetaTag
		if i < len(names) {
			tag.Name = strings.TrimSpace(names[i])
		}
		if i < len(properties) {
			tag.Property = strings.TrimSpace(properties[i])
		}
		if i < len(contents) {
			tag.Content = strings.TrimSpace(contents[i])
		}
		page.CustomTags = append(page.CustomTags, adminSEOFormTag{Name: tag.Name, Property: tag.Property, Content: tag.Content})
		if tag.Name != "" || tag.Property != "" || tag.Content != "" {
			custom = append(custom, tag)
		}
	}
	return config.SEOVerificationInput{Google: page.Google, Bing: page.Bing, Yandex: page.Yandex, Baidu: page.Baidu, Pinterest: page.Pinterest, Facebook: page.Facebook, Custom: custom}
}

var brandingMetaName = regexp.MustCompile(`^[a-z0-9:_.-]{1,64}$`)

func (s *Server) handleAdminBrandingAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if r.Method == http.MethodPatch {
		branding, seo, ui, err := decodeBrandingPatch(w, r)
		if err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := validateBrandingPatch(branding, seo, ui); err != nil {
			if brandingPatchImageTooLarge(branding, seo) {
				apiresponse.ErrorWithStatus(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "branding image exceeds 256 KiB decoded")
				return
			}
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := config.PatchBrandingSettings(branding, seo, ui); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if _, err := config.LoadRuntime(); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "branding settings could not be reloaded")
			return
		}
		applyBrandingPatchToRuntime(&s.config.Server, branding, seo, ui)
		if s.auditService != nil {
			_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "admin.branding_updated", "server.branding", 0, "branding settings updated", true, nil)
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	apiresponse.Success(w, adminBrandingSettings(s.config.Server))
}

func applyBrandingPatchToRuntime(current *config.ServerSettings, branding, seo, ui map[string]any) {
	if value, ok := branding["title"].(string); ok {
		current.ApplicationName = value
	}
	if value, ok := branding["tagline"]; ok {
		current.Tagline, current.TaglineTranslations = localizedBrandingPatch(value)
	}
	if value, ok := branding["description"]; ok {
		current.BrandingDescription, current.BrandingDescriptionTranslations = localizedBrandingPatch(value)
	}
	if value, ok := branding["favicon"].(string); ok {
		current.BrandingFavicon = value
	}
	if value, ok := branding["logo"].(string); ok {
		current.BrandingLogo = value
	}
	if value, ok := seo["keywords"].([]any); ok {
		current.SEO.Keywords = make([]string, 0, len(value))
		for _, item := range value {
			if text, ok := item.(string); ok {
				current.SEO.Keywords = append(current.SEO.Keywords, text)
			}
		}
	}
	if value, ok := seo["author"].(string); ok {
		current.SEO.Author = value
	}
	if value, ok := seo["og_image"].(string); ok {
		current.SEO.OpenGraphImage = value
	}
	if value, ok := seo["twitter_handle"].(string); ok {
		current.SEO.TwitterHandle = value
	}
	if value, ok := seo["title_separator"].(string); ok {
		current.SEO.TitleSeparator = value
	}
	if value, ok := seo["canonical"].(string); ok {
		current.SEO.Canonical = value
	}
	if value, ok := seo["noindex"].(bool); ok {
		current.SEO.NoIndex = value
	}
	if value, ok := ui["theme"].(string); ok {
		current.UI.Theme = value
	}
	if value, ok := ui["accent"].(string); ok {
		current.UI.Accent = value
	}
}

func localizedBrandingPatch(value any) (string, map[string]string) {
	if text, ok := value.(string); ok {
		return text, nil
	}
	translations, ok := value.(map[string]any)
	if !ok {
		return "", nil
	}
	result := make(map[string]string, len(translations))
	for language, translated := range translations {
		if text, ok := translated.(string); ok {
			result[language] = text
		}
	}
	return result["en"], result
}

func brandingPatchImageTooLarge(branding, seo map[string]any) bool {
	for _, key := range []string{"favicon", "logo"} {
		if value, ok := branding[key].(string); ok && config.BrandImageDataURITooLarge(value) {
			return true
		}
	}
	value, ok := seo["og_image"].(string)
	return ok && config.BrandImageDataURITooLarge(value)
}

func adminBrandingSettings(settings config.ServerSettings) map[string]any {
	var tagline any = settings.Tagline
	var description any = settings.BrandingDescription
	if len(settings.TaglineTranslations) > 0 {
		tagline = settings.TaglineTranslations
	}
	if len(settings.BrandingDescriptionTranslations) > 0 {
		description = settings.BrandingDescriptionTranslations
	}
	return map[string]any{
		"branding": map[string]any{
			"title": settings.ApplicationName, "tagline": tagline,
			"description": description, "favicon": settings.BrandingFavicon, "logo": settings.BrandingLogo,
		},
		"seo": map[string]any{
			"keywords": settings.SEO.Keywords, "author": settings.SEO.Author, "og_image": settings.SEO.OpenGraphImage,
			"twitter_handle": settings.SEO.TwitterHandle, "title_separator": settings.SEO.TitleSeparator,
			"meta_tags": settings.SEO.MetaTags, "canonical": settings.SEO.Canonical, "noindex": settings.SEO.NoIndex,
			"verification": settings.SEO.Verification,
			"sitemap":      map[string]any{"max_urls": settings.SEO.Sitemap.MaxURLs, "include_images": settings.SEO.Sitemap.IncludeImages},
			"feed":         map[string]any{"max_items": settings.SEO.Feed.MaxItems, "title": settings.SEO.Feed.Title},
			"opengraph":    map[string]any{"enabled": settings.SEO.OpenGraph.Enabled, "type": settings.SEO.OpenGraph.Type, "site_name": settings.SEO.OpenGraph.SiteName},
			"twitter":      map[string]any{"enabled": settings.SEO.Twitter.Enabled, "card": settings.SEO.Twitter.Card, "creator": settings.SEO.Twitter.Creator},
		},
		"web": map[string]any{"ui": map[string]any{"theme": settings.UI.Theme, "accent": settings.UI.Accent}},
	}
}

func decodeBrandingPatch(w http.ResponseWriter, r *http.Request) (map[string]any, map[string]any, map[string]any, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	var raw map[string]json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return nil, nil, nil, fmt.Errorf("invalid JSON body")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return nil, nil, nil, fmt.Errorf("request body must contain one JSON object")
	}
	if raw == nil {
		return nil, nil, nil, fmt.Errorf("request body must be an object")
	}
	for key := range raw {
		if key != "branding" && key != "seo" && key != "web" {
			return nil, nil, nil, fmt.Errorf("unknown top-level key %q", key)
		}
	}
	branding, err := decodeBrandingObject(raw["branding"], map[string]bool{"title": true, "tagline": true, "description": true, "favicon": true, "logo": true})
	if err != nil {
		return nil, nil, nil, err
	}
	seo, err := decodeBrandingObject(raw["seo"], map[string]bool{"keywords": true, "author": true, "og_image": true, "twitter_handle": true, "title_separator": true, "meta_tags": true, "canonical": true, "noindex": true, "verification": true, "sitemap": true, "feed": true, "opengraph": true, "twitter": true})
	if err != nil {
		return nil, nil, nil, err
	}
	if err := validateBrandingUnknownNested(seo); err != nil {
		return nil, nil, nil, err
	}
	var ui map[string]any
	if encoded, ok := raw["web"]; ok {
		var web map[string]json.RawMessage
		if err := json.Unmarshal(encoded, &web); err != nil || web == nil {
			return nil, nil, nil, fmt.Errorf("web must be an object")
		}
		for key := range web {
			if key != "ui" {
				return nil, nil, nil, fmt.Errorf("unknown web key %q", key)
			}
		}
		ui, err = decodeBrandingObject(web["ui"], map[string]bool{"theme": true, "accent": true})
		if err != nil {
			return nil, nil, nil, err
		}
	}
	return branding, seo, ui, nil
}

func validateBrandingUnknownNested(seo map[string]any) error {
	allowed := map[string]map[string]bool{
		"verification": {"google": true, "bing": true, "yandex": true, "baidu": true, "pinterest": true, "facebook": true, "custom": true},
		"sitemap":      {"max_urls": true, "include_images": true}, "feed": {"max_items": true, "title": true},
		"opengraph": {"enabled": true, "type": true, "site_name": true}, "twitter": {"enabled": true, "card": true, "creator": true},
	}
	for section, value := range seo {
		keys, ok := allowed[section]
		if !ok {
			continue
		}
		object, ok := value.(map[string]any)
		if !ok {
			continue
		}
		for key := range object {
			if !keys[key] {
				return fmt.Errorf("unknown seo.%s key %q", section, key)
			}
		}
		if custom, ok := object["custom"].([]any); section == "verification" && ok {
			for _, item := range custom {
				fields, ok := item.(map[string]any)
				if !ok {
					continue
				}
				for key := range fields {
					if key != "name" && key != "property" && key != "content" {
						return fmt.Errorf("unknown seo.verification.custom key %q", key)
					}
				}
			}
		}
	}
	return nil
}

func decodeBrandingObject(raw json.RawMessage, allowed map[string]bool) (map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, fmt.Errorf("settings section must be an object")
	}
	values := make(map[string]any, len(fields))
	for key, encoded := range fields {
		if !allowed[key] {
			return nil, fmt.Errorf("unknown settings key %q", key)
		}
		decoder := json.NewDecoder(bytes.NewReader(encoded))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("invalid value for %q", key)
		}
		values[key] = normalizeBrandingJSONNumbers(value)
	}
	return values, nil
}

func normalizeBrandingJSONNumbers(value any) any {
	switch typed := value.(type) {
	case json.Number:
		if integer, err := typed.Int64(); err == nil {
			return int(integer)
		}
		return typed.String()
	case []any:
		for index := range typed {
			typed[index] = normalizeBrandingJSONNumbers(typed[index])
		}
	case map[string]any:
		for key := range typed {
			typed[key] = normalizeBrandingJSONNumbers(typed[key])
		}
	}
	return value
}

func validateBrandingPatch(branding, seo, ui map[string]any) error {
	for _, key := range []string{"title", "tagline", "description"} {
		if value, exists := branding[key]; exists {
			text, ok := value.(string)
			if !ok && key != "title" {
				localized, valid := value.(map[string]any)
				if valid && len(localized) > 32 {
					return fmt.Errorf("branding.%s has too many translations", key)
				}
				for _, translation := range localized {
					item, valid := translation.(string)
					if !valid || len(item) > 4096 {
						return fmt.Errorf("branding.%s contains an invalid translation", key)
					}
				}
				ok = valid
			}
			if !ok || key == "title" && (strings.TrimSpace(text) == "" || len(text) > 100) || key != "title" && text != "" && len(text) > 4096 {
				return fmt.Errorf("branding.%s is invalid", key)
			}
		}
	}
	for _, key := range []string{"favicon", "logo"} {
		if value, exists := branding[key]; exists {
			text, ok := value.(string)
			if !ok {
				return fmt.Errorf("branding.%s must be a string", key)
			}
			if err := config.ValidateBrandImageValue(text); err != nil {
				return fmt.Errorf("branding.%s: %w", key, err)
			}
		}
	}
	if value, exists := seo["og_image"]; exists {
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("seo.og_image must be a string")
		}
		if err := config.ValidateBrandImageValue(text); err != nil {
			return fmt.Errorf("seo.og_image: %w", err)
		}
	}
	for key, value := range seo {
		switch key {
		case "keywords":
			keywords, ok := value.([]any)
			if !ok {
				return fmt.Errorf("seo.keywords must be an array")
			}
			for _, keyword := range keywords {
				if _, ok := keyword.(string); !ok {
					return fmt.Errorf("seo.keywords values must be strings")
				}
			}
		case "author", "twitter_handle", "title_separator":
			if _, ok := value.(string); !ok {
				return fmt.Errorf("seo.%s must be a string", key)
			}
		case "canonical":
			canonical, ok := value.(string)
			if !ok {
				return fmt.Errorf("seo.canonical must be a string")
			}
			if canonical != "" && !strings.HasPrefix(strings.ToLower(canonical), "https://") {
				return fmt.Errorf("seo.canonical must use HTTPS")
			}
		case "noindex":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("seo.noindex must be a boolean")
			}
		case "meta_tags":
			tags, ok := value.(map[string]any)
			if !ok || len(tags) > 20 {
				return fmt.Errorf("seo.meta_tags must contain at most 20 entries")
			}
			for name, content := range tags {
				if !brandingMetaName.MatchString(name) {
					return fmt.Errorf("seo.meta_tags contains an invalid name")
				}
				if _, ok := content.(string); !ok {
					return fmt.Errorf("seo.meta_tags values must be strings")
				}
			}
		case "verification", "sitemap", "feed", "opengraph", "twitter":
			object, ok := value.(map[string]any)
			if !ok {
				return fmt.Errorf("seo.%s must be an object", key)
			}
			allowed := map[string]map[string]bool{
				"verification": {"google": true, "bing": true, "yandex": true, "baidu": true, "pinterest": true, "facebook": true, "custom": true},
				"sitemap":      {"max_urls": true, "include_images": true},
				"feed":         {"max_items": true, "title": true},
				"opengraph":    {"enabled": true, "type": true, "site_name": true},
				"twitter":      {"enabled": true, "card": true, "creator": true},
			}[key]
			for nested := range object {
				if !allowed[nested] {
					return fmt.Errorf("seo.%s contains unknown key %q", key, nested)
				}
			}
			if err := validateBrandingSEOObject(key, object); err != nil {
				return err
			}
		}
	}
	for key, value := range ui {
		if key != "theme" && key != "accent" {
			return fmt.Errorf("unknown web.ui key %q", key)
		}
		if _, ok := value.(string); !ok {
			return fmt.Errorf("web.ui.%s must be a string", key)
		}
	}
	return nil
}

func validateBrandingSEOObject(section string, object map[string]any) error {
	stringKeys := map[string][]string{
		"verification": {"google", "bing", "yandex", "baidu", "pinterest", "facebook"},
		"feed":         {"title"}, "opengraph": {"type", "site_name"}, "twitter": {"card", "creator"},
	}
	for _, key := range stringKeys[section] {
		if value, ok := object[key]; ok {
			if _, ok := value.(string); !ok {
				return fmt.Errorf("seo.%s.%s must be a string", section, key)
			}
		}
	}
	boolKeys := map[string][]string{"sitemap": {"include_images"}, "opengraph": {"enabled"}, "twitter": {"enabled"}}
	for _, key := range boolKeys[section] {
		if value, ok := object[key]; ok {
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("seo.%s.%s must be a boolean", section, key)
			}
		}
	}
	intKeys := map[string]map[string][2]int{"sitemap": {"max_urls": {1, 50000}}, "feed": {"max_items": {1, 200}}}
	for key, bounds := range intKeys[section] {
		if value, ok := object[key]; ok {
			number, valid := value.(int)
			if !valid || number < bounds[0] || number > bounds[1] {
				return fmt.Errorf("seo.%s.%s is out of range", section, key)
			}
		}
	}
	if value, ok := object["card"]; section == "twitter" && ok {
		card, valid := value.(string)
		if !valid || card != "summary" && card != "summary_large_image" {
			return fmt.Errorf("seo.twitter.card is invalid")
		}
	}
	if value, ok := object["custom"]; section == "verification" && ok {
		items, valid := value.([]any)
		if !valid || len(items) > 20 {
			return fmt.Errorf("seo.verification.custom must be an array of at most 20 entries")
		}
		for _, item := range items {
			fields, valid := item.(map[string]any)
			if !valid {
				return fmt.Errorf("seo.verification.custom entries must be objects")
			}
			for key, field := range fields {
				if key != "name" && key != "property" && key != "content" {
					return fmt.Errorf("seo.verification.custom contains unknown key %q", key)
				}
				if _, valid := field.(string); !valid {
					return fmt.Errorf("seo.verification.custom values must be strings")
				}
			}
		}
	}
	return nil
}
