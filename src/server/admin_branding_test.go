package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestAdminBrandingAPIReadsPatchesAndRejectsUnknownFields(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	account := &admin.Account{ID: 1, Username: "branding-operator"}
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://tachyonci.example/api/v1/server/administration/branding", strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req = req.WithContext(admin.WithContext(context.Background(), account))
		response := httptest.NewRecorder()
		srv.handleAdminBrandingAPI(response, req)
		return response
	}
	get := request(http.MethodGet, "")
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"branding"`) || !strings.Contains(get.Body.String(), `"web"`) {
		t.Fatalf("branding GET = %d %s", get.Code, get.Body.String())
	}
	patch := request(http.MethodPatch, `{"branding":{"title":"TachyonCI API","tagline":"Build safely"},"seo":{"keywords":["build","security"]},"web":{"ui":{"theme":"light","accent":"#123456"}}}`)
	if patch.Code != http.StatusOK {
		t.Fatalf("branding PATCH = %d %s", patch.Code, patch.Body.String())
	}
	if srv.config.Server.ApplicationName != "TachyonCI API" || srv.config.Server.Tagline != "Build safely" || srv.config.Server.UI.Theme != "light" || srv.config.Server.UI.Accent != "#123456" || len(srv.config.Server.SEO.Keywords) != 2 {
		t.Fatalf("applied branding settings = %+v", srv.config.Server)
	}
	localized := request(http.MethodPatch, `{"branding":{"tagline":{"en":"Build safely","fr":"Construire en sécurité"}}}`)
	if localized.Code != http.StatusOK || srv.config.Server.TaglineTranslations["fr"] != "Construire en sécurité" {
		t.Fatalf("localized branding update = %d %s translations=%v", localized.Code, localized.Body.String(), srv.config.Server.TaglineTranslations)
	}
	unknown := request(http.MethodPatch, `{"branding":{"title":"bad"},"seo":{"not_a_setting":true}}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d body=%s", unknown.Code, unknown.Body.String())
	}
	invalid := request(http.MethodPatch, `{"seo":{"sitemap":{"max_urls":50001}}}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid SEO status = %d body=%s", invalid.Code, invalid.Body.String())
	}
	oversized := request(http.MethodPatch, `{"branding":{"logo":"data:image/png;base64,`+strings.Repeat("A", 350*1024)+`"}}`)
	if oversized.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized image status = %d body=%s", oversized.Code, oversized.Body.String())
	}
	var response struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(patch.Body.Bytes(), &response); err != nil || response.Data == nil {
		t.Fatalf("branding PATCH response = %s, %v", patch.Body.String(), err)
	}
}

func TestValidateBrandingPatchCoversFieldTypesAndBounds(t *testing.T) {
	valid := map[string]any{
		"keywords": []any{"build", "security"}, "author": "TachyonCI", "og_image": "https://example.test/share.png",
		"twitter_handle": "@tachyonci", "title_separator": " | ", "meta_tags": map[string]any{"theme-color": "#123456"},
		"canonical": "https://example.test", "noindex": true,
		"verification": map[string]any{"google": "g", "custom": []any{map[string]any{"name": "verification", "content": "token"}}},
		"sitemap":      map[string]any{"max_urls": 50000, "include_images": true},
		"feed":         map[string]any{"max_items": 200, "title": "Updates"},
		"opengraph":    map[string]any{"enabled": true, "type": "website", "site_name": "TachyonCI"},
		"twitter":      map[string]any{"enabled": true, "card": "summary_large_image", "creator": "@tachyonci"},
	}
	if err := validateBrandingPatch(map[string]any{
		"title": "TachyonCI", "tagline": map[string]any{"en": "Build safely"}, "description": "A build service",
		"favicon": "https://example.test/favicon.png", "logo": "https://example.test/brand.svg",
	}, valid, map[string]any{"theme": "dark", "accent": "#123456"}); err != nil {
		t.Fatalf("valid branding patch rejected: %v", err)
	}
	tests := []struct {
		name     string
		branding map[string]any
		seo      map[string]any
		ui       map[string]any
	}{
		{name: "title type", branding: map[string]any{"title": 1}},
		{name: "empty title", branding: map[string]any{"title": " "}},
		{name: "long title", branding: map[string]any{"title": strings.Repeat("x", 101)}},
		{name: "localized tagline size", branding: map[string]any{"tagline": makeBrandingTranslations(33)}},
		{name: "localized description type", branding: map[string]any{"description": map[string]any{"en": 1}}},
		{name: "long description", branding: map[string]any{"description": strings.Repeat("x", 4097)}},
		{name: "favicon type", branding: map[string]any{"favicon": 1}},
		{name: "invalid logo", branding: map[string]any{"logo": "javascript:alert(1)"}},
		{name: "image type", seo: map[string]any{"og_image": 1}},
		{name: "invalid image", seo: map[string]any{"og_image": "javascript:alert(1)"}},
		{name: "keywords type", seo: map[string]any{"keywords": "build"}},
		{name: "keyword item type", seo: map[string]any{"keywords": []any{1}}},
		{name: "author type", seo: map[string]any{"author": 1}},
		{name: "canonical type", seo: map[string]any{"canonical": 1}},
		{name: "canonical scheme", seo: map[string]any{"canonical": "http://example.test"}},
		{name: "noindex type", seo: map[string]any{"noindex": "true"}},
		{name: "meta tag count", seo: map[string]any{"meta_tags": makeBrandingMetaTags(21)}},
		{name: "meta tag name", seo: map[string]any{"meta_tags": map[string]any{"bad name": "value"}}},
		{name: "meta tag value", seo: map[string]any{"meta_tags": map[string]any{"theme-color": 1}}},
		{name: "nested type", seo: map[string]any{"sitemap": true}},
		{name: "nested unknown", seo: map[string]any{"sitemap": map[string]any{"unknown": true}}},
		{name: "verification value type", seo: map[string]any{"verification": map[string]any{"google": 1}}},
		{name: "sitemap boolean type", seo: map[string]any{"sitemap": map[string]any{"include_images": "yes"}}},
		{name: "sitemap lower bound", seo: map[string]any{"sitemap": map[string]any{"max_urls": 0}}},
		{name: "feed upper bound", seo: map[string]any{"feed": map[string]any{"max_items": 201}}},
		{name: "twitter card", seo: map[string]any{"twitter": map[string]any{"card": "large"}}},
		{name: "custom verification count", seo: map[string]any{"verification": map[string]any{"custom": make([]any, 21)}}},
		{name: "custom verification item", seo: map[string]any{"verification": map[string]any{"custom": []any{"tag"}}}},
		{name: "custom verification field", seo: map[string]any{"verification": map[string]any{"custom": []any{map[string]any{"content": 1}}}}},
		{name: "unknown UI key", ui: map[string]any{"color": "red"}},
		{name: "UI value type", ui: map[string]any{"theme": true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateBrandingPatch(test.branding, test.seo, test.ui); err == nil {
				t.Fatal("invalid branding patch was accepted")
			}
		})
	}
}

func TestDecodeBrandingPatchRejectsMalformedAndUnknownNestedSettings(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "invalid JSON", body: `{"branding":`},
		{name: "multiple objects", body: `{} {}`},
		{name: "non-object root", body: `[]`},
		{name: "unknown root", body: `{"other":{}}`},
		{name: "branding not object", body: `{"branding":[]}`},
		{name: "unknown branding key", body: `{"branding":{"unknown":true}}`},
		{name: "SEO not object", body: `{"seo":[]}`},
		{name: "unknown SEO key", body: `{"seo":{"unknown":true}}`},
		{name: "unknown sitemap key", body: `{"seo":{"sitemap":{"unknown":true}}}`},
		{name: "unknown custom verification key", body: `{"seo":{"verification":{"custom":[{"http_equiv":"x"}]}}}`},
		{name: "web not object", body: `{"web":[]}`},
		{name: "unknown web key", body: `{"web":{"other":{}}}`},
		{name: "UI not object", body: `{"web":{"ui":[]}}`},
		{name: "unknown UI key", body: `{"web":{"ui":{"other":"x"}}}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(test.body))
			if _, _, _, err := decodeBrandingPatch(httptest.NewRecorder(), request); err == nil {
				t.Fatal("invalid branding request was accepted")
			}
		})
	}
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"seo":{"sitemap":{"max_urls":1.5}}}`))
	_, seo, _, err := decodeBrandingPatch(httptest.NewRecorder(), request)
	if err != nil {
		t.Fatalf("decode decimal branding value: %v", err)
	}
	if _, ok := seo["sitemap"].(map[string]any)["max_urls"].(string); !ok {
		t.Fatalf("decimal JSON number was not normalized to its string fallback: %#v", seo)
	}
	if err := validateBrandingPatch(nil, seo, nil); err == nil {
		t.Fatal("decimal sitemap count was accepted")
	}
}

func makeBrandingMetaTags(count int) map[string]any {
	tags := make(map[string]any, count)
	for index := 0; index < count; index++ {
		tags["tag-"+strconv.Itoa(index)] = "value"
	}
	return tags
}

func makeBrandingTranslations(count int) map[string]any {
	translations := make(map[string]any, count)
	for index := 0; index < count; index++ {
		translations["lang"+strconv.Itoa(index)] = "value"
	}
	return translations
}
