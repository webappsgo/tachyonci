package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

var componentClassToken = regexp.MustCompile("`\\.([a-zA-Z][a-zA-Z0-9_-]*)`")
var componentVariantToken = regexp.MustCompile("`(--?-?[a-zA-Z][a-zA-Z0-9_-]*)`")
var componentSizeToken = regexp.MustCompile("`(sm|md|lg|xl|hero)`")
var galleryClassAttribute = regexp.MustCompile(`class="([^"]*)"`)
var componentMatrixSample = regexp.MustCompile(`data-matrix-component="([^"]+)" data-matrix-size="([^"]+)" data-matrix-state="([^"]+)"`)

func TestSharedComponentCatalogHasCSSAndGallerySamples(t *testing.T) {
	spec, err := os.ReadFile("../../AI.md")
	if err != nil {
		t.Fatal(err)
	}
	stylesheet, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	(&Server{}).handleDebugComponents(response, httptest.NewRequest(http.MethodGet, "/debug/components", nil))
	galleryClasses := make(map[string]struct{})
	for _, attribute := range galleryClassAttribute.FindAllStringSubmatch(response.Body.String(), -1) {
		for _, className := range strings.Fields(attribute[1]) {
			galleryClasses[className] = struct{}{}
		}
	}

	sectionStart := strings.Index(string(spec), "### Component catalog")
	if sectionStart < 0 {
		t.Fatal("AI.md component catalog section is missing")
	}
	sectionEnd := strings.Index(string(spec[sectionStart:]), "### Shared Patterns:")
	if sectionEnd < 0 {
		t.Fatal("AI.md shared patterns section is missing")
	}
	catalog := string(spec[sectionStart : sectionStart+sectionEnd])
	for _, row := range strings.Split(catalog, "\n") {
		if !strings.HasPrefix(row, "|") || strings.HasPrefix(row, "| Component") || strings.HasPrefix(row, "|-----------") {
			continue
		}
		columns := strings.Split(row, "|")
		if len(columns) < 6 {
			continue
		}
		component := strings.TrimSpace(columns[1])
		blockClasses := componentClassToken.FindAllStringSubmatch(columns[2], -1)
		if len(blockClasses) == 0 {
			continue
		}
		for _, match := range blockClasses {
			assertCatalogClass(t, component, match[1], string(stylesheet), galleryClasses)
		}
		variantBase := blockClasses[0][1]
		switch component {
		case "Toast":
			variantBase = "toast"
		case "Tag":
			variantBase = "tag"
		}
		for _, match := range componentVariantToken.FindAllStringSubmatch(columns[3], -1) {
			assertCatalogClass(t, component, variantBase+match[1], string(stylesheet), galleryClasses)
		}
		for _, match := range componentSizeToken.FindAllStringSubmatch(columns[4], -1) {
			sizeBase := blockClasses[0][1]
			switch component {
			case "Table":
				sizeBase = "data-table"
			}
			assertCatalogClass(t, component, sizeBase+"-"+match[1], string(stylesheet), galleryClasses)
		}
	}
}

func assertCatalogClass(t *testing.T, component, className, stylesheet string, gallery map[string]struct{}) {
	t.Helper()
	selector := "." + className
	if !strings.Contains(stylesheet, selector) {
		t.Errorf("AI.md %s class %s has no component style", component, selector)
	}
	if _, ok := gallery[className]; !ok {
		t.Errorf("AI.md %s class %s has no /debug/components sample", component, selector)
	}
}

func TestComponentStateMatrixCoversEverySizedState(t *testing.T) {
	response := httptest.NewRecorder()
	(&Server{}).handleDebugComponents(response, httptest.NewRequest(http.MethodGet, "/debug/components", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("component gallery status = %d", response.Code)
	}
	covered := make(map[string]bool)
	for _, sample := range componentMatrixSample.FindAllStringSubmatch(response.Body.String(), -1) {
		covered[strings.Join(sample[1:], "/")] = true
	}
	required := map[string]map[string][]string{
		"button": {
			"sm": {"default", "hover", "active", "focus-visible", "disabled", "loading"},
			"lg": {"default", "hover", "active", "focus-visible", "disabled", "loading"},
			"xl": {"default", "hover", "active", "focus-visible", "disabled", "loading"},
		},
		"input": {
			"sm": {"default", "hover", "focus", "invalid", "disabled", "readonly"},
			"lg": {"default", "hover", "focus", "invalid", "disabled", "readonly"},
		},
		"select": {
			"sm": {"default", "hover", "focus", "invalid", "disabled", "readonly"},
			"lg": {"default", "hover", "focus", "invalid", "disabled", "readonly"},
		},
		"textarea": {
			"sm": {"default", "hover", "focus", "invalid", "disabled", "readonly"},
			"lg": {"default", "hover", "focus", "invalid", "disabled", "readonly"},
		},
		"toggle": {
			"sm": {"off", "on", "focus", "off-disabled", "on-disabled"},
			"lg": {"off", "on", "focus", "off-disabled", "on-disabled"},
		},
		"tile": {
			"sm": {"default", "hover", "selected", "focus", "disabled"},
			"lg": {"default", "hover", "selected", "focus", "disabled"},
			"xl": {"default", "hover", "selected", "focus", "disabled"},
		},
		"badge": {
			"sm": {"ok", "warning", "error", "info", "neutral"},
			"lg": {"ok", "warning", "error", "info", "neutral"},
		},
		"progress": {
			"sm": {"determinate", "indeterminate"},
			"lg": {"determinate", "indeterminate"},
		},
	}
	for component, sizes := range required {
		for size, states := range sizes {
			for _, state := range states {
				if !covered[strings.Join([]string{component, size, state}, "/")] {
					t.Errorf("component gallery is missing %s size %s state %s", component, size, state)
				}
			}
		}
	}
	for _, sample := range []string{
		`<input class="input input-sm" id="matrix-dark-ltr-select-sm-readonly" type="text" value="S3 storage" readonly><input type="hidden" name="storage" value="s3">`,
		`<input class="input input-lg" id="matrix-light-rtl-select-lg-readonly" type="text" value="S3 storage" readonly><input type="hidden" name="storage" value="s3">`,
		`aria-invalid="true" aria-describedby="matrix-dark-ltr-input-sm-invalid-error"`,
		`class="form-group-error" id="matrix-dark-ltr-input-sm-invalid-error"`,
		`aria-busy="true" aria-disabled="true" data-loading-text="Saving..."`,
		`class="progress progress-sm" aria-label="Build progress, indeterminate" max="100">Build progress</progress>`,
	} {
		if !strings.Contains(response.Body.String(), sample) {
			t.Errorf("component gallery is missing required matrix markup %q", sample)
		}
	}
}

func TestComponentStateMatrixStylesInteractiveStates(t *testing.T) {
	stylesheet, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, selector := range []string{
		".btn-primary:hover", ".btn:active", ".btn:focus-visible", ".btn:disabled",
		`.btn[aria-busy="true"]`, "--btn-hold-width",
		".input:hover", ".input:focus", `.input[aria-invalid="true"]`, ".input:disabled", ".input:read-only",
		".toggle input:checked", ".toggle input:focus-visible", ".toggle input:disabled",
		".check-box:checked", ".check-box:indeterminate", ".check-box:disabled",
		".tile:hover", `.tile[aria-checked="true"]`, `.tile[aria-checked="true"]::after`, ".tile:focus-visible", ".tile:disabled",
		".progress-sm", ".progress-lg",
		".component-state-matrix", ".matrix-heading", ".matrix-description", ".matrix-sample",
	} {
		if !strings.Contains(string(stylesheet), selector) {
			t.Errorf("component stylesheet is missing state selector %q", selector)
		}
	}
}

func TestTemplatesComposeCatalogClassesForActionRows(t *testing.T) {
	for _, file := range []string{
		"template/admin/agents.tmpl",
		"template/partial/admin/footer.tmpl",
		"template/partial/cookie_consent.tmpl",
	} {
		data, err := templatesFS.ReadFile(file)
		if err != nil {
			t.Fatalf("read template %s: %v", file, err)
		}
		source := string(data)
		for _, className := range []string{"page-actions", "admin-footer-link", "dialog-actions"} {
			if strings.Contains(source, `class="`+className+`"`) {
				t.Errorf("%s uses the noncatalog class %q", file, className)
			}
		}
	}

	agents, err := templatesFS.ReadFile("template/admin/agents.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(agents), `class="cluster"`) {
		t.Error("agent action rows do not use the shared cluster primitive")
	}

	consent, err := templatesFS.ReadFile("template/partial/cookie_consent.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(consent), `class="modal-actions"`) {
		t.Error("cookie preference actions do not use the shared modal actions component")
	}
}
