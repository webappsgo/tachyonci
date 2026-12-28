package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/common/i18n"
)

func TestSetupWizardStepsUseRequestedLocale(t *testing.T) {
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		step int
		want string
	}{
		{step: 0, want: "Vérifier le jeton de configuration à usage unique"},
		{step: 1, want: "Créer le compte administrateur"},
		{step: 2, want: "Étape 2 : enregistrer le jeton API"},
		{step: 3, want: "Étape 3 : configuration du serveur"},
		{step: 4, want: "Étape 4 : paramètres de sécurité"},
		{step: 5, want: "Étape 5 : services facultatifs"},
		{step: 6, want: "Étape 6 : terminer la configuration"},
	}
	for _, test := range cases {
		t.Run(test.want, func(t *testing.T) {
			page := setupPageData{
				PageData: PageData{
					Title: i18n.T("fr", "setup_page.title_setup"), SiteName: "TachyonCI",
					Lang: "fr", Dir: "ltr", Theme: "dark", CurrentYear: 2026,
					AdminPath: "administration", APIVersion: "v1",
				},
				Step:            test.step,
				ApplicationName: "TachyonCI", Mode: "production", Timezone: "Europe/Paris",
			}
			response := httptest.NewRecorder()
			if err := renderer.Render(response, "layout/public.tmpl", "page/setup.tmpl", page); err != nil {
				t.Fatal(err)
			}
			if response.Code != 0 && response.Code != 200 {
				t.Fatalf("render status = %d", response.Code)
			}
			if !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("French setup step %d does not contain %q: %s", test.step, test.want, response.Body.String())
			}
		})
	}
}

func TestSetupWizardShowsProcessTimezoneReadOnly(t *testing.T) {
	t.Setenv("TZ", "Europe/Paris")
	renderer, err := NewTemplateRenderer(false)
	if err != nil {
		t.Fatal(err)
	}
	page := setupPageData{
		PageData: PageData{
			Title: "Setup", SiteName: "TachyonCI", Lang: "en", Dir: "ltr",
			Theme: "dark", CurrentYear: 2026, AdminPath: "administration", APIVersion: "v1",
		},
		Step: 3, Timezone: processTimezone(),
	}
	response := httptest.NewRecorder()
	if err := renderer.Render(response, "layout/public.tmpl", "page/setup.tmpl", page); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	if !strings.Contains(body, `id="setup-timezone" value="Europe/Paris" readonly aria-readonly="true"`) || strings.Contains(body, `name="timezone"`) {
		t.Fatalf("setup page must show the process timezone read-only without submitting it: %s", body)
	}
}
