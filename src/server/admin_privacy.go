package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

func (s *Server) handleAdminPrivacyPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	settings := s.config.Privacy
	lang := i18n.Normalize(requestPageLanguage(r))
	data := AdminSectionPageData{
		PageData:            PageData{Title: i18n.T(lang, "admin.privacy_page.title"), Active: "privacy", User: account},
		Description:         i18n.T(lang, "admin.privacy_page.description"),
		PrivacySettingsPage: true, PrivacySettings: settings,
	}
	setPrivacyListJSON(&data, settings)
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = i18n.T(lang, "admin.privacy_page.read_error")
		} else if s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = i18n.T(lang, "admin.privacy_page.csrf_error")
		} else {
			var err error
			settings, err = privacySettingsFromForm(r, settings)
			if err != nil {
				data.Error = err.Error()
			} else if err := config.SetPrivacyConfig(settings); err != nil {
				data.Error = err.Error()
			} else {
				changed := changedPrivacyKeys(s.config.Privacy, settings)
				s.config.Privacy = settings
				if s.auditService != nil && len(changed) > 0 {
					_ = s.auditService.LogAction(r.Context(), account.ID, account.Username, "config.updated", "server.privacy", 0, "changed_keys="+strings.Join(changed, ","), true, nil)
				}
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/privacy?saved=1", http.StatusSeeOther)
				return
			}
			data.PrivacySettings = settings
			setPrivacyListJSON(&data, settings)
		}
		w.WriteHeader(http.StatusBadRequest)
	} else if r.URL.Query().Get("saved") == "1" {
		data.Notice = i18n.T(lang, "admin.privacy_page.saved")
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func privacySettingsFromForm(r *http.Request, current config.PrivacyConfig) (config.PrivacyConfig, error) {
	current.HashReportIPs = formCheckboxEnabled(r, "hash_report_ips")
	current.DataSold = formCheckboxEnabled(r, "data_sold")
	current.DataStoredOnServer = formCheckboxEnabled(r, "data_stored_on_server")
	current.ConsentShowUntilAcknowledged = formCheckboxEnabled(r, "show_until_acknowledged")
	current.ConsentShowPreferences = formCheckboxEnabled(r, "show_preferences")
	current.RetentionExportAvailable = formCheckboxEnabled(r, "retention_export_available")
	current.RetentionDeletionAvailable = formCheckboxEnabled(r, "retention_deletion_available")
	current.CookiePreferences.Enabled = formCheckboxEnabled(r, "preferences_enabled")
	current.CookieAnalytics.Enabled = formCheckboxEnabled(r, "analytics_enabled")
	current.ConsentPolicyVersion = strings.TrimSpace(r.FormValue("policy_version"))
	current.ConsentPolicyText = strings.TrimSpace(r.FormValue("policy_text"))
	current.ConsentPolicyURL = strings.TrimSpace(r.FormValue("policy_url"))
	current.ConsentMessage = strings.TrimSpace(r.FormValue("message"))
	current.ConsentMessageIfSold = strings.TrimSpace(r.FormValue("message_if_sold"))
	current.ConsentDeclineText = strings.TrimSpace(r.FormValue("decline_text"))
	current.ConsentAcceptText = strings.TrimSpace(r.FormValue("accept_text"))
	current.ConsentPreferencesText = strings.TrimSpace(r.FormValue("preferences_text"))
	current.RetentionPeriod = strings.TrimSpace(r.FormValue("retention_period"))
	current.CookieEssential.Description = strings.TrimSpace(r.FormValue("essential_description"))
	current.CookiePreferences.Description = strings.TrimSpace(r.FormValue("preferences_description"))
	current.CookieAnalytics.Description = strings.TrimSpace(r.FormValue("analytics_description"))
	current.CookieAnalytics.DescriptionSuffixNotSold = strings.TrimSpace(r.FormValue("analytics_suffix_not_sold"))
	current.CookieAnalytics.DescriptionSuffixSold = strings.TrimSpace(r.FormValue("analytics_suffix_sold"))
	if err := decodePrivacyFormList(r.FormValue("sharing_json"), &current.DataSharing); err != nil {
		return current, fmt.Errorf("server.privacy.data.sharing must be a JSON array")
	}
	if err := decodePrivacyFormList(r.FormValue("third_party_json"), &current.ThirdPartyServices); err != nil {
		return current, fmt.Errorf("server.privacy.third_party.services must be a JSON array")
	}
	return current, nil
}

func decodePrivacyFormList[T any](value string, target *[]T) error {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "[") {
		return fmt.Errorf("expected JSON array")
	}
	decoder := json.NewDecoder(strings.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("unexpected trailing data")
	}
	return nil
}

func setPrivacyListJSON(data *AdminSectionPageData, settings config.PrivacyConfig) {
	if settings.DataSharing == nil {
		data.PrivacyDataSharingJSON = "[]"
	} else {
		sharing, err := json.MarshalIndent(settings.DataSharing, "", "  ")
		if err == nil {
			data.PrivacyDataSharingJSON = string(sharing)
		}
	}
	if settings.ThirdPartyServices == nil {
		data.PrivacyThirdPartyJSON = "[]"
	} else {
		services, err := json.MarshalIndent(settings.ThirdPartyServices, "", "  ")
		if err == nil {
			data.PrivacyThirdPartyJSON = string(services)
		}
	}
}

func (s *Server) handleAdminPrivacyAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account := admin.FromContext(r.Context())
	if account == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if r.Method == http.MethodPatch {
		var request struct {
			HashReportIPs                *bool                              `json:"hash_report_ips"`
			ConsentPolicyVersion         *string                            `json:"consent_policy_version"`
			ConsentShowUntilAcknowledged *bool                              `json:"consent_show_until_acknowledged"`
			ConsentShowPreferences       *bool                              `json:"consent_show_preferences"`
			ConsentMessage               *string                            `json:"consent_message"`
			ConsentMessageIfSold         *string                            `json:"consent_message_if_sold"`
			ConsentPolicyText            *string                            `json:"consent_policy_text"`
			ConsentPolicyURL             *string                            `json:"consent_policy_url"`
			ConsentDeclineText           *string                            `json:"consent_decline_text"`
			ConsentAcceptText            *string                            `json:"consent_accept_text"`
			ConsentPreferencesText       *string                            `json:"consent_preferences_text"`
			DataSold                     *bool                              `json:"data_sold"`
			DataStoredOnServer           *bool                              `json:"data_stored_on_server"`
			DataSharing                  *[]config.PrivacyDataSharing       `json:"data_sharing"`
			RetentionPeriod              *string                            `json:"retention_period"`
			RetentionExportAvailable     *bool                              `json:"retention_export_available"`
			RetentionDeletionAvailable   *bool                              `json:"retention_deletion_available"`
			CookieEssential              *config.PrivacyCookieCategory      `json:"cookie_essential"`
			CookiePreferences            *config.PrivacyCookieCategory      `json:"cookie_preferences"`
			CookieAnalytics              *config.PrivacyCookieCategory      `json:"cookie_analytics"`
			ThirdPartyServices           *[]config.PrivacyThirdPartyService `json:"third_party_services"`
		}
		if !decodeAdminPrivacyJSON(w, r, &request) {
			return
		}
		settings := s.config.Privacy
		if request.HashReportIPs != nil {
			settings.HashReportIPs = *request.HashReportIPs
		}
		if request.ConsentPolicyVersion != nil {
			settings.ConsentPolicyVersion = *request.ConsentPolicyVersion
		}
		if request.ConsentShowUntilAcknowledged != nil {
			settings.ConsentShowUntilAcknowledged = *request.ConsentShowUntilAcknowledged
		}
		if request.ConsentShowPreferences != nil {
			settings.ConsentShowPreferences = *request.ConsentShowPreferences
		}
		if request.ConsentMessage != nil {
			settings.ConsentMessage = *request.ConsentMessage
		}
		if request.ConsentMessageIfSold != nil {
			settings.ConsentMessageIfSold = *request.ConsentMessageIfSold
		}
		if request.ConsentPolicyText != nil {
			settings.ConsentPolicyText = *request.ConsentPolicyText
		}
		if request.ConsentPolicyURL != nil {
			settings.ConsentPolicyURL = *request.ConsentPolicyURL
		}
		if request.ConsentDeclineText != nil {
			settings.ConsentDeclineText = *request.ConsentDeclineText
		}
		if request.ConsentAcceptText != nil {
			settings.ConsentAcceptText = *request.ConsentAcceptText
		}
		if request.ConsentPreferencesText != nil {
			settings.ConsentPreferencesText = *request.ConsentPreferencesText
		}
		if request.DataSold != nil {
			settings.DataSold = *request.DataSold
		}
		if request.DataStoredOnServer != nil {
			settings.DataStoredOnServer = *request.DataStoredOnServer
		}
		if request.DataSharing != nil {
			settings.DataSharing = *request.DataSharing
		}
		if request.RetentionPeriod != nil {
			settings.RetentionPeriod = *request.RetentionPeriod
		}
		if request.RetentionExportAvailable != nil {
			settings.RetentionExportAvailable = *request.RetentionExportAvailable
		}
		if request.RetentionDeletionAvailable != nil {
			settings.RetentionDeletionAvailable = *request.RetentionDeletionAvailable
		}
		if request.CookieEssential != nil {
			settings.CookieEssential = *request.CookieEssential
		}
		if request.CookiePreferences != nil {
			settings.CookiePreferences = *request.CookiePreferences
		}
		if request.CookieAnalytics != nil {
			settings.CookieAnalytics = *request.CookieAnalytics
		}
		if request.ThirdPartyServices != nil {
			settings.ThirdPartyServices = *request.ThirdPartyServices
		}
		changed := changedPrivacyKeys(s.config.Privacy, settings)
		if len(changed) > 0 {
			if err := config.SetPrivacyConfig(settings); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, err.Error())
				return
			}
			s.config.Privacy = settings
			if s.auditService != nil {
				_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "config.updated", "server.privacy", 0, "changed_keys="+strings.Join(changed, ","), true, nil)
			}
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	apiresponse.Success(w, s.config.Privacy)
}

func decodeAdminPrivacyJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_invalid")
		return false
	}
	return true
}

func changedPrivacyKeys(before, after config.PrivacyConfig) []string {
	var changed []string
	if before.HashReportIPs != after.HashReportIPs {
		changed = append(changed, "hash_report_ips")
	}
	if before.DataSold != after.DataSold {
		changed = append(changed, "data.sold")
	}
	if before.DataStoredOnServer != after.DataStoredOnServer {
		changed = append(changed, "data.stored_on_server")
	}
	if !reflect.DeepEqual(before.DataSharing, after.DataSharing) {
		changed = append(changed, "data.sharing")
	}
	if before.RetentionPeriod != after.RetentionPeriod {
		changed = append(changed, "retention.period")
	}
	if before.RetentionExportAvailable != after.RetentionExportAvailable {
		changed = append(changed, "retention.export_available")
	}
	if before.RetentionDeletionAvailable != after.RetentionDeletionAvailable {
		changed = append(changed, "retention.deletion_available")
	}
	if !reflect.DeepEqual(before.CookieEssential, after.CookieEssential) {
		changed = append(changed, "cookies.essential")
	}
	if !reflect.DeepEqual(before.CookiePreferences, after.CookiePreferences) {
		changed = append(changed, "cookies.preferences")
	}
	if !reflect.DeepEqual(before.CookieAnalytics, after.CookieAnalytics) {
		changed = append(changed, "cookies.analytics")
	}
	if !reflect.DeepEqual(before.ThirdPartyServices, after.ThirdPartyServices) {
		changed = append(changed, "third_party.services")
	}
	if before.ConsentShowUntilAcknowledged != after.ConsentShowUntilAcknowledged {
		changed = append(changed, "consent.show_until_acknowledged")
	}
	if before.ConsentShowPreferences != after.ConsentShowPreferences {
		changed = append(changed, "consent.show_preferences")
	}
	if before.ConsentPolicyVersion != after.ConsentPolicyVersion {
		changed = append(changed, "consent.policy.version")
	}
	if before.ConsentPolicyText != after.ConsentPolicyText {
		changed = append(changed, "consent.policy.text")
	}
	if before.ConsentPolicyURL != after.ConsentPolicyURL {
		changed = append(changed, "consent.policy.url")
	}
	if before.ConsentMessage != after.ConsentMessage {
		changed = append(changed, "consent.message")
	}
	if before.ConsentMessageIfSold != after.ConsentMessageIfSold {
		changed = append(changed, "consent.message_if_sold")
	}
	if before.ConsentDeclineText != after.ConsentDeclineText {
		changed = append(changed, "consent.buttons.decline")
	}
	if before.ConsentAcceptText != after.ConsentAcceptText {
		changed = append(changed, "consent.buttons.accept")
	}
	if before.ConsentPreferencesText != after.ConsentPreferencesText {
		changed = append(changed, "consent.preferences_text")
	}
	sort.Strings(changed)
	return changed
}
