package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/paths"
)

var databaseSettingKeys = map[string]bool{
	"driver": true, "url": true, "token": true, "host": true, "port": true,
	"name": true, "username": true, "password": true, "sslmode": true,
}

func (s *Server) handleAdminDatabaseSettingsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPut:
		s.saveAdminDatabaseSettings(w, r)
	case http.MethodPost:
		s.testAdminDatabaseSettings(w, r)
	default:
		w.Header().Set("Allow", "PUT, POST")
		apiresponse.ErrorForStatus(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) saveAdminDatabaseSettings(w http.ResponseWriter, r *http.Request) {
	settings, password, token, keys, err := parseDatabaseSettingsRequest(w, r)
	if err != nil {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), map[string]string{"field": databaseField(err)})
		return
	}
	if err := config.SaveDatabaseSettings(settings, password, token, s.config.EncryptionKey); err != nil {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), map[string]string{"field": databaseField(err)})
		return
	}
	if s.auditService != nil {
		if actor := admin.FromContext(r.Context()); actor != nil {
			_ = s.auditService.LogAction(r.Context(), int64(actor.ID), actor.Username, "config.updated", "db", 0, "changed_keys="+strings.Join(keys, ","), true, nil)
		}
	}
	driver := settings.Driver
	if driver == "" {
		driver = settings.Type
	}
	apiresponse.Success(w, map[string]any{"saved": true, "restart_required": true, "driver": driver})
}

func (s *Server) testAdminDatabaseSettings(w http.ResponseWriter, r *http.Request) {
	settings, password, token, _, err := parseDatabaseSettingsRequest(w, r)
	if err != nil {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "database connection settings are invalid", map[string]string{"field": databaseField(err)})
		return
	}
	if password != nil {
		settings.Password = *password
	} else {
		settings.Password = s.config.Database.Password
	}
	if token != nil {
		settings.Token = *token
	} else {
		settings.Token = s.config.Database.Token
	}
	if err := config.ValidateDatabaseSettings(settings); err != nil {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "database connection settings are invalid", map[string]string{"field": databaseField(err)})
		return
	}
	settings.Type = settings.Driver
	if settings.DSN == "" {
		settings.DSN = settings.URL
	}
	if settings.Type == "sqlite" && settings.DSN == "" {
		settings.DSN = filepath.Join(paths.DatabaseDir(), "server.db")
	}
	if err := database.CheckConnection(r.Context(), settings); err != nil {
		apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "database connection failed", map[string]string{"field": "connection"})
		return
	}
	apiresponse.Success(w, map[string]bool{"ok": true})
}

func (s *Server) handleAdminDatabaseSettingsPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	lang := requestPageLanguage(r)
	data := AdminSectionPageData{
		PageData:             PageData{Title: i18n.T(lang, "admin_database_page.title"), Active: "database", User: account},
		Description:          i18n.T(lang, "admin_database_page.lead"),
		DatabaseSettingsPage: true, DatabaseDriver: s.config.Database.Type,
		DatabaseURL: safeDatabaseURL(s.config.Database.URL), DatabaseHost: s.config.Database.Host,
		DatabasePort: s.config.Database.Port, DatabaseName: s.config.Database.Name,
		DatabaseUsername: s.config.Database.Username, DatabaseSSLMode: s.config.Database.SSLMode,
		DatabasePasswordConfigured: s.config.Database.Password != "",
		DatabaseTokenConfigured:    s.config.Database.Token != "",
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = i18n.T(lang, "admin_database_page.form_error")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = i18n.T(lang, "admin_database_page.csrf_error")
		} else {
			submittedURL := strings.TrimSpace(r.FormValue("url"))
			currentURL := s.config.Database.URL
			if hasDatabaseURLCredentials(currentURL) && submittedURL == safeDatabaseURL(currentURL) {
				submittedURL = currentURL
			}
			settings := config.DatabaseConfig{Driver: strings.TrimSpace(r.FormValue("driver")), Type: strings.TrimSpace(r.FormValue("driver")), URL: submittedURL, Host: strings.TrimSpace(r.FormValue("host")), Port: strings.TrimSpace(r.FormValue("port")), Name: strings.TrimSpace(r.FormValue("name")), Username: strings.TrimSpace(r.FormValue("username")), SSLMode: strings.TrimSpace(r.FormValue("sslmode"))}
			password, token := databasePageSecret(r, "password", "clear_password"), databasePageSecret(r, "token", "clear_token")
			settings.Password, settings.Token = s.config.Database.Password, s.config.Database.Token
			if password != nil {
				settings.Password = *password
			}
			if token != nil {
				settings.Token = *token
			}
			switch r.FormValue("action") {
			case "test":
				if settings.URL != "" {
					settings.DSN = settings.URL
				} else if settings.Type == "sqlite" {
					settings.DSN = s.config.Database.DSN
					if settings.DSN == "" {
						settings.DSN = filepath.Join(paths.DatabaseDir(), "server.db")
					}
				}
				if err := config.ValidateDatabaseSettings(settings); err != nil {
					data.Error = i18n.T(lang, "admin_database_page.validation_error")
				} else if err := database.CheckConnection(r.Context(), settings); err != nil {
					data.Error = i18n.T(lang, "admin_database_page.test_failure")
				} else {
					data.Notice = i18n.T(lang, "admin_database_page.test_success")
				}
			case "save":
				if err := config.SaveDatabaseSettings(settings, password, token, s.config.EncryptionKey); err != nil {
					data.Error = databaseSafeValidationError(err)
				} else {
					if s.auditService != nil {
						keys := []string{"db.driver", "db.host", "db.name", "db.port", "db.sslmode", "db.url", "db.username"}
						if password != nil {
							keys = append(keys, "db.password")
						}
						if token != nil {
							keys = append(keys, "db.token")
						}
						sort.Strings(keys)
						_ = s.auditService.LogAction(r.Context(), account.ID, account.Username, "config.updated", "db", 0, "changed_keys="+strings.Join(keys, ","), true, nil)
					}
					http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/database?saved=1", http.StatusSeeOther)
					return
				}
			default:
				data.Error = i18n.T(lang, "admin_database_page.action_error")
			}
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = i18n.T(lang, "admin_database_page.saved")
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	data.NoIndex = true
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/database.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Database settings page could not be rendered", err)
	}
}

func databasePageSecret(r *http.Request, field, clearField string) *string {
	if r.FormValue(clearField) == "1" {
		value := ""
		return &value
	}
	value := r.FormValue(field)
	if value == "" {
		return nil
	}
	return &value
}

func databaseSafeValidationError(err error) string {
	message := err.Error()
	field, detail, found := strings.Cut(message, ":")
	if !found {
		return "Database settings are invalid."
	}
	return strings.TrimSpace(field) + ": " + strings.TrimSpace(detail)
}

func safeDatabaseURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User == nil {
		return raw
	}
	parsed.User = nil
	return parsed.String()
}

func hasDatabaseURLCredentials(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && parsed.User != nil
}

func parseDatabaseSettingsRequest(w http.ResponseWriter, r *http.Request) (config.DatabaseConfig, *string, *string, []string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	var values map[string]json.RawMessage
	if err := decoder.Decode(&values); err != nil || values == nil {
		return config.DatabaseConfig{}, nil, nil, nil, fmt.Errorf("body: invalid JSON object")
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return config.DatabaseConfig{}, nil, nil, nil, fmt.Errorf("body: trailing data")
	}
	settings := config.DatabaseConfig{}
	stringsByKey := map[string]*string{
		"driver": &settings.Driver, "url": &settings.URL, "host": &settings.Host,
		"name": &settings.Name, "username": &settings.Username,
		"sslmode": &settings.SSLMode,
	}
	var password, token *string
	keys := make([]string, 0, len(values))
	for key, raw := range values {
		if !databaseSettingKeys[key] {
			return config.DatabaseConfig{}, nil, nil, nil, fmt.Errorf("%s: unsupported setting", key)
		}
		keys = append(keys, "db."+key)
		if key == "password" || key == "token" {
			if string(raw) == "null" {
				value := ""
				if key == "password" {
					password = &value
				} else {
					token = &value
				}
				continue
			}
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				return config.DatabaseConfig{}, nil, nil, nil, fmt.Errorf("%s: must be a string or null", key)
			}
			if value != "" {
				if key == "password" {
					password = &value
				} else {
					token = &value
				}
			}
			continue
		}
		if key == "port" {
			if err := json.Unmarshal(raw, &settings.Port); err != nil {
				var port int
				if json.Unmarshal(raw, &port) != nil || port < 1 || port > 65535 {
					return config.DatabaseConfig{}, nil, nil, nil, fmt.Errorf("port: must be an integer between 1 and 65535 or an empty string")
				}
				settings.Port = strconv.Itoa(port)
			}
			continue
		}
		target := stringsByKey[key]
		if target == nil {
			return config.DatabaseConfig{}, nil, nil, nil, fmt.Errorf("%s: unsupported setting", key)
		}
		if err := json.Unmarshal(raw, target); err != nil {
			return config.DatabaseConfig{}, nil, nil, nil, fmt.Errorf("%s: must be a string", key)
		}
	}
	if settings.Driver == "" {
		return config.DatabaseConfig{}, nil, nil, nil, fmt.Errorf("driver: is required")
	}
	sort.Strings(keys)
	if settings.Port != "" {
		if _, err := strconv.Atoi(settings.Port); err != nil {
			return config.DatabaseConfig{}, nil, nil, nil, fmt.Errorf("port: must be numeric")
		}
	}
	settings.Type = settings.Driver
	return settings, password, token, keys, nil
}

func databaseField(err error) string {
	message := err.Error()
	if field, _, ok := strings.Cut(message, ":"); ok {
		return field
	}
	return "connection"
}
