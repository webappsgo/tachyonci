package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/infrastructure"
	users "github.com/webappsgo/tachyonci/src/user"
)

type infrastructurePageData struct {
	PageData
	Connections []infrastructure.Connection
	Error       string
	Notice      string
}

type budgetProviderPageData struct {
	Name           string
	Budget         string
	Spend          string
	SpendAvailable bool
}

type budgetsPageData struct {
	PageData
	MonthlyBudget string
	Providers     []budgetProviderPageData
	Error         string
	Notice        string
}

func (s *Server) handleInfrastructureConnectionsAPI(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if s.infrastructureService == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.infrastructure_unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		connections, err := s.infrastructureService.ListConnections(r.Context(), user.ID)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "connections could not be loaded")
			return
		}
		apiresponse.Success(w, connections)
	case http.MethodPost:
		var request infrastructure.CreateConnectionRequest
		if err := decodeInfrastructureJSON(w, r, &request); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid connection request")
			return
		}
		connection, err := s.infrastructureService.CreateConnection(r.Context(), user.ID, request)
		if err != nil {
			writeInfrastructureError(w, err)
			return
		}
		apiresponse.Write(w, http.StatusCreated, map[string]any{"data": connection})
	default:
		w.Header().Set("Allow", "GET, POST")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

func (s *Server) handleInfrastructureConnectionAPI(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if s.infrastructureService == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.infrastructure_unavailable")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/"+s.config.Server.APIVersion+"/infrastructure/connections/")
	if id == "" || strings.Contains(id, "/") {
		apiresponse.ErrorForStatus(w, http.StatusNotFound, "connection not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		connection, err := s.infrastructureService.GetConnection(r.Context(), user.ID, id)
		if err != nil {
			writeInfrastructureError(w, err)
			return
		}
		apiresponse.Success(w, connection)
	case http.MethodPatch:
		var request infrastructure.UpdateConnectionRequest
		if err := decodeInfrastructureJSON(w, r, &request); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid connection update")
			return
		}
		connection, err := s.infrastructureService.UpdateConnection(r.Context(), user.ID, id, request)
		if err != nil {
			writeInfrastructureError(w, err)
			return
		}
		apiresponse.Success(w, connection)
	case http.MethodDelete:
		if err := s.infrastructureService.DeleteConnection(r.Context(), user.ID, id); err != nil {
			writeInfrastructureError(w, err)
			return
		}
		apiresponse.Write(w, http.StatusNoContent, nil)
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

func (s *Server) handleUserBudgetsAPI(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if s.infrastructureService == nil {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "budget service is unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		settings, err := s.infrastructureService.GetBudgets(r.Context(), user.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.budgets_unavailable")
			return
		}
		apiresponse.Success(w, settings)
	case http.MethodPut:
		var request infrastructure.BudgetUpdateRequest
		if err := decodeInfrastructureJSON(w, r, &request); err != nil {
			apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid budget request")
			return
		}
		if err := s.infrastructureService.SetBudgets(r.Context(), user.ID, request.MonthlyBudget, request.ProviderBudgets); err != nil {
			writeInfrastructureError(w, err)
			return
		}
		settings, err := s.infrastructureService.GetBudgets(r.Context(), user.ID)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.budgets_unavailable")
			return
		}
		apiresponse.Success(w, settings)
	default:
		w.Header().Set("Allow", "GET, PUT")
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
	}
}

func (s *Server) handleDestroyHourlyInstancesAPI(w http.ResponseWriter, r *http.Request) {
	if users.GetUserFromContext(r.Context()) == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
		return
	}
	apiresponse.ErrorWithStatus(w, http.StatusServiceUnavailable, "MAINTENANCE", "hourly instance cleanup is unavailable because no provider cleanup backend is configured")
}

func (s *Server) handleUserInfrastructurePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if s.infrastructureService == nil {
		s.handleError(w, r, http.StatusServiceUnavailable, i18n.T(requestPageLanguage(r), "user_infrastructure_page.unavailable"), errors.New("infrastructure service is unavailable"))
		return
	}
	page := infrastructurePageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_infrastructure_page.title"), Active: "infrastructure", NoIndex: true}}
	s.populatePageData(&page.PageData, r)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		if err := r.ParseForm(); err != nil {
			page.Error = "user_infrastructure_page.error_form"
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			page.Error = "user_infrastructure_page.error_csrf"
		} else {
			s.applyInfrastructureForm(r, user.ID, &page)
		}
		if page.Error != "" {
			w.WriteHeader(http.StatusBadRequest)
		} else if page.Notice != "" {
			http.Redirect(w, r, "/users/infrastructure?saved=1", http.StatusSeeOther)
			return
		}
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = "user_infrastructure_page.saved"
	}
	connections, err := s.infrastructureService.ListConnections(r.Context(), user.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_infrastructure_page.load_error"), err)
		return
	}
	page.Connections = connections
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_infrastructure.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_infrastructure_page.render_error"), err)
	}
}

func (s *Server) applyInfrastructureForm(r *http.Request, userID int, page *infrastructurePageData) {
	if s.infrastructureService == nil {
		page.Error = "user_infrastructure_page.unavailable"
		return
	}
	action := r.FormValue("action")
	var err error
	switch action {
	case "create":
		var request infrastructure.CreateConnectionRequest
		request.Kind = infrastructure.Kind(r.FormValue("kind"))
		request.Provider = strings.TrimSpace(r.FormValue("provider"))
		request.Name = strings.TrimSpace(r.FormValue("name"))
		request.Details, err = parseConnectionFormJSON(r.FormValue("details"))
		if err == nil {
			request.Credentials, err = parseConnectionFormJSON(r.FormValue("credentials"))
		}
		if err == nil {
			_, err = s.infrastructureService.CreateConnection(r.Context(), userID, request)
		}
	case "update":
		id := r.FormValue("connection_id")
		request := infrastructure.UpdateConnectionRequest{Name: strings.TrimSpace(r.FormValue("name"))}
		if value := strings.TrimSpace(r.FormValue("details")); value != "" {
			request.Details, err = parseConnectionFormJSON(value)
		}
		if err == nil {
			if value := strings.TrimSpace(r.FormValue("credentials")); value != "" {
				request.Credentials, err = parseConnectionFormJSON(value)
			}
		}
		if err == nil {
			_, err = s.infrastructureService.UpdateConnection(r.Context(), userID, id, request)
		}
	case "delete":
		err = s.infrastructureService.DeleteConnection(r.Context(), userID, r.FormValue("connection_id"))
	default:
		page.Error = "user_infrastructure_page.error_action"
		return
	}
	if err != nil {
		page.Error = "user_infrastructure_page.error_save"
		return
	}
	page.Notice = "user_infrastructure_page.saved"
}

func (s *Server) handleUserBudgetsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if s.infrastructureService == nil {
		s.handleError(w, r, http.StatusServiceUnavailable, i18n.T(requestPageLanguage(r), "user_budgets_page.unavailable_error"), errors.New("infrastructure service is unavailable"))
		return
	}
	page := budgetsPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "user_budgets_page.title"), Active: "budgets", NoIndex: true}}
	s.populatePageData(&page.PageData, r)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		if err := r.ParseForm(); err != nil {
			page.Error = "user_budgets_page.error_form"
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			page.Error = "user_budgets_page.error_csrf"
		} else if err := s.applyBudgetsForm(r, user.ID); err != nil {
			page.Error = "user_budgets_page.error_save"
		} else {
			http.Redirect(w, r, "/users/budgets?saved=1", http.StatusSeeOther)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = "user_budgets_page.saved"
	}
	settings, err := s.infrastructureService.GetBudgets(r.Context(), user.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_budgets_page.load_error"), err)
		return
	}
	if settings.MonthlyBudget != nil {
		page.MonthlyBudget = strconv.FormatFloat(*settings.MonthlyBudget, 'f', 2, 64)
	}
	for _, provider := range infrastructure.CloudProviders() {
		providerPage := budgetProviderPageData{Name: provider, SpendAvailable: settings.SpendAvailable[provider]}
		if value, ok := settings.ProviderBudgets[provider]; ok {
			providerPage.Budget = strconv.FormatFloat(value, 'f', 2, 64)
		}
		if providerPage.SpendAvailable {
			providerPage.Spend = strconv.FormatFloat(settings.ProviderSpend[provider], 'f', 2, 64)
		}
		page.Providers = append(page.Providers, providerPage)
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_budgets.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "user_budgets_page.render_error"), err)
	}
}

func (s *Server) applyBudgetsForm(r *http.Request, userID int) error {
	var monthly *float64
	if value := strings.TrimSpace(r.FormValue("monthly_budget")); value != "" {
		parsed, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return infrastructure.ErrInvalid
		}
		monthly = &parsed
	}
	providers := make(map[string]float64)
	for _, provider := range infrastructure.CloudProviders() {
		field := "provider_budget_" + provider
		if value := strings.TrimSpace(r.FormValue(field)); value != "" {
			parsed, err := strconv.ParseFloat(value, 64)
			if err != nil {
				return infrastructure.ErrInvalid
			}
			providers[provider] = parsed
		}
	}
	return s.infrastructureService.SetBudgets(r.Context(), userID, monthly, providers)
}

func decodeInfrastructureJSON(w http.ResponseWriter, r *http.Request, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON value")
	}
	return nil
}

func parseConnectionFormJSON(value string) (map[string]string, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var result map[string]string
	if err := json.Unmarshal([]byte(value), &result); err != nil {
		return nil, err
	}
	return result, nil
}

func writeInfrastructureError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, infrastructure.ErrNotFound):
		apiresponse.ErrorWithStatus(w, http.StatusNotFound, "NOT_FOUND", "infrastructure connection not found")
	case errors.Is(err, infrastructure.ErrInvalid):
		apiresponse.ErrorWithStatus(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid infrastructure connection or budget")
	case errors.Is(err, infrastructure.ErrConflict):
		apiresponse.ErrorWithStatus(w, http.StatusConflict, "CONFLICT", "a connection with that name already exists")
	case errors.Is(err, infrastructure.ErrConnectionInUse):
		apiresponse.ErrorWithStatus(w, http.StatusConflict, "CONFLICT", "storage connection is referenced by a project or retained artifact")
	default:
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "infrastructure operation failed")
	}
}
