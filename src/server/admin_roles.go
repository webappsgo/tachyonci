package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/common/i18n"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

type adminRolesPageData struct {
	PageData
	Roles       []users.Role
	Role        users.Role
	RoleID      int64
	Edit        bool
	Permissions []adminRolePermission
	Error       string
	Notice      string
}

type adminRolePermission struct {
	Name    string
	Checked bool
	Locked  bool
}

func (s *Server) handleAdminRolesPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			localizedHTTPError(w, r, http.StatusForbidden, "errors.csrf_invalid")
			return
		}
		s.handleAdminRolesPagePost(w, r)
		return
	}
	data := adminRolesPageData{Edit: r.PathValue("id") != ""}
	var listErr error
	data.Roles, listErr = users.NewRepository(s.db).ListRoles(r.Context())
	if listErr != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), listErr)
		return
	}
	if data.Edit {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id < 1 {
			s.handle404(w, r)
			return
		}
		data.RoleID = id
		data.Role, err = users.NewRepository(s.db).GetRole(r.Context(), id)
		if err != nil {
			s.handle404(w, r)
			return
		}
	}
	selected := make(map[string]bool)
	for _, permission := range data.Role.Permissions {
		selected[permission] = true
	}
	for _, permission := range users.CanonicalRegularUserPermissions() {
		data.Permissions = append(data.Permissions, adminRolePermission{Name: permission, Checked: selected[permission], Locked: data.Edit && data.Role.Builtin})
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = "admin_roles.notice_saved"
	}
	switch r.URL.Query().Get("error") {
	case "validation":
		data.Error = "admin_roles.error_validation"
	case "duplicate":
		data.Error = "admin_roles.error_duplicate"
	case "builtin":
		data.Error = "admin_roles.error_builtin"
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	s.populatePageData(&data.PageData, r)
	if data.Edit {
		data.Title = i18n.T(data.Lang, "admin_roles.edit_title") + " " + data.Role.Name
		data.NoIndex = true
	} else {
		data.Title = i18n.T(data.Lang, "admin_roles.title")
	}
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/roles.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}

func (s *Server) handleAdminRolesPagePost(w http.ResponseWriter, r *http.Request) {
	repository := users.NewRepository(s.db)
	var resultErr error
	pathID := r.PathValue("id")
	redirectPath := r.URL.Path
	if strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/delete") {
		redirectPath = pathIDBase(r.URL.Path)
		idText := strings.TrimSuffix(pathID, "/delete")
		if idText == pathID {
			idText = strings.TrimSuffix(strings.TrimSuffix(r.URL.Path, "/delete"), "/")
			idText = idText[strings.LastIndex(idText, "/")+1:]
		}
		id, err := strconv.ParseInt(idText, 10, 64)
		if err != nil || id < 1 {
			s.handle404(w, r)
			return
		}
		role, err := repository.GetRole(r.Context(), id)
		if err != nil {
			s.handle404(w, r)
			return
		}
		if r.FormValue("confirm") != role.Name {
			resultErr = users.ErrRoleNameInvalid
		} else {
			replacementID, parseErr := strconv.ParseInt(r.FormValue("replacement_role_id"), 10, 64)
			if parseErr != nil {
				resultErr = users.ErrRoleNotFound
			} else {
				resultErr = repository.DeleteRole(r.Context(), id, replacementID)
			}
		}
		if resultErr == nil {
			http.Redirect(w, r, pathIDBase(r.URL.Path)+"?saved=1", http.StatusSeeOther)
			return
		}
	} else if pathID == "" {
		_, resultErr = repository.CreateRole(r.Context(), users.RoleRequest{Name: r.FormValue("name"), Permissions: r.Form["permissions"]})
		if resultErr == nil {
			http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/")+"?saved=1", http.StatusSeeOther)
			return
		}
	} else {
		id, err := strconv.ParseInt(pathID, 10, 64)
		if err != nil || id < 1 {
			s.handle404(w, r)
			return
		}
		_, resultErr = repository.UpdateRole(r.Context(), id, users.RoleRequest{Name: r.FormValue("name"), Permissions: r.Form["permissions"]})
		if resultErr == nil {
			http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/")+"?saved=1", http.StatusSeeOther)
			return
		}
	}
	if errors.Is(resultErr, users.ErrRoleNotFound) || errors.Is(resultErr, users.ErrRoleNameInvalid) || errors.Is(resultErr, users.ErrRolePermissionInvalid) {
		http.Redirect(w, r, redirectPath+"?error=validation", http.StatusSeeOther)
		return
	}
	if errors.Is(resultErr, users.ErrRoleNameConflict) {
		http.Redirect(w, r, redirectPath+"?error=duplicate", http.StatusSeeOther)
		return
	}
	if errors.Is(resultErr, users.ErrRoleBuiltin) {
		http.Redirect(w, r, redirectPath+"?error=builtin", http.StatusSeeOther)
		return
	}
	if resultErr != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "errors.settings_unavailable"), resultErr)
	}
}

func pathIDBase(path string) string {
	path = strings.TrimSuffix(path, "/delete")
	return path[:strings.LastIndex(path, "/")]
}

func (s *Server) handleAdminRolesAPI(w http.ResponseWriter, r *http.Request) {
	repository := users.NewRepository(s.db)
	idText := r.PathValue("id")
	if idText == "" {
		switch r.Method {
		case http.MethodGet:
			roles, err := repository.ListRoles(r.Context())
			if err != nil {
				apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "role catalogue unavailable")
				return
			}
			apiresponse.Success(w, roles)
		case http.MethodPost:
			var request users.RoleRequest
			if !decodeRoleRequest(w, r, &request) {
				return
			}
			role, err := repository.CreateRole(r.Context(), request)
			if err != nil {
				writeRoleError(w, err)
				return
			}
			apiresponse.Write(w, http.StatusCreated, role)
		default:
			w.Header().Set("Allow", "GET, POST")
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}
		return
	}
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil || id < 1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.validation_failed")
		return
	}
	switch r.Method {
	case http.MethodGet:
		role, err := repository.GetRole(r.Context(), id)
		if err != nil {
			writeRoleError(w, err)
			return
		}
		apiresponse.Success(w, role)
	case http.MethodPatch:
		var request users.RoleRequest
		if !decodeRoleRequest(w, r, &request) {
			return
		}
		role, err := repository.UpdateRole(r.Context(), id, request)
		if err != nil {
			writeRoleError(w, err)
			return
		}
		apiresponse.Success(w, role)
	case http.MethodDelete:
		var request users.RoleDeleteRequest
		if !decodeRoleRequest(w, r, &request) {
			return
		}
		if request.ReplacementRoleID < 1 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.validation_failed")
			return
		}
		if err := repository.DeleteRole(r.Context(), id, request.ReplacementRoleID); err != nil {
			writeRoleError(w, err)
			return
		}
		apiresponse.Write(w, http.StatusNoContent, nil)
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func decodeRoleRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.validation_failed")
		return false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.validation_failed")
		return false
	}
	return true
}

func writeRoleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, users.ErrRoleNotFound):
		apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "role ID is stale or does not exist")
	case errors.Is(err, users.ErrRoleBuiltin):
		apiresponse.ErrorForStatus(w, http.StatusForbidden, "built-in roles are immutable")
	case errors.Is(err, users.ErrRoleNameConflict):
		apiresponse.ErrorForStatus(w, http.StatusConflict, "role name already exists")
	case errors.Is(err, users.ErrRolePermissionInvalid):
		apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "role name or permissions are invalid")
	default:
		apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "role name or permissions are invalid")
	}
}
