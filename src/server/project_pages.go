package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	artifacts "github.com/webappsgo/tachyonci/src/artifact"
	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	credentials "github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/infrastructure"
	"github.com/webappsgo/tachyonci/src/paths"
	projects "github.com/webappsgo/tachyonci/src/project"
	users "github.com/webappsgo/tachyonci/src/user"
)

const projectPageLogLimit = 256 * 1024

type userProjectsPageData struct {
	PageData
	Projects []*projects.Project
	Error    string
	Saved    bool
}

type userProjectPageData struct {
	PageData
	Project            *projects.Project
	Builds             []*builds.Build
	Credentials        []*credentials.ProjectCredential
	StorageConnections []infrastructure.Connection
	Error              string
	Saved              bool
	CredentialsSaved   bool
	Queued             bool
}

type userBuildPageData struct {
	PageData
	Project   *projects.Project
	Build     *builds.Build
	Log       string
	Artifacts []*artifacts.Artifact
	Error     string
	Canceled  bool
	CanCancel bool
}

// handleUserProjects renders and creates projects owned by the signed-in user.
func (s *Server) handleUserProjects(w http.ResponseWriter, r *http.Request) {
	user, ok := regularProjectPageUser(w, r)
	if !ok {
		return
	}
	if !s.requireProjectPagePermission(w, r, user) {
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			s.handleError(w, r, http.StatusBadRequest, i18n.T(requestPageLanguage(r), "projects_pages.error_form"), nil)
			return
		}
		if !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		request := projects.CreateProjectRequest{
			Name:           strings.TrimSpace(r.FormValue("name")),
			RepositoryURL:  strings.TrimSpace(r.FormValue("repository_url")),
			Branch:         strings.TrimSpace(r.FormValue("branch")),
			PipelineConfig: []byte(strings.TrimSpace(r.FormValue("pipeline_config"))),
			AutoDetect:     r.FormValue("auto_detect") == "on",
		}
		if len(request.PipelineConfig) > 0 && !json.Valid(request.PipelineConfig) {
			s.renderUserProjects(w, r, user, "projects_pages.error_pipeline_json", http.StatusUnprocessableEntity, false)
			return
		}
		project, err := s.projectService.Create(r.Context(), user.ID, &request)
		if err != nil {
			message := "projects_pages.error_create"
			switch {
			case errors.Is(err, projects.ErrProjectNameExists):
				message = "projects_pages.error_name_exists"
			case errors.Is(err, projects.ErrInvalidProjectName), errors.Is(err, projects.ErrProjectNameTooShort):
				message = "projects_pages.error_name"
			case errors.Is(err, projects.ErrInvalidRepositoryURL):
				message = "projects_pages.error_repository"
			case errors.Is(err, projects.ErrInvalidStorageConnection):
				message = "projects_pages.error_storage_connection"
			}
			s.renderUserProjects(w, r, user, message, http.StatusUnprocessableEntity, false)
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/projects/%d", project.ID), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.handleError(w, r, http.StatusMethodNotAllowed, i18n.T(requestPageLanguage(r), "projects_pages.error_method"), nil)
		return
	}
	s.renderUserProjects(w, r, user, "", http.StatusOK, r.URL.Query().Get("saved") == "1")
}

func (s *Server) renderUserProjects(w http.ResponseWriter, r *http.Request, user *users.User, errorKey string, status int, saved bool) {
	data := userProjectsPageData{
		PageData: PageData{Title: i18n.T(requestPageLanguage(r), "projects_pages.title"), Active: "projects", User: pageUserContext(user), NoIndex: true},
		Error:    errorKey,
		Saved:    saved,
	}
	if s.projectService == nil {
		data.Error = "projects_pages.error_unavailable"
		status = http.StatusServiceUnavailable
	} else if projectsList, err := s.projectService.ListByUser(r.Context(), user.ID); err != nil {
		data.Error = "projects_pages.error_load"
		status = http.StatusInternalServerError
	} else {
		data.Projects = projectsList
	}
	s.renderProjectPage(w, r, &data, status)
}

// handleUserProjectPage renders an owned project, its builds, and its forms.
func (s *Server) handleUserProjectPage(w http.ResponseWriter, r *http.Request) {
	user, ok := regularProjectPageUser(w, r)
	if !ok {
		return
	}
	if !s.requireProjectPagePermission(w, r, user) {
		return
	}
	projectID, ok := projectPageID(r, "project_id")
	if !ok || s.projectService == nil {
		s.handle404(w, r)
		return
	}
	project, err := s.projectService.GetByID(r.Context(), projectID)
	if err != nil || project.UserID != user.ID {
		s.handle404(w, r)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			s.renderUserProject(w, r, user, project, "projects_pages.error_form", http.StatusBadRequest, false, false)
			return
		}
		if !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		switch r.FormValue("action") {
		case "credential_create":
			if s.credentialService == nil {
				s.renderUserProject(w, r, user, project, "projects_pages.credentials_unavailable", http.StatusServiceUnavailable, false, false)
				return
			}
			request := &credentials.CreateProjectCredentialRequest{
				Type:        credentials.CredentialType(strings.TrimSpace(r.FormValue("credential_type"))),
				Name:        strings.TrimSpace(r.FormValue("credential_name")),
				Description: strings.TrimSpace(r.FormValue("credential_description")),
				Value:       r.FormValue("credential_value"),
			}
			if _, err := s.credentialService.CreateProjectCredential(r.Context(), project.ID, user.ID, request); err != nil {
				s.renderUserProject(w, r, user, project, "projects_pages.credentials_save_error", http.StatusUnprocessableEntity, false, false)
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/projects/%d?credentials_saved=1", project.ID), http.StatusSeeOther)
		case "credential_update":
			if s.credentialService == nil {
				s.renderUserProject(w, r, user, project, "projects_pages.credentials_unavailable", http.StatusServiceUnavailable, false, false)
				return
			}
			credentialID, err := strconv.Atoi(r.FormValue("credential_id"))
			if err != nil || credentialID < 1 {
				s.renderUserProject(w, r, user, project, "projects_pages.credentials_save_error", http.StatusBadRequest, false, false)
				return
			}
			if !s.userOwnsProjectCredential(r.Context(), project.ID, user.ID, credentialID) {
				s.handle404(w, r)
				return
			}
			request := &credentials.UpdateProjectCredentialRequest{
				Name:        strings.TrimSpace(r.FormValue("credential_name")),
				Description: strings.TrimSpace(r.FormValue("credential_description")),
				Value:       r.FormValue("credential_value"),
			}
			if _, err := s.credentialService.UpdateProjectCredential(r.Context(), credentialID, user.ID, request); err != nil {
				s.renderUserProject(w, r, user, project, "projects_pages.credentials_save_error", http.StatusUnprocessableEntity, false, false)
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/projects/%d?credentials_saved=1", project.ID), http.StatusSeeOther)
		case "credential_delete":
			if s.credentialService == nil {
				s.renderUserProject(w, r, user, project, "projects_pages.credentials_unavailable", http.StatusServiceUnavailable, false, false)
				return
			}
			credentialID, err := strconv.Atoi(r.FormValue("credential_id"))
			if err != nil || credentialID < 1 || r.FormValue("confirm_credential_delete") != "delete" {
				s.renderUserProject(w, r, user, project, "projects_pages.credentials_delete_error", http.StatusBadRequest, false, false)
				return
			}
			if !s.userOwnsProjectCredential(r.Context(), project.ID, user.ID, credentialID) {
				s.handle404(w, r)
				return
			}
			if err := s.credentialService.DeleteProjectCredential(r.Context(), credentialID, user.ID); err != nil {
				s.renderUserProject(w, r, user, project, "projects_pages.credentials_delete_error", http.StatusUnprocessableEntity, false, false)
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/projects/%d?credentials_saved=1", project.ID), http.StatusSeeOther)
		case "update":
			storageConnectionID := strings.TrimSpace(r.FormValue("storage_connection_id"))
			request := &projects.UpdateProjectRequest{
				Name:                strings.TrimSpace(r.FormValue("name")),
				RepositoryURL:       strings.TrimSpace(r.FormValue("repository_url")),
				Branch:              strings.TrimSpace(r.FormValue("branch")),
				StorageConnectionID: &storageConnectionID,
			}
			if r.FormValue("auto_detect") == "on" {
				autoDetect := true
				request.AutoDetect = &autoDetect
			} else {
				autoDetect := false
				request.AutoDetect = &autoDetect
			}
			pipelineConfig := strings.TrimSpace(r.FormValue("pipeline_config"))
			request.PipelineConfigSet = true
			if pipelineConfig != "" {
				if !json.Valid([]byte(pipelineConfig)) {
					s.renderUserProject(w, r, user, project, "projects_pages.error_pipeline_json", http.StatusUnprocessableEntity, false, false)
					return
				}
				request.PipelineConfig = []byte(pipelineConfig)
			}
			updated, err := s.projectService.Update(r.Context(), project.ID, user.ID, request)
			if err != nil {
				message := "projects_pages.error_update"
				if errors.Is(err, projects.ErrProjectNameExists) {
					message = "projects_pages.error_name_exists"
				} else if errors.Is(err, projects.ErrProjectNameTooShort) {
					message = "projects_pages.error_name"
				} else if errors.Is(err, projects.ErrInvalidStorageConnection) {
					message = "projects_pages.error_storage_connection"
				}
				s.renderUserProject(w, r, user, project, message, http.StatusUnprocessableEntity, false, false)
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/projects/%d?saved=1", updated.ID), http.StatusSeeOther)
		case "delete":
			if r.FormValue("confirm") != "delete" {
				s.renderUserProject(w, r, user, project, "projects_pages.error_confirm_delete", http.StatusUnprocessableEntity, false, false)
				return
			}
			if err := s.projectService.Delete(r.Context(), project.ID, user.ID); err != nil {
				s.renderUserProject(w, r, user, project, "projects_pages.error_delete", http.StatusInternalServerError, false, false)
				return
			}
			http.Redirect(w, r, "/projects?saved=1", http.StatusSeeOther)
		case "trigger":
			if s.buildService == nil || s.executor == nil {
				s.renderUserProject(w, r, user, project, "projects_pages.error_unavailable", http.StatusServiceUnavailable, false, false)
				return
			}
			request := &builds.TriggerBuildRequest{
				Branch:    strings.TrimSpace(r.FormValue("build_branch")),
				CommitSHA: strings.TrimSpace(r.FormValue("commit_sha")),
				Trigger:   builds.TriggerManual,
			}
			build, err := s.buildService.Trigger(r.Context(), project.ID, request)
			if err != nil {
				s.renderUserProject(w, r, user, project, "projects_pages.error_trigger", http.StatusUnprocessableEntity, false, false)
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/builds/%d?queued=1", build.ID), http.StatusSeeOther)
		default:
			s.renderUserProject(w, r, user, project, "projects_pages.error_action", http.StatusBadRequest, false, false)
		}
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.handleError(w, r, http.StatusMethodNotAllowed, i18n.T(requestPageLanguage(r), "projects_pages.error_method"), nil)
		return
	}
	s.renderUserProject(w, r, user, project, "", http.StatusOK, r.URL.Query().Get("saved") == "1", r.URL.Query().Get("queued") == "1")
}

func (s *Server) renderUserProject(w http.ResponseWriter, r *http.Request, user *users.User, project *projects.Project, errorKey string, status int, saved, queued bool) {
	data := userProjectPageData{
		PageData:         PageData{Title: project.Name, Active: "projects", User: pageUserContext(user), NoIndex: true},
		Project:          project,
		Error:            errorKey,
		Saved:            saved,
		CredentialsSaved: r.URL.Query().Get("credentials_saved") == "1",
		Queued:           queued,
	}
	if s.buildService == nil {
		data.Error = "projects_pages.error_unavailable"
		status = http.StatusServiceUnavailable
	} else if list, err := s.buildService.ListByProject(r.Context(), project.ID, 100); err != nil {
		data.Error = "projects_pages.error_builds"
		status = http.StatusInternalServerError
	} else {
		data.Builds = list
	}
	if s.infrastructureService != nil {
		connections, err := s.infrastructureService.ListConnections(r.Context(), user.ID)
		if err != nil {
			data.Error = "projects_pages.error_storage_connection"
			status = http.StatusInternalServerError
		} else {
			for _, connection := range connections {
				if connection.Kind == infrastructure.KindStorage {
					data.StorageConnections = append(data.StorageConnections, connection)
				}
			}
		}
	}
	if s.credentialService != nil {
		credentialsList, err := s.credentialService.ListProjectCredentials(r.Context(), project.ID, user.ID)
		if err != nil {
			data.Error = "projects_pages.credentials_load_error"
			status = http.StatusInternalServerError
		} else {
			data.Credentials = credentialsList
		}
	}
	s.renderProjectPage(w, r, &data, status)
}

func (s *Server) userOwnsProjectCredential(ctx context.Context, projectID, userID, credentialID int) bool {
	if s.credentialService == nil {
		return false
	}
	credentialsList, err := s.credentialService.ListProjectCredentials(ctx, projectID, userID)
	if err != nil {
		return false
	}
	for _, credential := range credentialsList {
		if credential.ID == credentialID {
			return true
		}
	}
	return false
}

// handleUserBuildPage renders build status, logs and artifacts, and cancels an active build.
func (s *Server) handleUserBuildPage(w http.ResponseWriter, r *http.Request) {
	user, ok := regularProjectPageUser(w, r)
	if !ok {
		return
	}
	if !s.requireProjectPagePermission(w, r, user) {
		return
	}
	buildID, ok := projectPageID(r, "build_id")
	if !ok || s.buildService == nil || s.projectService == nil {
		s.handle404(w, r)
		return
	}
	build, err := s.buildService.GetByID(r.Context(), buildID)
	if err != nil || s.projectService.CheckAccess(r.Context(), build.ProjectID, user.ID) != nil {
		s.handle404(w, r)
		return
	}
	project, err := s.projectService.GetByID(r.Context(), build.ProjectID)
	if err != nil || project.UserID != user.ID {
		s.handle404(w, r)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			s.renderUserBuild(w, r, user, project, build, "projects_pages.error_form", http.StatusBadRequest, false)
			return
		}
		if !s.validatePrivacyFormCSRF(w, r) {
			return
		}
		if r.FormValue("action") != "cancel" {
			s.renderUserBuild(w, r, user, project, build, "projects_pages.error_action", http.StatusBadRequest, false)
			return
		}
		var err error
		if s.buildQueue != nil {
			err = s.buildQueue.CancelBuild(r.Context(), build.ID)
		} else {
			err = s.buildService.Cancel(r.Context(), build.ID)
		}
		if err != nil {
			s.renderUserBuild(w, r, user, project, build, "projects_pages.error_cancel", http.StatusUnprocessableEntity, false)
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/builds/%d?canceled=1", build.ID), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		s.handleError(w, r, http.StatusMethodNotAllowed, i18n.T(requestPageLanguage(r), "projects_pages.error_method"), nil)
		return
	}
	s.renderUserBuild(w, r, user, project, build, "", http.StatusOK, r.URL.Query().Get("canceled") == "1")
}

func (s *Server) requireProjectPagePermission(w http.ResponseWriter, r *http.Request, account *users.User) bool {
	permission := "read"
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		permission = "write"
	case http.MethodDelete:
		permission = "delete"
	default:
		return true
	}
	if account == nil || s.userService == nil || !s.userService.HasPermission(r.Context(), account.Role, permission) {
		localizedHTTPError(w, r, http.StatusForbidden, "errors.forbidden")
		return false
	}
	return true
}

func (s *Server) renderUserBuild(w http.ResponseWriter, r *http.Request, user *users.User, project *projects.Project, build *builds.Build, errorKey string, status int, canceled bool) {
	data := userBuildPageData{
		PageData:  PageData{Title: fmt.Sprintf("%s %d", i18n.T(requestPageLanguage(r), "projects_pages.build_title"), build.BuildNumber), Active: "projects", User: pageUserContext(user), NoIndex: true},
		Project:   project,
		Build:     build,
		Error:     errorKey,
		Canceled:  canceled,
		CanCancel: build.IsRunning(),
	}
	if s.artifactService != nil {
		var err error
		data.Artifacts, err = s.artifactService.ListByBuild(r.Context(), build.ID)
		if err != nil && data.Error == "" {
			data.Error = "projects_pages.error_artifacts"
		}
	}
	data.Log = s.userBuildLog(r, build)
	s.renderProjectPage(w, r, &data, status)
}

func (s *Server) userBuildLog(r *http.Request, build *builds.Build) string {
	path, err := s.buildService.GetLogPath(r.Context(), build.ID)
	if err != nil {
		return ""
	}
	root, err := filepath.Abs(paths.LogDir())
	if err != nil {
		return ""
	}
	fullPath, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	relative, err := filepath.Rel(root, fullPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return ""
	}
	info, err := os.Lstat(fullPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	file, err := os.Open(fullPath)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(info, openedInfo) || !openedInfo.Mode().IsRegular() {
		return ""
	}
	if openedInfo.Size() > projectPageLogLimit {
		if _, err := file.Seek(-int64(projectPageLogLimit), io.SeekEnd); err != nil {
			return ""
		}
	}
	content, err := io.ReadAll(io.LimitReader(file, projectPageLogLimit))
	if err != nil {
		return ""
	}
	return string(content)
}

func (s *Server) renderProjectPage(w http.ResponseWriter, r *http.Request, page any, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	var data *PageData
	switch value := page.(type) {
	case *userProjectsPageData:
		data = &value.PageData
	case *userProjectPageData:
		data = &value.PageData
	case *userBuildPageData:
		data = &value.PageData
	default:
		http.Error(w, i18n.T(requestPageLanguage(r), "projects_pages.error_unavailable"), http.StatusInternalServerError)
		return
	}
	s.populatePageData(data, r)
	data.NoIndex = true
	s.SetCSRFCookie(w, data.CSRFToken, r)
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	layout := ""
	switch page.(type) {
	case *userProjectsPageData:
		layout = "page/projects.tmpl"
	case *userProjectPageData:
		layout = "page/project_detail.tmpl"
	case *userBuildPageData:
		layout = "page/build_detail.tmpl"
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", layout, page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Internal server error", err)
	}
}

func regularProjectPageUser(w http.ResponseWriter, r *http.Request) (*users.User, bool) {
	user := users.GetUserFromContext(r.Context())
	if user == nil || user.IsAdmin {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return nil, false
	}
	return user, true
}

func pageUserContext(user *users.User) *UserContext {
	return &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}
}

func projectPageID(r *http.Request, name string) (int, bool) {
	value := r.PathValue(name)
	if value == "" {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) > 1 {
			value = parts[len(parts)-1]
		}
	}
	id, err := strconv.Atoi(value)
	return id, err == nil && id > 0
}
