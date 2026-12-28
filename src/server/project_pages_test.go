package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	builds "github.com/webappsgo/tachyonci/src/build"
	projects "github.com/webappsgo/tachyonci/src/project"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserProjectAndBuildPagesAreOwnerScopedAndWorkWithoutJavaScript(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	ctx := context.Background()
	owner, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "project-owner", Email: "project-owner@example.test", Password: "correct-horse-battery", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	project, err := srv.projectService.Create(ctx, owner.ID, &projects.CreateProjectRequest{
		Name: "page-project", RepositoryURL: "https://example.test/page-project.git", Branch: "main", AutoDetect: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	build, err := srv.buildService.Trigger(ctx, project.ID, &builds.TriggerBuildRequest{Branch: "main", Trigger: builds.TriggerManual})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, err := srv.authManager.GenerateToken(owner)
	if err != nil {
		t.Fatal(err)
	}
	requestPage := func(method, path, body, token string) *httptest.ResponseRecorder {
		var requestBody io.Reader
		if body != "" {
			requestBody = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, requestBody)
		req.Header.Set("Accept", "text/html")
		if requestBody != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if token != "" {
			req.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: token})
		}
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, req)
		return response
	}
	if response := requestPage(http.MethodGet, "/projects", "", ""); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("anonymous project page = %d Location %q", response.Code, response.Header().Get("Location"))
	}
	projectsPage := requestPage(http.MethodGet, "/projects", "", ownerToken)
	if projectsPage.Code != http.StatusOK || !strings.Contains(projectsPage.Body.String(), "page-project") {
		t.Fatalf("owned projects page = %d %q", projectsPage.Code, projectsPage.Body.String())
	}
	projectPage := requestPage(http.MethodGet, "/projects/"+strconv.Itoa(project.ID), "", ownerToken)
	if projectPage.Code != http.StatusOK || !strings.Contains(projectPage.Body.String(), "page-project") || !strings.Contains(projectPage.Body.String(), `name="action" value="trigger"`) {
		t.Fatalf("owned project page = %d %q", projectPage.Code, projectPage.Body.String())
	}
	buildPage := requestPage(http.MethodGet, "/builds/"+strconv.Itoa(build.ID), "", ownerToken)
	if buildPage.Code != http.StatusOK || !strings.Contains(buildPage.Body.String(), `name="csrf_token"`) || !strings.Contains(buildPage.Body.String(), "Build") {
		t.Fatalf("owned build page = %d %q", buildPage.Code, buildPage.Body.String())
	}
	currentBuild, err := srv.buildService.GetByID(ctx, build.ID)
	if err != nil {
		t.Fatal(err)
	}
	if currentBuild.Status == builds.StatusQueued {
		if err := srv.buildService.Start(ctx, build.ID); err != nil {
			t.Fatal(err)
		}
	} else if currentBuild.Status != builds.StatusRunning {
		t.Fatalf("build status before failure simulation = %q", currentBuild.Status)
	}
	if err := srv.buildService.CompleteWithReason(ctx, build.ID, builds.StatusFailed, builds.FailureReasonDiskLimit); err != nil {
		t.Fatal(err)
	}
	failedBuildPage := requestPage(http.MethodGet, "/builds/"+strconv.Itoa(build.ID), "", ownerToken)
	if failedBuildPage.Code != http.StatusOK || !strings.Contains(failedBuildPage.Body.String(), "configured disk limit") {
		t.Fatalf("disk-limited build page omitted its failure reason: %d %q", failedBuildPage.Code, failedBuildPage.Body.String())
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(projectPage.Body.String())
	if len(csrfMatch) != 2 {
		t.Fatal("project page did not render its CSRF token")
	}
	var csrfCookie *http.Cookie
	for _, cookie := range projectPage.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrfCookie = cookie
			break
		}
	}
	if csrfCookie == nil {
		t.Fatal("project page did not set its CSRF cookie")
	}
	credentialForm := url.Values{
		"csrf_token":             {csrfMatch[1]},
		"action":                 {"credential_create"},
		"credential_type":        {"git_token"},
		"credential_name":        {"deploy"},
		"credential_description": {"Deployment token"},
		"credential_value":       {"secret-value-never-rendered"},
	}
	credentialPost := httptest.NewRequest(http.MethodPost, "/projects/"+strconv.Itoa(project.ID), strings.NewReader(credentialForm.Encode()))
	credentialPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	credentialPost.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: ownerToken})
	credentialPost.AddCookie(csrfCookie)
	credentialCreated := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(credentialCreated, credentialPost)
	if credentialCreated.Code != http.StatusSeeOther || credentialCreated.Header().Get("Location") != "/projects/"+strconv.Itoa(project.ID)+"?credentials_saved=1" {
		t.Fatalf("project credential create = %d Location %q body %q", credentialCreated.Code, credentialCreated.Header().Get("Location"), credentialCreated.Body.String())
	}
	credentialRows, err := srv.credentialService.ListProjectCredentials(ctx, project.ID, owner.ID)
	if err != nil || len(credentialRows) != 1 {
		t.Fatalf("list created project credentials = (%+v, %v)", credentialRows, err)
	}
	credentialID := credentialRows[0].ID
	credentialsPage := requestPage(http.MethodGet, "/projects/"+strconv.Itoa(project.ID), "", ownerToken)
	if credentialsPage.Code != http.StatusOK || !strings.Contains(credentialsPage.Body.String(), "Deployment token") || strings.Contains(credentialsPage.Body.String(), "secret-value-never-rendered") {
		t.Fatalf("project credential page exposed secret or omitted metadata: %d %q", credentialsPage.Code, credentialsPage.Body.String())
	}
	credentialForm.Set("action", "credential_update")
	credentialForm.Set("credential_id", strconv.Itoa(credentialID))
	credentialForm.Set("credential_name", "deploy-updated")
	credentialForm.Set("credential_description", "Updated deployment token")
	credentialForm.Set("credential_value", "replacement-secret")
	credentialPost = httptest.NewRequest(http.MethodPost, "/projects/"+strconv.Itoa(project.ID), strings.NewReader(credentialForm.Encode()))
	credentialPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	credentialPost.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: ownerToken})
	credentialPost.AddCookie(csrfCookie)
	credentialUpdated := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(credentialUpdated, credentialPost)
	if credentialUpdated.Code != http.StatusSeeOther {
		t.Fatalf("project credential update = %d %q", credentialUpdated.Code, credentialUpdated.Body.String())
	}
	if value, err := srv.credentialService.GetProjectCredentialValue(ctx, credentialID, owner.ID); err != nil || value != "replacement-secret" {
		t.Fatalf("project credential update value = %q, %v", value, err)
	}
	credentialForm.Set("action", "credential_delete")
	credentialForm.Set("confirm_credential_delete", "delete")
	credentialPost = httptest.NewRequest(http.MethodPost, "/projects/"+strconv.Itoa(project.ID), strings.NewReader(credentialForm.Encode()))
	credentialPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	credentialPost.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: ownerToken})
	credentialPost.AddCookie(csrfCookie)
	credentialDeleted := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(credentialDeleted, credentialPost)
	if credentialDeleted.Code != http.StatusSeeOther {
		t.Fatalf("project credential delete = %d %q", credentialDeleted.Code, credentialDeleted.Body.String())
	}
	credentialRows, err = srv.credentialService.ListProjectCredentials(ctx, project.ID, owner.ID)
	if err != nil || len(credentialRows) != 0 {
		t.Fatalf("project credentials after delete = (%+v, %v)", credentialRows, err)
	}
	form := url.Values{"csrf_token": {csrfMatch[1]}, "action": {"trigger"}, "build_branch": {"main"}}
	post := httptest.NewRequest(http.MethodPost, "/projects/"+strconv.Itoa(project.ID), strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: users.AuthCookieName, Value: ownerToken})
	post.AddCookie(csrfCookie)
	triggered := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(triggered, post)
	if triggered.Code != http.StatusServiceUnavailable || !strings.Contains(triggered.Body.String(), "Project and build services are temporarily unavailable") {
		t.Fatalf("no-JavaScript build trigger without quota support = %d body %q", triggered.Code, triggered.Body.String())
	}
	other, err := srv.userService.Register(ctx, &users.CreateUserRequest{Username: "project-other", Email: "project-other@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	otherToken, err := srv.authManager.GenerateToken(other)
	if err != nil {
		t.Fatal(err)
	}
	foreign := requestPage(http.MethodGet, "/projects/"+strconv.Itoa(project.ID), "", otherToken)
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("foreign project page = %d, want 404", foreign.Code)
	}
}
