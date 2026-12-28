package project

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func projectRequestWithUser(method, path string, user *users.User) *http.Request {
	request := httptest.NewRequest(method, path, nil)
	return request.WithContext(context.WithValue(request.Context(), users.UserContextKey, user))
}

func TestProjectInvalidIDErrorUsesRequestLanguage(t *testing.T) {
	handler := NewHandler(nil)
	request := projectRequestWithUser(http.MethodGet, "/api/v1/projects/not-an-id", &users.User{ID: 1})
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	handler.Get(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "L’identifiant du projet est invalide.") {
		t.Fatalf("localized project ID response = %d %s", response.Code, response.Body.String())
	}
}

func TestProjectHandlersRespectOwnerBoundaryAndConfiguredAPIVersion(t *testing.T) {
	service, _ := newProjectServiceTest(t)
	owned, err := service.Create(context.Background(), 1, &CreateProjectRequest{Name: "owner-project", RepositoryURL: "https://example.test/owner/repo"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := service.Create(context.Background(), 2, &CreateProjectRequest{Name: "other-project", RepositoryURL: "https://example.test/other/repo"})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(service)

	recorder := httptest.NewRecorder()
	handler.Get(recorder, projectRequestWithUser(http.MethodGet, "/api/v2/projects/"+strconv.Itoa(owned.ID), &users.User{ID: 1}))
	if recorder.Code != http.StatusOK {
		t.Fatalf("v2 owner get status = %d, body %q", recorder.Code, recorder.Body.String())
	}

	for _, user := range []*users.User{{ID: 2}, {ID: 3, IsAdmin: true}} {
		recorder = httptest.NewRecorder()
		handler.Get(recorder, projectRequestWithUser(http.MethodGet, "/api/v2/projects/"+strconv.Itoa(owned.ID), user))
		if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Body.String(), `"message":"The project was not found."`) {
			t.Errorf("non-owner/admin get response = (%d, %q) for user %+v, want generic not found", recorder.Code, recorder.Body.String(), user)
		}
	}

	missing := httptest.NewRecorder()
	handler.Get(missing, projectRequestWithUser(http.MethodGet, "/api/v2/projects/999999", &users.User{ID: 2}))
	otherOwner := httptest.NewRecorder()
	handler.Get(otherOwner, projectRequestWithUser(http.MethodGet, "/api/v2/projects/"+strconv.Itoa(owned.ID), &users.User{ID: 2}))
	if missing.Code != otherOwner.Code || missing.Body.String() != otherOwner.Body.String() {
		t.Fatalf("missing and inaccessible project responses differ: missing=(%d,%q), inaccessible=(%d,%q)", missing.Code, missing.Body.String(), otherOwner.Code, otherOwner.Body.String())
	}

	recorder = httptest.NewRecorder()
	handler.List(recorder, projectRequestWithUser(http.MethodGet, "/api/v2/projects?all=true", &users.User{ID: 2, IsAdmin: true}))
	if recorder.Code != http.StatusOK || strings.Contains(recorder.Body.String(), "owner-project") || !strings.Contains(recorder.Body.String(), "other-project") {
		t.Fatalf("admin project list escaped owner boundary: status=%d body=%q (other ID %d)", recorder.Code, recorder.Body.String(), other.ID)
	}
}
