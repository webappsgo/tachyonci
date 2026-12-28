package credential

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	users "github.com/webappsgo/tachyonci/src/user"
)

func credentialRequest(handler func(http.ResponseWriter, *http.Request), method, path, body string, userID int) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if userID > 0 {
		request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, &users.User{ID: userID}))
	}
	response := httptest.NewRecorder()
	handler(response, request)
	return response
}

func TestUserCredentialHandlersKeepCredentialsOwnerScopedAndPrivate(t *testing.T) {
	service, _ := newCredentialServiceTest(t)
	handler := NewHandler(service)

	unauthenticated := credentialRequest(handler.CreateUserCredential, http.MethodPost, "/api/v7/credentials/user", `{"type":"ssh","name":"deploy","generate":true}`, 0)
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated create status = %d, want %d", unauthenticated.Code, http.StatusUnauthorized)
	}
	created := credentialRequest(handler.CreateUserCredential, http.MethodPost, "/api/v7/credentials/user", `{"type":"ssh","name":"deploy","generate":true}`, 1)
	if created.Code != http.StatusCreated || strings.Contains(created.Body.String(), "PRIVATE KEY") {
		t.Fatalf("create user credential response = %d %q", created.Code, created.Body.String())
	}
	var createdResponse struct {
		OK   bool           `json:"ok"`
		Data UserCredential `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdResponse); err != nil || !createdResponse.OK || createdResponse.Data.ID < 1 {
		t.Fatalf("created user credential = (%+v, %v), body=%s", createdResponse, err, created.Body.String())
	}
	createdCredential := createdResponse.Data
	path := "/api/v7/credentials/user/" + strconv.Itoa(createdCredential.ID)
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
		userID int
		status int
	}{
		{name: "list", method: http.MethodGet, path: "/api/v7/credentials/user", userID: 1, status: http.StatusOK},
		{name: "get owner", method: http.MethodGet, path: path, userID: 1, status: http.StatusOK},
		{name: "get another user", method: http.MethodGet, path: path, userID: 2, status: http.StatusNotFound},
		{name: "update owner", method: http.MethodPut, path: path, body: `{"name":"release"}`, userID: 1, status: http.StatusOK},
		{name: "update another user", method: http.MethodPatch, path: path, body: `{"name":"stolen"}`, userID: 2, status: http.StatusNotFound},
		{name: "delete another user", method: http.MethodDelete, path: path, userID: 2, status: http.StatusNotFound},
		{name: "delete owner", method: http.MethodDelete, path: path, userID: 1, status: http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var target func(http.ResponseWriter, *http.Request)
			switch tc.method {
			case http.MethodGet:
				if strings.HasSuffix(tc.path, "/user") {
					target = handler.ListUserCredentials
				} else {
					target = handler.GetUserCredential
				}
			case http.MethodPut, http.MethodPatch:
				target = handler.UpdateUserCredential
			case http.MethodDelete:
				target = handler.DeleteUserCredential
			}
			response := credentialRequest(target, tc.method, tc.path, tc.body, tc.userID)
			if response.Code != tc.status {
				t.Fatalf("response status = %d, body = %s; want %d", response.Code, response.Body.String(), tc.status)
			}
			if strings.Contains(tc.name, "another user") {
				missingPath := tc.path[:strings.LastIndex(tc.path, "/")+1] + "999999"
				missing := credentialRequest(target, tc.method, missingPath, tc.body, tc.userID)
				if response.Code != missing.Code || response.Body.String() != missing.Body.String() {
					t.Fatalf("missing and inaccessible credential responses differ: missing=(%d,%q), inaccessible=(%d,%q)", missing.Code, missing.Body.String(), response.Code, response.Body.String())
				}
			}
			if response.Code == http.StatusOK && strings.Contains(response.Body.String(), "PRIVATE KEY") {
				t.Fatalf("credential response exposed private key: %s", response.Body.String())
			}
		})
	}
}

func TestProjectCredentialHandlersEnforceOwnerAndHideEncryptedValues(t *testing.T) {
	service, _ := newCredentialServiceTest(t)
	handler := NewHandler(service)
	created := credentialRequest(handler.CreateProjectCredential, http.MethodPost, "/api/v7/projects/1/credentials", `{"type":"secret","name":"deploy","value":"private-value"}`, 1)
	if created.Code != http.StatusCreated || strings.Contains(created.Body.String(), "private-value") {
		t.Fatalf("create project credential response = %d %q", created.Code, created.Body.String())
	}
	var createdResponse struct {
		OK   bool              `json:"ok"`
		Data ProjectCredential `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdResponse); err != nil || !createdResponse.OK || createdResponse.Data.ID < 1 {
		t.Fatalf("created project credential = (%+v, %v), body=%s", createdResponse, err, created.Body.String())
	}
	createdCredential := createdResponse.Data
	path := "/api/v7/credentials/project/" + strconv.Itoa(createdCredential.ID)
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
		userID int
		status int
	}{
		{name: "list", method: http.MethodGet, path: "/api/v7/projects/1/credentials", userID: 1, status: http.StatusOK},
		{name: "get owner", method: http.MethodGet, path: path, userID: 1, status: http.StatusOK},
		{name: "get another user", method: http.MethodGet, path: path, userID: 2, status: http.StatusNotFound},
		{name: "update owner", method: http.MethodPut, path: path, body: `{"name":"release","value":"replacement"}`, userID: 1, status: http.StatusOK},
		{name: "update another user", method: http.MethodPatch, path: path, body: `{"name":"stolen"}`, userID: 2, status: http.StatusNotFound},
		{name: "delete another user", method: http.MethodDelete, path: path, userID: 2, status: http.StatusNotFound},
		{name: "delete owner", method: http.MethodDelete, path: path, userID: 1, status: http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var target func(http.ResponseWriter, *http.Request)
			switch tc.method {
			case http.MethodGet:
				if strings.HasSuffix(tc.path, "/credentials") {
					target = handler.ListProjectCredentials
				} else {
					target = handler.GetProjectCredential
				}
			case http.MethodPut, http.MethodPatch:
				target = handler.UpdateProjectCredential
			case http.MethodDelete:
				target = handler.DeleteProjectCredential
			}
			response := credentialRequest(target, tc.method, tc.path, tc.body, tc.userID)
			if response.Code != tc.status {
				t.Fatalf("response status = %d, body = %s; want %d", response.Code, response.Body.String(), tc.status)
			}
			if strings.Contains(tc.name, "another user") {
				missingPath := tc.path[:strings.LastIndex(tc.path, "/")+1] + "999999"
				missing := credentialRequest(target, tc.method, missingPath, tc.body, tc.userID)
				if response.Code != missing.Code || response.Body.String() != missing.Body.String() {
					t.Fatalf("missing and inaccessible credential responses differ: missing=(%d,%q), inaccessible=(%d,%q)", missing.Code, missing.Body.String(), response.Code, response.Body.String())
				}
			}
			if response.Code == http.StatusOK && strings.Contains(response.Body.String(), "replacement") {
				t.Fatalf("credential response exposed secret value: %s", response.Body.String())
			}
		})
	}
}
