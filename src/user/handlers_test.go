package user

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/common/i18n"
)

func newUserHandlerTest(t *testing.T) (*Handler, *Service, *User, *User) {
	t.Helper()
	ctx := context.Background()
	service, _ := newUserServiceTest(t)
	admin, err := service.Register(ctx, &CreateUserRequest{Username: "handler-admin", Email: "admin@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	admin.IsAdmin = true
	regular, err := service.Register(ctx, &CreateUserRequest{Username: "handler-user", Email: "user@example.test", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewAuthManager("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	return NewHandler(service, manager), service, admin, regular
}

func decodeUserEnvelope(t *testing.T, recorder *httptest.ResponseRecorder) (bool, json.RawMessage) {
	t.Helper()
	var envelope struct {
		OK   bool            `json:"ok"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode API envelope: %v; body=%s", err, recorder.Body.String())
	}
	return envelope.OK, envelope.Data
}

func userHandlerRequest(method, path, body string, user *User) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	return request.WithContext(context.WithValue(request.Context(), UserContextKey, user))
}

func TestCurrentUserAPIReadsAndUpdatesOnlyCaller(t *testing.T) {
	handler, service, _, caller := newUserHandlerTest(t)
	profile := httptest.NewRecorder()
	handler.GetMe(profile, userHandlerRequest(http.MethodGet, "/api/v4/users", "", caller))
	if profile.Code != http.StatusOK || !strings.Contains(profile.Body.String(), caller.Username) {
		t.Fatalf("GetMe() = %d %q", profile.Code, profile.Body.String())
	}
	for _, body := range []string{
		`{"email":"changed@example.test"}`,
		`{"password":"new-password-value"}`,
	} {
		updated := httptest.NewRecorder()
		handler.UpdateMe(updated, userHandlerRequest(http.MethodPatch, "/api/v4/users", body, caller))
		if updated.Code != http.StatusUnprocessableEntity {
			t.Fatalf("UpdateMe(%s) = %d %q, want %d", body, updated.Code, updated.Body.String(), http.StatusUnprocessableEntity)
		}
	}
	stored, err := service.GetByID(context.Background(), caller.ID)
	if err != nil || stored.Email != caller.Email {
		t.Fatalf("stored caller after rejected security-field updates = (%+v, %v)", stored, err)
	}
}

func TestGetUserRequiresSelfOrAdministrator(t *testing.T) {
	handler, _, admin, regular := newUserHandlerTest(t)
	for _, test := range []struct {
		name string
		user *User
		want int
	}{
		{name: "self", user: regular, want: http.StatusOK},
		{name: "other user", user: &User{ID: regular.ID + 1}, want: http.StatusForbidden},
		{name: "administrator", user: admin, want: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := userHandlerRequest(http.MethodGet, "/api/v4/server/administration/users/"+strconv.Itoa(regular.ID), "", test.user)
			handler.GetUser(recorder, request)
			if recorder.Code != test.want {
				t.Fatalf("GetUser() status = %d, want %d body %q", recorder.Code, test.want, recorder.Body.String())
			}
			if test.name == "administrator" && strings.Contains(recorder.Body.String(), regular.Email) {
				t.Fatalf("administrator response exposed full email: %s", recorder.Body.String())
			}
		})
	}
}

func TestRegistrationAndLoginHandlersValidateAndIssueEnvelopes(t *testing.T) {
	handler, service, _, _ := newUserHandlerTest(t)
	wrongMethod := httptest.NewRecorder()
	handler.Register(wrongMethod, userHandlerRequest(http.MethodGet, "/api/v4/server/auth/register", "", nil))
	if wrongMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Register(GET) status = %d", wrongMethod.Code)
	}
	malformed := httptest.NewRecorder()
	handler.Register(malformed, userHandlerRequest(http.MethodPost, "/api/v4/server/auth/register", "{", nil))
	if malformed.Code != http.StatusBadRequest {
		t.Fatalf("Register(malformed) status = %d", malformed.Code)
	}
	registered := httptest.NewRecorder()
	handler.Register(registered, userHandlerRequest(http.MethodPost, "/api/v4/server/auth/register", `{"username":"new-user","email":"new-user@example.test","password":"correct-horse-battery"}`, nil))
	if registered.Code != http.StatusCreated {
		t.Fatalf("Register(valid) = %d %s", registered.Code, registered.Body.String())
	}
	if ok, data := decodeUserEnvelope(t, registered); !ok {
		t.Fatalf("Register(valid) returned an error envelope: %s", registered.Body.String())
	} else {
		var result LoginResponse
		if err := json.Unmarshal(data, &result); err != nil || result.Token == "" || result.User == nil || result.User.IsAdmin {
			t.Fatalf("registration data = %+v, decode error = %v", result, err)
		}
	}
	duplicate := httptest.NewRecorder()
	handler.Register(duplicate, userHandlerRequest(http.MethodPost, "/api/v4/server/auth/register", `{"username":"new-user","email":"other@example.test","password":"correct-horse-battery"}`, nil))
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("Register(duplicate) status = %d, want conflict", duplicate.Code)
	}

	badLogin := httptest.NewRecorder()
	handler.Login(badLogin, userHandlerRequest(http.MethodPost, "/api/v4/server/auth/login", `{"username":"new-user","password":"wrong-password"}`, nil))
	if badLogin.Code != http.StatusUnauthorized {
		t.Fatalf("Login(invalid credentials) status = %d", badLogin.Code)
	}
	goodLogin := httptest.NewRecorder()
	handler.Login(goodLogin, userHandlerRequest(http.MethodPost, "/api/v4/server/auth/login", `{"username":"new-user","password":"correct-horse-battery"}`, nil))
	if goodLogin.Code != http.StatusOK {
		t.Fatalf("Login(valid) = %d %s", goodLogin.Code, goodLogin.Body.String())
	}
	if ok, data := decodeUserEnvelope(t, goodLogin); !ok {
		t.Fatalf("Login(valid) returned an error envelope")
	} else {
		var result LoginResponse
		if err := json.Unmarshal(data, &result); err != nil || result.Token == "" || result.User == nil {
			t.Fatalf("login data = %+v, decode error = %v", result, err)
		}
		if _, err := service.GetByID(context.Background(), result.User.ID); err != nil {
			t.Fatalf("logged-in user is not stored: %v", err)
		}
	}
	wrongLoginMethod := httptest.NewRecorder()
	handler.Login(wrongLoginMethod, userHandlerRequest(http.MethodGet, "/api/v4/server/auth/login", "", nil))
	if wrongLoginMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Login(GET) status = %d", wrongLoginMethod.Code)
	}
}

func TestUserAPIErrorUsesRequestLanguage(t *testing.T) {
	handler, _, _, caller := newUserHandlerTest(t)
	request := userHandlerRequest(http.MethodPost, "/api/v4/users/tokens", "{", caller)
	request.Header.Set("Accept-Language", "fr")
	recorder := httptest.NewRecorder()
	handler.APITokens(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("APITokens(malformed) status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
	var response struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode localized API error: %v; body=%s", err, recorder.Body.String())
	}
	if response.OK || response.Error != "BAD_REQUEST" || response.Message != i18n.T("fr", "errors.request_body_invalid") {
		t.Fatalf("localized API error = %+v", response)
	}
}

func TestUserTokenHandlersEnforceOwnershipAndLifecycle(t *testing.T) {
	handler, _, _, caller := newUserHandlerTest(t)
	unauthenticated := httptest.NewRecorder()
	handler.APITokens(unauthenticated, userHandlerRequest(http.MethodGet, "/api/v4/users/tokens", "", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("APITokens without user status = %d", unauthenticated.Code)
	}
	malformed := httptest.NewRecorder()
	handler.APITokens(malformed, userHandlerRequest(http.MethodPost, "/api/v4/users/tokens", "{", caller))
	if malformed.Code != http.StatusBadRequest {
		t.Fatalf("APITokens malformed create status = %d", malformed.Code)
	}
	created := httptest.NewRecorder()
	handler.APITokens(created, userHandlerRequest(http.MethodPost, "/api/v4/users/tokens", `{"name":"readonly","scope":"read"}`, caller))
	if created.Code != http.StatusCreated {
		t.Fatalf("APITokens create = %d %s", created.Code, created.Body.String())
	}
	ok, data := decodeUserEnvelope(t, created)
	var createdToken struct {
		ID    int64  `json:"id"`
		Token string `json:"token"`
	}
	if !ok || json.Unmarshal(data, &createdToken) != nil || createdToken.ID < 1 || !strings.HasPrefix(createdToken.Token, "usr_") {
		t.Fatalf("created token data = %s", data)
	}
	listed := httptest.NewRecorder()
	handler.APITokens(listed, userHandlerRequest(http.MethodGet, "/api/v4/users/tokens", "", caller))
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"ok":true`) || strings.Contains(listed.Body.String(), createdToken.Token) {
		t.Fatalf("APITokens list = %d %s", listed.Code, listed.Body.String())
	}
	path := "/api/v4/users/tokens/" + strconv.FormatInt(createdToken.ID, 10)
	wrongOwner := httptest.NewRecorder()
	handler.APIToken(wrongOwner, userHandlerRequest(http.MethodGet, path, "", &User{ID: caller.ID + 100}))
	if wrongOwner.Code != http.StatusNotFound {
		t.Fatalf("APIToken wrong-owner status = %d", wrongOwner.Code)
	}
	revoked := httptest.NewRecorder()
	handler.APIToken(revoked, userHandlerRequest(http.MethodDelete, path, "", caller))
	if revoked.Code != http.StatusNoContent {
		t.Fatalf("APIToken revoke status = %d", revoked.Code)
	}
	invalidID := httptest.NewRecorder()
	handler.APIToken(invalidID, userHandlerRequest(http.MethodGet, "/api/v4/users/tokens/nope", "", caller))
	if invalidID.Code != http.StatusBadRequest {
		t.Fatalf("APIToken invalid ID status = %d", invalidID.Code)
	}
	wrongMethod := httptest.NewRecorder()
	handler.APITokens(wrongMethod, userHandlerRequest(http.MethodDelete, "/api/v4/users/tokens", "", caller))
	if wrongMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("APITokens wrong method status = %d", wrongMethod.Code)
	}
}

func TestAdministrativeUserHandlersAndLegacyTokenActions(t *testing.T) {
	handler, service, admin, regular := newUserHandlerTest(t)
	listed := httptest.NewRecorder()
	handler.ListUsers(listed, userHandlerRequest(http.MethodGet, "/api/v4/server/administration/users", "", admin))
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"ok":true`) || strings.Contains(listed.Body.String(), regular.Email) || !strings.Contains(listed.Body.String(), `u**r@e******.test`) {
		t.Fatalf("ListUsers() = %d %s", listed.Code, listed.Body.String())
	}
	updated := httptest.NewRecorder()
	handler.UpdateUser(updated, userHandlerRequest(http.MethodPatch, "/api/v4/server/administration/users/"+strconv.Itoa(regular.ID), `{"email":"changed@example.test"}`, admin))
	if updated.Code != http.StatusUnprocessableEntity {
		t.Fatalf("UpdateUser(admin) = %d %s", updated.Code, updated.Body.String())
	}
	passwordUpdate := httptest.NewRecorder()
	handler.UpdateUser(passwordUpdate, userHandlerRequest(http.MethodPatch, "/api/v4/server/administration/users/"+strconv.Itoa(regular.ID), `{"password":"new-correct-horse-battery"}`, admin))
	if passwordUpdate.Code != http.StatusUnprocessableEntity {
		t.Fatalf("UpdateUser(admin password) = %d %s", passwordUpdate.Code, passwordUpdate.Body.String())
	}
	storedRegular, err := service.GetByID(context.Background(), regular.ID)
	if err != nil || storedRegular.Email != regular.Email {
		t.Fatalf("admin update changed user email: user=%+v error=%v", storedRegular, err)
	}
	if _, err := service.VerifyCurrentPassword(context.Background(), regular.ID, "correct-horse-battery"); err != nil {
		t.Fatalf("admin update changed user password: %v", err)
	}
	malformedID := httptest.NewRecorder()
	handler.DeleteUser(malformedID, userHandlerRequest(http.MethodDelete, "/api/v4/server/administration/users/nope", "", admin))
	if malformedID.Code != http.StatusBadRequest {
		t.Fatalf("DeleteUser(invalid ID) status = %d", malformedID.Code)
	}
	deleted := httptest.NewRecorder()
	handler.DeleteUser(deleted, userHandlerRequest(http.MethodDelete, "/api/v4/server/administration/users/"+strconv.Itoa(regular.ID), "", admin))
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("DeleteUser() status = %d", deleted.Code)
	}

	regenerated := httptest.NewRecorder()
	handler.RegenerateAPIToken(regenerated, userHandlerRequest(http.MethodPost, "/api/v4/users/me/token", "", admin))
	if regenerated.Code != http.StatusOK || !strings.Contains(regenerated.Body.String(), `"ok":true`) {
		t.Fatalf("RegenerateAPIToken() = %d %s", regenerated.Code, regenerated.Body.String())
	}
	if _, err := service.GetByID(context.Background(), regular.ID); err == nil {
		t.Fatal("deleted user is still available")
	}
}
