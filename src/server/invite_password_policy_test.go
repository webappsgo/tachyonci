package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	invites "github.com/webappsgo/tachyonci/src/invite"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestInviteAcceptancePageUsesRequestedLocale(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	srv.config.Server.UsersEnabled = true
	issued, err := srv.inviteService.Create(context.Background(), invites.CreateRequest{
		Kind: invites.User, Role: "user", Username: "locale-invite", Email: "locale-invite@example.test", MaxUses: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/invite/user/"+issued.Code+"?lang=fr", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	srv.server.Handler.ServeHTTP(response, request)
	for _, expected := range []string{"Accepter l’invitation", "Remplissez le formulaire", "Nom d’utilisateur", "Adresse e-mail", "Mot de passe", "Créer le compte"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("invite page missing %q (status %d)", expected, response.Code)
		}
	}
}

func TestInvitePasswordPolicyFailureDoesNotConsumeInvite(t *testing.T) {
	for _, kind := range []invites.Kind{invites.User, invites.Server} {
		t.Run(string(kind), func(t *testing.T) {
			srv := newRouterIntegrationServer(t)
			srv.config.Server.UsersEnabled = true
			srv.userService.SetPasswordPolicy(users.PasswordPolicy{MinLength: 8, RequireSpecial: true})
			role := "user"
			username := "policy-invite"
			if kind == invites.Server {
				role = "admin"
				username = ""
			}
			issued, err := srv.inviteService.Create(context.Background(), invites.CreateRequest{
				Kind: kind, Role: role, Username: username, Email: "policy-invite@example.test", MaxUses: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			payload, err := json.Marshal(map[string]string{
				"username": "policy-invite", "email": "policy-invite@example.test", "password": "longpassword123",
			})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(payload)))
			request.SetPathValue("token", issued.Code)
			response := httptest.NewRecorder()
			srv.handleInviteAPI(response, request, kind)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("invite acceptance status = %d, body %s, want 400", response.Code, response.Body.String())
			}
			if _, err := srv.inviteService.Validate(context.Background(), kind, issued.Code); err != nil {
				t.Fatalf("policy failure consumed invite: %v", err)
			}
		})
	}
}

func TestInviteCreationFailureRollsBackInviteUse(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	if _, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "existing-invite-email", Email: "existing-invite@example.test", Password: "existing-password-123",
	}); err != nil {
		t.Fatal(err)
	}
	issued, err := srv.inviteService.Create(context.Background(), invites.CreateRequest{
		Kind: invites.User, Role: "user", Username: "new-invite-user", Email: "existing-invite@example.test", MaxUses: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := &users.CreateUserRequest{Username: "new-invite-user", Email: "existing-invite@example.test", Password: "invite-password-456"}
	if _, err := srv.redeemUserInvite(context.Background(), issued.Code, request); err == nil {
		t.Fatal("invite acceptance succeeded with an existing email address")
	}
	if _, err := srv.inviteService.Validate(context.Background(), invites.User, issued.Code); err != nil {
		t.Fatalf("failed account creation consumed invite: %v", err)
	}
}

func TestInviteCannotReplaceExistingUserPassword(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	existing, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "existing-invite-owner", Email: "existing-invite-owner@example.test", Password: "original-password-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := srv.inviteService.Create(context.Background(), invites.CreateRequest{
		Kind: invites.User, Role: "user", Username: existing.Username, Email: existing.Email, MaxUses: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"email":"existing-invite-owner@example.test","password":"attacker-password-456"}`))
	request.SetPathValue("token", issued.Code)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.handleInviteAPI(response, request, invites.User)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("duplicate user invite status = %d, body %s, want 400", response.Code, response.Body.String())
	}
	if _, err := srv.userService.VerifyCurrentPassword(context.Background(), existing.ID, "original-password-123"); err != nil {
		t.Fatalf("existing account password changed through invite: %v", err)
	}
	if _, err := srv.inviteService.Validate(context.Background(), invites.User, issued.Code); err != nil {
		t.Fatalf("failed duplicate acceptance consumed invite: %v", err)
	}
}

func TestAcceptedUserInviteUsesSelectedRoleAndOrdinaryPassword(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	issued, err := srv.inviteService.Create(context.Background(), invites.CreateRequest{
		Kind: invites.User, Role: "moderator", Username: "temporary-invite-user", Email: "temporary-invite@example.test", MaxUses: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := &users.CreateUserRequest{Username: "temporary-invite-user", Email: "Temporary-Invite@Example.test", Password: "invite-password-456"}
	account, err := srv.redeemUserInvite(context.Background(), issued.Code, request)
	if err != nil {
		t.Fatal(err)
	}
	if account.Role != "moderator" {
		t.Fatalf("invited user's role = %q, want moderator", account.Role)
	}
	if account.MustChangePassword {
		t.Fatal("invited user's chosen password was incorrectly marked temporary")
	}
	if account.Email != "temporary-invite@example.test" {
		t.Fatalf("invited account email = %q, want normalized lowercase address", account.Email)
	}
	if _, err := srv.inviteService.Validate(context.Background(), invites.User, issued.Code); err == nil {
		t.Fatal("successfully accepted invitation remains valid")
	}
}

func TestAcceptedUserInviteSupportsCustomRole(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	role, err := users.NewRepository(srv.db).CreateRole(context.Background(), users.RoleRequest{Name: "readonly", Permissions: []string{"read"}})
	if err != nil {
		t.Fatalf("create custom role: %v", err)
	}
	issued, err := srv.inviteService.Create(context.Background(), invites.CreateRequest{
		Kind: invites.User, Role: role.Name, Username: "custom-role-user", Email: "custom-role@example.test", MaxUses: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := &users.CreateUserRequest{Username: "custom-role-user", Email: "custom-role@example.test", Password: "invite-password-456"}
	account, err := srv.redeemUserInvite(context.Background(), issued.Code, request)
	if err != nil {
		t.Fatalf("redeem custom-role invite: %v", err)
	}
	if account.Role != role.Name {
		t.Fatalf("invited user's role = %q, want %q", account.Role, role.Name)
	}
}

func TestAdminInviteAcceptanceIsAtomicAndPasswordIsTemporary(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	issued, err := srv.inviteService.Create(context.Background(), invites.CreateRequest{Kind: invites.Server, Role: "admin", MaxUses: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.redeemAdminInvite(context.Background(), issued.Code, "security", "admin-password-123"); err == nil {
		t.Fatal("reserved administrator username was accepted")
	}
	if _, err := srv.inviteService.Validate(context.Background(), invites.Server, issued.Code); err != nil {
		t.Fatalf("failed administrator creation consumed invite: %v", err)
	}
	account, err := srv.redeemAdminInvite(context.Background(), issued.Code, "temporary-admin", "admin-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if !account.MustChangePassword {
		t.Fatal("invited administrator's password is not marked temporary")
	}
	if _, err := srv.inviteService.Validate(context.Background(), invites.Server, issued.Code); err == nil {
		t.Fatal("successfully accepted administrator invitation remains valid")
	}
}
