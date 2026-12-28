package user

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestRoleSQLUsesCanonicalTablesAndDialectPlaceholders(t *testing.T) {
	for _, test := range []struct {
		dialect string
		want    string
	}{
		{dialect: "sqlite", want: "SELECT id FROM server_roles WHERE id = ?"},
		{dialect: "postgres", want: "SELECT id FROM usr_server_roles WHERE id = $1"},
		{dialect: "mysql", want: "SELECT id FROM usr_server_roles WHERE id = ?"},
		{dialect: "mssql", want: "SELECT id FROM dbo.usr_server_roles WHERE id = @p1"},
	} {
		query, err := roleTxSQL(test.dialect, "SELECT id FROM server_roles WHERE id = ?")
		if err != nil {
			t.Fatalf("%s roleTxSQL() error = %v", test.dialect, err)
		}
		if query != test.want {
			t.Errorf("%s role query = %q, want %q", test.dialect, query, test.want)
		}
	}
}

func TestRoleNameAndPermissionValidation(t *testing.T) {
	name, err := NormalizeRoleName(" ReadOnly ")
	if err != nil || name != "readonly" {
		t.Fatalf("NormalizeRoleName() = (%q, %v)", name, err)
	}
	for _, invalid := range []string{"", "two words", "-admin", "admin_2", strings.Repeat("a", 65)} {
		if _, err := NormalizeRoleName(invalid); err == nil {
			t.Errorf("NormalizeRoleName(%q) succeeded", invalid)
		}
	}
	permissions, err := ValidateRolePermissions([]string{"moderate", "read", "write"})
	if err != nil || !reflect.DeepEqual(permissions, []string{"read", "write", "moderate"}) {
		t.Fatalf("ValidateRolePermissions() = (%v, %v)", permissions, err)
	}
	for _, invalid := range [][]string{{"unknown"}, {"read", "read"}} {
		if _, err := ValidateRolePermissions(invalid); !errors.Is(err, ErrRolePermissionInvalid) {
			t.Errorf("ValidateRolePermissions(%v) error = %v", invalid, err)
		}
	}
}

func TestRoleRepositoryPreservesBuiltinsAndReassignsOnDelete(t *testing.T) {
	ctx := context.Background()
	_, db := newUserServiceTest(t)
	repository := NewRepository(db)
	roles, err := repository.ListRoles(ctx)
	if err != nil || len(roles) != 3 {
		t.Fatalf("ListRoles() = (%v, %v), want the three built-ins", roles, err)
	}
	if _, err := repository.UpdateRole(ctx, roles[0].ID, RoleRequest{Name: "changed", Permissions: []string{"read"}}); !errors.Is(err, ErrRoleBuiltin) {
		t.Fatalf("UpdateRole(built-in) error = %v", err)
	}
	custom, err := repository.CreateRole(ctx, RoleRequest{Name: "ReadOnly", Permissions: []string{"read"}})
	if err != nil || custom.Name != "readonly" || custom.Builtin {
		t.Fatalf("CreateRole() = (%+v, %v)", custom, err)
	}
	if _, err := repository.CreateRole(ctx, RoleRequest{Name: "readonly", Permissions: []string{"read"}}); !errors.Is(err, ErrRoleNameConflict) {
		t.Fatalf("CreateRole(duplicate) error = %v", err)
	}
	if err := repository.DeleteRole(ctx, custom.ID, roles[2].ID); err != nil {
		t.Fatalf("DeleteRole() error = %v", err)
	}
	if _, err := repository.GetRole(ctx, custom.ID); !errors.Is(err, ErrRoleNotFound) {
		t.Fatalf("GetRole(deleted) error = %v", err)
	}
}

func TestConfiguredCustomRolesSeedOnceAndSetRegistrationDefault(t *testing.T) {
	ctx := context.Background()
	service, _ := newUserServiceTest(t)
	definition := RoleDefinition{Name: "readonly", Permissions: []string{"read"}}
	if err := service.SeedRoleDefinitions(ctx, []RoleDefinition{definition}); err != nil {
		t.Fatalf("seed custom role: %v", err)
	}
	if err := service.SeedRoleDefinitions(ctx, []RoleDefinition{{Name: "readonly", Permissions: []string{"read", "write"}}}); err != nil {
		t.Fatalf("repeat custom role seed: %v", err)
	}
	role, err := service.repo.GetRoleByName(ctx, "readonly")
	if err != nil || !reflect.DeepEqual(role.Permissions, []string{"read"}) {
		t.Fatalf("persisted custom role after repeated seed = %+v, %v", role, err)
	}
	if err := service.SetDefaultRole("readonly"); err != nil {
		t.Fatalf("set registration role: %v", err)
	}
	account, err := service.Register(ctx, &CreateUserRequest{
		Username: "readonly-default", Email: "readonly-default@example.test", Password: "correct-horse-battery",
	})
	if err != nil || account.Role != "readonly" {
		t.Fatalf("Register() default role = (%+v, %v), want readonly", account, err)
	}
}
