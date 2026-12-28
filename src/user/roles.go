package user

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

var roleSlugPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}[a-z0-9]$|^[a-z]$`)

var regularUserPermissions = []string{"read", "write", "delete", "moderate"}

var ErrRoleNotFound = errors.New("role not found")
var ErrRoleBuiltin = errors.New("built-in roles cannot be changed")
var ErrRoleNameConflict = errors.New("role name already exists")
var ErrRolePermissionInvalid = errors.New("role permissions are invalid")
var ErrRoleNameInvalid = errors.New("role name is invalid")

type Role struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Permissions []string  `json:"permissions"`
	Builtin     bool      `json:"builtin"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type RoleDefinition struct {
	Name        string
	Permissions []string
	Builtin     bool
}

type RoleRequest struct {
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
}

type RoleDeleteRequest struct {
	ReplacementRoleID int64 `json:"replacement_role_id"`
}

func NormalizeRoleName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !roleSlugPattern.MatchString(name) {
		return "", ErrRoleNameInvalid
	}
	return name, nil
}

func ValidateRolePermissions(permissions []string) ([]string, error) {
	allowed := make(map[string]bool, len(regularUserPermissions))
	for _, permission := range regularUserPermissions {
		allowed[permission] = true
	}
	seen := make(map[string]bool, len(permissions))
	for _, permission := range permissions {
		if !allowed[permission] || seen[permission] {
			return nil, ErrRolePermissionInvalid
		}
		seen[permission] = true
	}
	result := make([]string, 0, len(seen))
	for _, permission := range regularUserPermissions {
		if seen[permission] {
			result = append(result, permission)
		}
	}
	return result, nil
}

func (r *Repository) ListRoles(ctx context.Context) ([]Role, error) {
	query, err := roleTxSQL(r.db.GetType(), `SELECT id, name, permissions_json, builtin, created_at, updated_at FROM server_roles ORDER BY builtin DESC, name ASC`)
	if err != nil {
		return nil, err
	}
	roles := make([]Role, 0)
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, queryErr := read.Query(query)
		if queryErr != nil {
			return queryErr
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			role, scanErr := scanRole(rows)
			if scanErr != nil {
				return scanErr
			}
			roles = append(roles, role)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return roles, nil
}

func (r *Repository) GetRole(ctx context.Context, id int64) (Role, error) {
	query, err := roleTxSQL(r.db.GetType(), `SELECT id, name, permissions_json, builtin, created_at, updated_at FROM server_roles WHERE id = ?`)
	if err != nil {
		return Role{}, err
	}
	var role Role
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		var scanErr error
		role, scanErr = scanRole(read.QueryRow(query, id))
		return scanErr
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Role{}, ErrRoleNotFound
	}
	return role, err
}

func (r *Repository) GetRoleByName(ctx context.Context, name string) (Role, error) {
	name, err := NormalizeRoleName(name)
	if err != nil {
		return Role{}, ErrRoleNameInvalid
	}
	query, err := roleTxSQL(r.db.GetType(), `SELECT id, name, permissions_json, builtin, created_at, updated_at FROM server_roles WHERE name = ?`)
	if err != nil {
		return Role{}, err
	}
	var role Role
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		var scanErr error
		role, scanErr = scanRole(read.QueryRow(query, name))
		return scanErr
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Role{}, ErrRoleNotFound
	}
	return role, err
}

func (r *Repository) CreateRole(ctx context.Context, request RoleRequest) (Role, error) {
	name, err := NormalizeRoleName(request.Name)
	if err != nil {
		return Role{}, err
	}
	permissions, err := ValidateRolePermissions(request.Permissions)
	if err != nil {
		return Role{}, err
	}
	encoded, err := json.Marshal(permissions)
	if err != nil {
		return Role{}, err
	}
	now := time.Now().UTC().Unix()
	query := `INSERT INTO server_roles (name, permissions_json, builtin, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`
	if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" {
		query += ` RETURNING id`
	} else if r.db.GetType() == "mssql" || r.db.GetType() == "sqlserver" {
		query = `INSERT INTO server_roles (name, permissions_json, builtin, created_at, updated_at) OUTPUT INSERTED.id VALUES (?, ?, ?, ?, ?)`
	}
	query, err = roleTxSQL(r.db.GetType(), query)
	if err != nil {
		return Role{}, err
	}
	var id int64
	err = r.db.WriteForTable(ctx, "server_roles", func(tx *sql.Tx) error {
		args := []any{name, string(encoded), false, now, now}
		if r.db.GetType() == "postgres" || r.db.GetType() == "postgresql" || r.db.GetType() == "mssql" || r.db.GetType() == "sqlserver" {
			return tx.QueryRowContext(ctx, query, args...).Scan(&id)
		}
		result, execErr := tx.ExecContext(ctx, query, args...)
		if execErr != nil {
			return execErr
		}
		var idErr error
		id, idErr = result.LastInsertId()
		return idErr
	})
	if err != nil {
		if isRoleConflict(err) {
			return Role{}, ErrRoleNameConflict
		}
		return Role{}, err
	}
	return r.GetRole(ctx, id)
}

func (r *Repository) UpdateRole(ctx context.Context, id int64, request RoleRequest) (Role, error) {
	role, err := r.GetRole(ctx, id)
	if err != nil {
		return Role{}, err
	}
	if role.Builtin {
		return Role{}, ErrRoleBuiltin
	}
	name, err := NormalizeRoleName(request.Name)
	if err != nil {
		return Role{}, err
	}
	permissions, err := ValidateRolePermissions(request.Permissions)
	if err != nil {
		return Role{}, err
	}
	encoded, err := json.Marshal(permissions)
	if err != nil {
		return Role{}, err
	}
	query, err := roleTxSQL(r.db.GetType(), `UPDATE server_roles SET name = ?, permissions_json = ?, updated_at = ? WHERE id = ? AND builtin = ?`)
	if err != nil {
		return Role{}, err
	}
	err = r.db.WriteForTable(ctx, "server_roles", func(tx *sql.Tx) error {
		_, execErr := tx.ExecContext(ctx, query, name, string(encoded), time.Now().UTC().Unix(), id, false)
		return execErr
	})
	if err != nil {
		if isRoleConflict(err) {
			return Role{}, ErrRoleNameConflict
		}
		return Role{}, err
	}
	return r.GetRole(ctx, id)
}

func (r *Repository) DeleteRole(ctx context.Context, id, replacementID int64) error {
	if id == replacementID {
		return fmt.Errorf("replacement role must be different")
	}
	dialect := r.db.GetType()
	update, err := roleTxSQL(dialect, `UPDATE users SET role_id = ? WHERE role_id = ?`)
	if err != nil {
		return err
	}
	deleteQuery, err := roleTxSQL(dialect, `DELETE FROM server_roles WHERE id = ? AND builtin = ?`)
	if err != nil {
		return err
	}
	return r.db.WriteForTable(ctx, "server_roles", func(tx *sql.Tx) error {
		role, err := scanRole(userTxQueryRow(ctx, tx, dialect, `SELECT id, name, permissions_json, builtin, created_at, updated_at FROM server_roles WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRoleNotFound
		}
		if err != nil {
			return err
		}
		if role.Builtin {
			return ErrRoleBuiltin
		}
		var replacementRoleID int64
		if err := userTxQueryRow(ctx, tx, dialect, `SELECT id FROM server_roles WHERE id = ?`, replacementID).Scan(&replacementRoleID); errors.Is(err, sql.ErrNoRows) {
			return ErrRoleNotFound
		} else if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, update, replacementID, id); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, deleteQuery, id, false)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrRoleBuiltin
		}
		return nil
	})
}

type roleScanner interface{ Scan(...any) error }

func scanRole(scanner roleScanner) (Role, error) {
	var role Role
	var permissions string
	var builtin bool
	var createdAt, updatedAt int64
	err := scanner.Scan(&role.ID, &role.Name, &permissions, &builtin, &createdAt, &updatedAt)
	if err != nil {
		return Role{}, err
	}
	if err := json.Unmarshal([]byte(permissions), &role.Permissions); err != nil {
		return Role{}, fmt.Errorf("decode role permissions: %w", err)
	}
	role.Permissions, err = ValidateRolePermissions(role.Permissions)
	if err != nil {
		return Role{}, fmt.Errorf("stored role %q has invalid permissions: %w", role.Name, err)
	}
	role.Builtin = builtin
	role.CreatedAt = time.Unix(createdAt, 0).UTC()
	role.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return role, nil
}

func roleTxSQL(dialect, query string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(dialect, query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(dialect, resolved), nil
}

func (r *Repository) roleID(ctx context.Context, name string) (int64, error) {
	name, err := NormalizeRoleName(name)
	if err != nil {
		return 0, err
	}
	query, err := roleTxSQL(r.db.GetType(), `SELECT id FROM server_roles WHERE name = ?`)
	if err != nil {
		return 0, err
	}
	var id int64
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, name).Scan(&id)
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrRoleNotFound
		}
		return 0, err
	}
	return id, nil
}

func roleIDTx(ctx context.Context, tx *sql.Tx, dialect, name string) (int64, error) {
	name, err := NormalizeRoleName(name)
	if err != nil {
		return 0, err
	}
	var id int64
	if err := userTxQueryRow(ctx, tx, dialect, `SELECT id FROM server_roles WHERE name = ?`, name).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrRoleNotFound
		}
		return 0, err
	}
	return id, nil
}

func isRoleConflict(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique") || strings.Contains(message, "duplicate") || strings.Contains(message, "constraint")
}

func CanonicalRegularUserPermissions() []string {
	permissions := append([]string(nil), regularUserPermissions...)
	sort.Strings(permissions)
	return permissions
}
