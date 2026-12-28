package user

import (
	"net/mail"
	"strings"
	"time"
)

// User represents a user in the system
type User struct {
	ID                 int       `json:"id"`
	Username           string    `json:"username"`
	Email              string    `json:"email"`
	PasswordHash       string    `json:"-"` // Never expose password hash in JSON
	APIToken           string    `json:"api_token,omitempty"`
	IsAdmin            bool      `json:"is_admin"`
	Role               string    `json:"role"`
	MustChangePassword bool      `json:"-"`
	PasswordChangedAt  int64     `json:"-"`
	CreatedAt          time.Time `json:"created_at"`
}

// CreateUserRequest represents a user registration request
type CreateUserRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"-"`
}

// ValidRegularUserRole reports whether role is one of the immutable built-in roles.
func ValidRegularUserRole(role string) bool {
	switch role {
	case "admin", "moderator", "user":
		return true
	default:
		return false
	}
}

// LoginRequest represents a login request
type LoginRequest struct {
	Identifier  string `json:"identifier,omitempty"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password"`
	Allowlisted bool   `json:"-"`
}

// LoginResponse represents a login response
type LoginResponse struct {
	User  *User  `json:"user"`
	Token string `json:"token"`
}

// UpdateUserRequest represents a user update request
type UpdateUserRequest struct {
	Email             string `json:"email,omitempty"`
	Password          string `json:"password,omitempty"`
	TemporaryPassword bool   `json:"-"`
}

// Validate validates a create user request
func (r *CreateUserRequest) Validate() error {
	if r.Username == "" {
		return ErrInvalidUsername
	}
	if len(r.Username) < 3 {
		return ErrUsernameTooShort
	}
	if !validEmail(r.Email) {
		return ErrInvalidEmail
	}
	if len(r.Password) < 8 {
		return ErrPasswordTooShort
	}
	return nil
}

func (r *UpdateUserRequest) Validate() error {
	if r.Email != "" && !validEmail(r.Email) {
		return ErrInvalidEmail
	}
	if r.Password != "" && len(r.Password) < 8 {
		return ErrPasswordTooShort
	}
	return nil
}

func validEmail(value string) bool {
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value
}

// MaskEmailAddress hides the local part and the primary domain label while
// keeping enough structure for an administrator to identify a contact.
func MaskEmailAddress(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" {
		return ""
	}
	localRunes := []rune(local)
	if len(localRunes) == 1 {
		local = "*"
	} else {
		local = string(localRunes[0]) + strings.Repeat("*", min(7, len(localRunes)-2)) + string(localRunes[len(localRunes)-1])
	}
	domainLabels := strings.Split(domain, ".")
	if len(domainLabels) < 2 || domainLabels[0] == "" || domainLabels[len(domainLabels)-1] == "" {
		return ""
	}
	primary := []rune(domainLabels[0])
	if len(primary) == 1 {
		domainLabels[0] = "*"
	} else {
		domainLabels[0] = string(primary[0]) + strings.Repeat("*", min(7, len(primary)-1))
	}
	return local + "@" + strings.Join(domainLabels, ".")
}

// Validate validates a login request
func (r *LoginRequest) Validate() error {
	if strings.TrimSpace(r.Identifier) == "" && strings.TrimSpace(r.Username) == "" {
		return ErrInvalidUsername
	}
	if r.Password == "" {
		return ErrInvalidPassword
	}
	return nil
}
