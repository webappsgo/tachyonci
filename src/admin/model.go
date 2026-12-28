package admin

import "time"

// Account is a server administrator. It is stored separately from regular
// users and must never be populated by the user-registration flow.
type Account struct {
	ID                 int       `json:"id"`
	Username           string    `json:"username"`
	Email              string    `json:"email,omitempty"`
	PasswordHash       string    `json:"-"`
	Role               string    `json:"role"`
	Enabled            bool      `json:"enabled"`
	CreatedAt          time.Time `json:"created_at"`
	PasswordChangedAt  int64     `json:"-"`
	LastLogin          time.Time `json:"last_login,omitempty"`
	FailedAttempts     int       `json:"-"`
	LockedUntil        time.Time `json:"-"`
	SetupAPIToken      string    `json:"-"`
	MustChangePassword bool      `json:"-"`
}

// CreateRequest contains the primary administrator's first-run credentials.
type CreateRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Email    string `json:"email,omitempty"`
}
