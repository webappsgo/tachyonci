package user

import (
	"errors"
	"testing"
)

func TestCreateUserRequestValidation(t *testing.T) {
	tests := []struct {
		name    string
		request CreateUserRequest
		want    error
	}{
		{name: "missing username", request: CreateUserRequest{Email: "user@example.invalid", Password: "password"}, want: ErrInvalidUsername},
		{name: "short username", request: CreateUserRequest{Username: "ab", Email: "user@example.invalid", Password: "password"}, want: ErrUsernameTooShort},
		{name: "missing email", request: CreateUserRequest{Username: "alice", Password: "password"}, want: ErrInvalidEmail},
		{name: "short password", request: CreateUserRequest{Username: "alice", Email: "user@example.invalid", Password: "short"}, want: ErrPasswordTooShort},
		{name: "valid", request: CreateUserRequest{Username: "alice", Email: "user@example.invalid", Password: "long-enough"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.request.Validate()
			if !errors.Is(err, tt.want) {
				t.Fatalf("Validate() error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestLoginRequestValidation(t *testing.T) {
	for _, tt := range []struct {
		name    string
		request LoginRequest
		want    error
	}{
		{name: "missing username", request: LoginRequest{Password: "secret"}, want: ErrInvalidUsername},
		{name: "missing password", request: LoginRequest{Username: "alice"}, want: ErrInvalidPassword},
		{name: "valid", request: LoginRequest{Username: "alice", Password: "secret"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.request.Validate()
			if !errors.Is(err, tt.want) {
				t.Fatalf("Validate() error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestUpdateUserRequestValidation(t *testing.T) {
	for _, test := range []struct {
		name    string
		request UpdateUserRequest
		want    error
	}{
		{name: "empty update"},
		{name: "valid email", request: UpdateUserRequest{Email: "new@example.test"}},
		{name: "invalid email", request: UpdateUserRequest{Email: "not-an-email"}, want: ErrInvalidEmail},
		{name: "short password", request: UpdateUserRequest{Password: "short"}, want: ErrPasswordTooShort},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.request.Validate(); !errors.Is(err, test.want) {
				t.Fatalf("Validate() error = %v, want %v", err, test.want)
			}
		})
	}
}
