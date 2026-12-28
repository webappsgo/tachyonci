package server

import (
	"errors"

	users "github.com/webappsgo/tachyonci/src/user"
)

func passwordInputErrorMessage(err error) (string, bool) {
	if key := passwordInputErrorKey(err); key != "" {
		switch key {
		case "error_password_recent":
			return "Password was used recently", true
		case "error_password_policy":
			return "The new password does not meet the current password requirements.", true
		}
	}
	return "", false
}

func passwordInputErrorKey(err error) string {
	if errors.Is(err, users.ErrPasswordRecentlyUsed) {
		return "error_password_recent"
	}
	if errors.Is(err, users.ErrPasswordTooShort) || errors.Is(err, users.ErrPasswordPolicy) {
		return "error_password_policy"
	}
	return ""
}
