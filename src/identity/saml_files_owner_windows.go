//go:build windows

package identity

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func verifySAMLServiceFileOwner(file *os.File) error {
	descriptor, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if owner == nil || !owner.Equals(current.User.Sid) {
		return fmt.Errorf("file is not owned by the current service user")
	}
	return nil
}
