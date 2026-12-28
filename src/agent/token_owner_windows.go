//go:build windows

package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func verifyPrivateAgentTokenFile(path string, file *os.File, _ os.FileInfo) error {
	security, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("verify token file owner %s: %w", path, err)
	}
	owner, _, err := security.Owner()
	if err != nil {
		return fmt.Errorf("read token file owner %s: %w", path, err)
	}
	processToken, userSID, err := currentAgentSID()
	if err != nil {
		return err
	}
	defer processToken.Close()
	if !owner.Equals(userSID) {
		return fmt.Errorf("token file %s must be owned by the agent user", path)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("read system SID: %w", err)
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("read administrators SID: %w", err)
	}
	dacl, _, err := security.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return fmt.Errorf("token file %s must have a restrictive access control list", path)
	}
	for index := uint16(0); index < dacl.AceCount; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return fmt.Errorf("read token file access list %s: %w", path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("token file %s has an unsupported access control entry", path)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(userSID) && !sid.Equals(systemSID) && !sid.Equals(adminSID) {
			return fmt.Errorf("token file %s grants access outside the agent user and system administrators", path)
		}
	}
	return nil
}

func securePrivateAgentFile(_ string, file *os.File) error {
	processToken, userSID, err := currentAgentSID()
	if err != nil {
		return err
	}
	defer processToken.Close()
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	entries := []windows.EXPLICIT_ACCESS{
		privateFileAccess(userSID),
		privateFileAccess(systemSID),
		privateFileAccess(adminSID),
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(
		windows.Handle(file.Fd()),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	)
}

func privateFileAccess(sid *windows.SID) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.ACCESS_MASK(windows.GENERIC_ALL),
		AccessMode:        windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

func currentAgentSID() (windows.Token, *windows.SID, error) {
	processToken, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return 0, nil, fmt.Errorf("read agent user: %w", err)
	}
	user, err := processToken.GetTokenUser()
	if err != nil {
		_ = processToken.Close()
		return 0, nil, fmt.Errorf("read agent user: %w", err)
	}
	return processToken, user.User.Sid, nil
}
