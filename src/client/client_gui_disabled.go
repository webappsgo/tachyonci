//go:build !gui || freebsd || openbsd || netbsd

package main

import (
	"errors"
)

func clientGUISupported() bool { return false }

func runNativeClientSetup(func(string, string) error) (clientSetupResult, bool, error) {
	return clientSetupResult{}, false, errors.New("gui_unavailable: this client build does not include the native GUI")
}

func launchClientGUI(_ *client) error {
	return errors.New("gui_unavailable: this client build does not include the native GUI")
}
