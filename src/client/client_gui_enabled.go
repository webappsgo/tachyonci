//go:build gui && (linux || darwin || windows)

package main

import (
	"github.com/webappsgo/tachyonci/src/client/gui"
)

func clientGUISupported() bool { return true }

func runNativeClientSetup(test func(string, string) error) (clientSetupResult, bool, error) {
	result, complete, err := gui.LaunchSetup(test)
	return clientSetupResult{
		ServerURL: result.ServerURL, Token: result.Token, Save: result.Save, SetAsDefault: result.SetAsDefault,
	}, complete, err
}

func launchClientGUI(client *client) error {
	return gui.LaunchGUI([]gui.Action{
		{Label: "Server health", Run: func() error { return client.command([]string{"status"}) }},
		{Label: "List projects", Run: func() error { return client.command([]string{"projects", "list"}) }},
	}, client.command)
}
