package main

import (
	"fmt"
	"os/exec"
)

func serviceAction(action string) error {
	switch action {
	case "install", "uninstall", "start", "stop", "restart", "status":
	default:
		return fmt.Errorf("unsupported service operation %q", action)
	}
	return platformServiceAction(action)
}

func runSystemCommand(name string, args ...string) error {
	command := exec.Command(name, args...)
	command.Stdout, command.Stderr = nil, nil
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s %v failed: %w", name, args, err)
	}
	return nil
}
