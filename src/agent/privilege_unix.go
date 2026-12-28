//go:build !windows

package main

import "os"

func agentIsElevated() bool { return os.Geteuid() == 0 }
