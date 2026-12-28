//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package main

import "os"

func securePrivateAgentFile(_ string, _ *os.File) error { return nil }
