//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package main

import (
	"fmt"
	"os"
	"syscall"
)

func verifyPrivateAgentTokenFile(path string, _ *os.File, info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("token file %s has loose permissions; run chmod 0600", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot verify token file owner: %s", path)
	}
	if int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("token file %s must be owned by the agent user", path)
	}
	return nil
}
