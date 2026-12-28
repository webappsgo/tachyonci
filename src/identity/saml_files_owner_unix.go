//go:build !windows

package identity

import (
	"fmt"
	"os"
	"syscall"
)

func verifySAMLServiceFileOwner(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("file owner metadata is unavailable")
	}
	if int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("file is owned by uid %d, current service uid is %d", stat.Uid, os.Geteuid())
	}
	return nil
}
