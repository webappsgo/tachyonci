//go:build !linux && !darwin && !windows && !freebsd

package main

import "errors"

func platformServiceAction(string) error {
	return errors.New("service management is not implemented for this operating system")
}
