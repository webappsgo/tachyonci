//go:build !windows

package svcmgr

import "context"

func RunWindowsService(_ func(context.Context) error) (bool, error) { return false, nil }
