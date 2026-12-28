//go:build !windows

package main

import "context"

func runAsService(run func(context.Context) error) (bool, error) { return false, nil }
