//go:build linux

package main

func platformServiceAction(action string) error { return linuxServiceAction(action) }
