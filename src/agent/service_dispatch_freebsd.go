//go:build freebsd

package main

func platformServiceAction(action string) error { return freeBSDServiceAction(action) }
