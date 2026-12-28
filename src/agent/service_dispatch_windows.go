//go:build windows

package main

func platformServiceAction(action string) error { return windowsServiceAction(action) }
