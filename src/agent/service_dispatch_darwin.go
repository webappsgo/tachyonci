//go:build darwin

package main

func platformServiceAction(action string) error { return darwinServiceAction(action) }
