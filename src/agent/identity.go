package main

import (
	"os"
	"runtime"
	"strings"
)

func hostname() string {
	name, err := os.Hostname()
	if err != nil || strings.TrimSpace(name) == "" {
		return "unknown"
	}
	return strings.TrimSpace(name)
}

func runtimeGOOS() string   { return runtime.GOOS }
func runtimeGOARCH() string { return runtime.GOARCH }

func languageCode(value string) string {
	if value == "" || value == "auto" {
		value = os.Getenv("LANG")
	}
	value = strings.TrimSpace(strings.SplitN(value, ".", 2)[0])
	value = strings.ReplaceAll(value, "_", "-")
	if value == "" || value == "C" || value == "POSIX" {
		return "en"
	}
	return value
}
