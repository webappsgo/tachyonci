//go:build !linux && !darwin && !windows

package main

func collectHostMetrics() AgentMetrics { return emptyHostMetrics() }
