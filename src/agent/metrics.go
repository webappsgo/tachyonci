package main

import (
	"runtime"
	"time"
)

func emptyHostMetrics() AgentMetrics {
	return AgentMetrics{CPUCores: runtime.NumCPU(), CollectedAt: time.Now().UTC()}
}
