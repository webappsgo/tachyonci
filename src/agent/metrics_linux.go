//go:build linux

package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var cpuSample struct {
	sync.Mutex
	total, idle uint64
}

func collectHostMetrics() AgentMetrics {
	metrics := emptyHostMetrics()
	if content, err := os.ReadFile("/proc/meminfo"); err == nil {
		values := make(map[string]uint64)
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if n, parseErr := strconv.ParseUint(fields[1], 10, 64); parseErr == nil {
					values[strings.TrimSuffix(fields[0], ":")] = n * 1024
				}
			}
		}
		metrics.MemoryTotalBytes = values["MemTotal"]
		available := values["MemAvailable"]
		if metrics.MemoryTotalBytes > available {
			metrics.MemoryUsedBytes = metrics.MemoryTotalBytes - available
		}
		if metrics.MemoryTotalBytes > 0 {
			metrics.MemoryPercent = float64(metrics.MemoryUsedBytes) * 100 / float64(metrics.MemoryTotalBytes)
		}
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err == nil {
		metrics.DiskTotalBytes = stat.Blocks * uint64(stat.Bsize)
		metrics.DiskUsedBytes = (stat.Blocks - stat.Bfree) * uint64(stat.Bsize)
		if metrics.DiskTotalBytes > 0 {
			metrics.DiskPercent = float64(metrics.DiskUsedBytes) * 100 / float64(metrics.DiskTotalBytes)
		}
	}
	if file, err := os.Open("/proc/stat"); err == nil {
		scanner := bufio.NewScanner(file)
		if scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			var total, idle uint64
			for i, value := range fields[1:] {
				n, _ := strconv.ParseUint(value, 10, 64)
				total += n
				if i == 3 || i == 4 {
					idle += n
				}
			}
			cpuSample.Lock()
			if cpuSample.total > 0 && total > cpuSample.total {
				deltaTotal, deltaIdle := total-cpuSample.total, idle-cpuSample.idle
				metrics.CPUPercent = float64(deltaTotal-deltaIdle) * 100 / float64(deltaTotal)
			}
			cpuSample.total, cpuSample.idle = total, idle
			cpuSample.Unlock()
		}
		_ = file.Close()
	}
	if content, err := os.ReadFile("/proc/net/dev"); err == nil {
		for _, line := range strings.Split(string(content), "\n")[2:] {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 || strings.TrimSpace(parts[0]) == "lo" {
				continue
			}
			fields := strings.Fields(parts[1])
			if len(fields) >= 9 {
				metrics.NetworkRXBytes += parseUint(fields[0])
				metrics.NetworkTXBytes += parseUint(fields[8])
			}
		}
	}
	metrics.CollectedAt = time.Now().UTC()
	return metrics
}

func parseUint(value string) uint64 {
	n, _ := strconv.ParseUint(value, 10, 64)
	return n
}
