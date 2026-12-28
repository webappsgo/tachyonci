//go:build darwin

package main

import (
	"encoding/binary"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func collectHostMetrics() AgentMetrics {
	metrics := emptyHostMetrics()
	if value, err := syscall.Sysctl("hw.memsize"); err == nil && len(value) >= 8 {
		metrics.MemoryTotalBytes = binary.LittleEndian.Uint64([]byte(value[:8]))
	}
	if output, err := syscall.Sysctl("vm.stats.vm.v_free_count"); err == nil {
		pages, _ := strconv.ParseUint(strings.TrimSpace(output), 10, 64)
		free := pages * 4096
		if metrics.MemoryTotalBytes > free {
			metrics.MemoryUsedBytes = metrics.MemoryTotalBytes - free
		}
	}
	if metrics.MemoryTotalBytes > 0 {
		metrics.MemoryPercent = float64(metrics.MemoryUsedBytes) * 100 / float64(metrics.MemoryTotalBytes)
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err == nil {
		metrics.DiskTotalBytes = stat.Blocks * uint64(stat.Bsize)
		metrics.DiskUsedBytes = (stat.Blocks - stat.Bfree) * uint64(stat.Bsize)
		if metrics.DiskTotalBytes > 0 {
			metrics.DiskPercent = float64(metrics.DiskUsedBytes) * 100 / float64(metrics.DiskTotalBytes)
		}
	}
	metrics.CollectedAt = time.Now().UTC()
	return metrics
}
