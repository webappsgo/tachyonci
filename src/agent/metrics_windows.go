//go:build windows

package main

import (
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type memoryStatusEx struct {
	Length, MemoryLoad                                                                                   uint32
	TotalPhys, AvailPhys, TotalPageFile, AvailPageFile, TotalVirtual, AvailVirtual, AvailExtendedVirtual uint64
}

var winCPUSample struct {
	sync.Mutex
	idle, kernel, user uint64
}

func filetimeValue(value *windows.Filetime) uint64 {
	return uint64(value.HighDateTime)<<32 | uint64(value.LowDateTime)
}

func collectHostMetrics() AgentMetrics {
	metrics := emptyHostMetrics()
	var memory memoryStatusEx
	memory.Length = uint32(unsafe.Sizeof(memory))
	globalMemory := windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")
	if result, _, _ := globalMemory.Call(uintptr(unsafe.Pointer(&memory))); result != 0 {
		metrics.MemoryTotalBytes = memory.TotalPhys
		metrics.MemoryUsedBytes = memory.TotalPhys - memory.AvailPhys
		metrics.MemoryPercent = float64(memory.MemoryLoad)
	}
	var idle, kernel, user windows.Filetime
	getTimes := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemTimes")
	if result, _, _ := getTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); result != 0 {
		idleNow, kernelNow, userNow := filetimeValue(&idle), filetimeValue(&kernel), filetimeValue(&user)
		winCPUSample.Lock()
		if winCPUSample.kernel > 0 {
			total := (kernelNow - winCPUSample.kernel) + (userNow - winCPUSample.user)
			idleDelta := idleNow - winCPUSample.idle
			if total > 0 && total >= idleDelta {
				metrics.CPUPercent = float64(total-idleDelta) * 100 / float64(total)
			}
		}
		winCPUSample.idle, winCPUSample.kernel, winCPUSample.user = idleNow, kernelNow, userNow
		winCPUSample.Unlock()
	}
	var freeAvailable, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(windows.StringToUTF16Ptr(`C:\`), &freeAvailable, &total, &totalFree); err == nil {
		metrics.DiskTotalBytes = total
		metrics.DiskUsedBytes = total - totalFree
		if total > 0 {
			metrics.DiskPercent = float64(metrics.DiskUsedBytes) * 100 / float64(total)
		}
	}
	metrics.CollectedAt = time.Now().UTC()
	return metrics
}
