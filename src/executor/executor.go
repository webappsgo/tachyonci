package executor

import (
	"context"
	"time"

	builds "github.com/webappsgo/tachyonci/src/build"
)

// Executor interface for build execution
type Executor interface {
	Execute(ctx context.Context, build *builds.Build) error
}

// ExecutorType represents the type of executor
type ExecutorType string

const (
	// TypeContainer uses Docker/Podman
	TypeContainer ExecutorType = "container"
	// TypeVM uses QEMU/KVM
	TypeVM ExecutorType = "vm"
	// TypeNative runs directly on host
	TypeNative ExecutorType = "native"
)

// Config holds executor configuration
type Config struct {
	Type             ExecutorType
	WorkspaceRoot    string
	CacheRoot        string
	ArtifactsRoot    string
	BuilderImage     string
	MemoryBytes      int64
	CPUCount         float64
	DiskBytes        int64
	MaxProcesses     int64
	Timeout          time.Duration
	EgressProxy      string
	EgressProxyToken string
}
