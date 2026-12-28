package node

import (
	"time"
)

// Node represents a registered cluster server node.
type Node struct {
	ID                                 string                 `json:"id"`
	DisplayName                        string                 `json:"display_name"`
	PublicURL                          string                 `json:"public_url"`
	Hostname                           string                 `json:"hostname"`
	IPAddress                          string                 `json:"-"`
	Version                            string                 `json:"version"`
	CommitHash                         string                 `json:"commit_hash"`
	Status                             string                 `json:"status"`
	Draining                           bool                   `json:"draining"`
	LastHeartbeat                      time.Time              `json:"last_heartbeat"`
	JoinedAt                           time.Time              `json:"joined_at"`
	UptimeSeconds                      int64                  `json:"uptime_seconds"`
	SystemInfo                         map[string]interface{} `json:"system_info,omitempty"`
	InstallationSecretVersion          int                    `json:"-"`
	ServerSecurityEncryptionKeyVersion int                    `json:"-"`
	CookieSigningKeyVersion            int                    `json:"-"`
	CSRFTokenSecretVersion             int                    `json:"-"`
	LearnedOriginsVersion              time.Time              `json:"-"`
	Port                               int                    `json:"-"`
	Architecture                       string                 `json:"-"`
	OS                                 string                 `json:"-"`
	Role                               string                 `json:"-"`
	Capacity                           map[string]interface{} `json:"-"`
	Labels                             map[string]string      `json:"-"`
	CreatedAt                          time.Time              `json:"-"`
	UpdatedAt                          time.Time              `json:"-"`
}

// NodeCapacity represents the capacity of a node
type NodeCapacity struct {
	CPUCores      int   `json:"cpu_cores"`
	CPUAvailable  int   `json:"cpu_available"`
	MemoryTotal   int64 `json:"memory_total"`   // bytes
	MemoryFree    int64 `json:"memory_free"`    // bytes
	DiskTotal     int64 `json:"disk_total"`     // bytes
	DiskFree      int64 `json:"disk_free"`      // bytes
	MaxConcurrent int   `json:"max_concurrent"` // max concurrent builds
	CurrentBuilds int   `json:"current_builds"` // current running builds
}

// NodeRegistration represents a node registration request
type NodeRegistration struct {
	Token    string `json:"token"`
	Version  string `json:"version"`
	Hostname string `json:"hostname"`
}

// NodeHealth represents the health status of a node
type NodeHealth struct {
	NodeID        string    `json:"node_id"`
	Status        string    `json:"status"`
	CPUUsage      float64   `json:"cpu_usage"`
	MemoryUsage   float64   `json:"memory_usage"`
	DiskUsage     float64   `json:"disk_usage"`
	CurrentBuilds int       `json:"current_builds"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
}

// NodeToken represents a node join token
type NodeToken struct {
	ID           string     `json:"id"`
	Token        string     `json:"token,omitempty"`
	Hostname     string     `json:"hostname"`
	Label        string     `json:"label"`
	CreatedBy    string     `json:"created_by"`
	CreatedOn    string     `json:"created_on"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	UsedAt       *time.Time `json:"used_at,omitempty"`
	UsedBy       string     `json:"used_by,omitempty"`
	LockoutUntil *time.Time `json:"lockout_until,omitempty"`
}
