package node

import (
	"context"
	"testing"
)

func TestSelectNodeForBuildRequiresRemoteClusterState(t *testing.T) {
	service, _ := newNodeTestService(t)
	if _, err := service.SelectNodeForBuild(context.Background(), map[string]interface{}{"architecture": "amd64"}); err == nil {
		t.Fatal("SelectNodeForBuild() used local SQLite node state")
	}
}

func TestBuildEligibleNodesExcludesDrainingNodes(t *testing.T) {
	active := &Node{ID: "node-active", Status: "healthy"}
	draining := &Node{ID: "node-draining", Status: "healthy", Draining: true}
	got := buildEligibleNodes([]*Node{active, draining, nil})
	if len(got) != 1 || got[0] != active {
		t.Fatalf("buildEligibleNodes() = %#v, want only active node", got)
	}
}
