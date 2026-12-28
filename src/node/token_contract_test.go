package node

import (
	"net/http/httptest"
	"testing"
)

func TestNodePathIDsUseStableStringIdentity(t *testing.T) {
	got, err := extractIDFromPath("/api/v7/server/admin/nodes/node-2", "/api/v1/server/admin/nodes/")
	if err != nil || got != "node-2" {
		t.Fatalf("extractIDFromPath() = (%q, %v), want (node-2, nil)", got, err)
	}
	request := httptest.NewRequest("GET", "/api/v7/server/admin/nodes/node-2", nil)
	request.SetPathValue("node_id", "node-2")
	if got, err := nodeIDFromRequest(request); err != nil || got != "node-2" {
		t.Fatalf("nodeIDFromRequest() = (%q, %v), want (node-2, nil)", got, err)
	}
	if _, err := extractIDFromPath("/api/v7/server/admin/nodes/2;drop", "/api/v1/server/admin/nodes/"); err == nil {
		t.Fatal("extractIDFromPath() accepted an invalid node identity")
	}
}
