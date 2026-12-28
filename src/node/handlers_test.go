package node

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNodeHandlersValidateMethodsPathsAndLocalClusterState(t *testing.T) {
	service, _ := newNodeTestService(t)
	handler := NewHandler(service)
	tests := []struct {
		name   string
		method string
		path   string
		body   string
		run    func(http.ResponseWriter, *http.Request)
		want   int
	}{
		{name: "register method", method: http.MethodGet, path: "/api/v1/nodes/join", run: handler.Register, want: http.StatusMethodNotAllowed},
		{name: "register malformed body", method: http.MethodPost, path: "/api/v1/nodes/join", body: "{", run: handler.Register, want: http.StatusBadRequest},
		{name: "register missing fields", method: http.MethodPost, path: "/api/v1/nodes/join", body: `{}`, run: handler.Register, want: http.StatusBadRequest},
		{name: "register disabled legacy flow", method: http.MethodPost, path: "/api/v1/nodes/join", body: `{"hostname":"worker.example.test","token":"node_token"}`, run: handler.Register, want: http.StatusBadRequest},
		{name: "list method", method: http.MethodPost, path: "/api/v1/nodes", run: handler.List, want: http.StatusMethodNotAllowed},
		{name: "list requires shared database", method: http.MethodGet, path: "/api/v1/nodes", run: handler.List, want: http.StatusConflict},
		{name: "get method", method: http.MethodPost, path: "/api/v1/nodes/node-1", run: handler.Get, want: http.StatusMethodNotAllowed},
		{name: "get invalid ID", method: http.MethodGet, path: "/api/v1/nodes/Node_1", run: handler.Get, want: http.StatusBadRequest},
		{name: "get requires shared database", method: http.MethodGet, path: "/api/v1/nodes/node-1", run: handler.Get, want: http.StatusConflict},
		{name: "update method", method: http.MethodDelete, path: "/api/v1/nodes/node-1", run: handler.Update, want: http.StatusMethodNotAllowed},
		{name: "update invalid ID", method: http.MethodPut, path: "/api/v1/nodes/node_1", body: `{}`, run: handler.Update, want: http.StatusBadRequest},
		{name: "update requires shared database", method: http.MethodPut, path: "/api/v1/nodes/node-1", body: `{}`, run: handler.Update, want: http.StatusConflict},
		{name: "delete method", method: http.MethodPost, path: "/api/v1/nodes/node-1", run: handler.Delete, want: http.StatusMethodNotAllowed},
		{name: "delete invalid ID", method: http.MethodDelete, path: "/api/v1/nodes/node_1", run: handler.Delete, want: http.StatusBadRequest},
		{name: "delete requires shared database", method: http.MethodDelete, path: "/api/v1/nodes/node-1", run: handler.Delete, want: http.StatusConflict},
		{name: "heartbeat method", method: http.MethodGet, path: "/api/v1/nodes/node-1/heartbeat", run: handler.Heartbeat, want: http.StatusMethodNotAllowed},
		{name: "heartbeat invalid ID", method: http.MethodPost, path: "/api/v1/nodes/node_1/heartbeat", run: handler.Heartbeat, want: http.StatusBadRequest},
		{name: "heartbeat requires shared database", method: http.MethodPost, path: "/api/v1/nodes/node-1/heartbeat", run: handler.Heartbeat, want: http.StatusConflict},
		{name: "drain method", method: http.MethodGet, path: "/api/v1/nodes/node-1/drain", run: handler.Drain, want: http.StatusMethodNotAllowed},
		{name: "drain invalid ID", method: http.MethodPost, path: "/api/v1/nodes/node_1/drain", run: handler.Drain, want: http.StatusBadRequest},
		{name: "drain requires shared database", method: http.MethodPost, path: "/api/v1/nodes/node-1/drain", run: handler.Drain, want: http.StatusConflict},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			response := httptest.NewRecorder()
			test.run(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d; body = %s", response.Code, test.want, response.Body.String())
			}
		})
	}
}

func TestGenerateNodeTokenRejectsInvalidRequests(t *testing.T) {
	service, _ := newNodeTestService(t)
	handler := NewHandler(service)
	tests := []struct {
		name string
		path string
		body string
		want int
	}{
		{name: "method", path: "/api/v1/nodes/tokens", want: http.StatusMethodNotAllowed},
		{name: "custom expiry", path: "/api/v1/nodes/tokens?expiry=60", body: `{}`, want: http.StatusBadRequest},
		{name: "malformed JSON", path: "/api/v1/nodes/tokens", body: "{", want: http.StatusBadRequest},
		{name: "unknown field", path: "/api/v1/nodes/tokens", body: `{"expiry":60}`, want: http.StatusBadRequest},
		{name: "trailing JSON", path: "/api/v1/nodes/tokens", body: `{} {}`, want: http.StatusBadRequest},
		{name: "oversized body", path: "/api/v1/nodes/tokens", body: `{"label":"` + strings.Repeat("x", 9000) + `"}`, want: http.StatusBadRequest},
		{name: "long label", path: "/api/v1/nodes/tokens", body: `{"label":"` + strings.Repeat("x", 81) + `"}`, want: http.StatusBadRequest},
		{name: "local database", path: "/api/v1/nodes/tokens", body: `{"label":"worker"}`, want: http.StatusInternalServerError},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			method := http.MethodPost
			if test.name == "method" {
				method = http.MethodGet
			}
			request := httptest.NewRequest(method, test.path, bytes.NewBufferString(test.body))
			response := httptest.NewRecorder()
			handler.GenerateToken(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d; body = %s", response.Code, test.want, response.Body.String())
			}
		})
	}
}

func TestNodeServiceRejectsIncompleteTokenIdentityAndInvalidHandles(t *testing.T) {
	service, _ := newNodeTestService(t)
	ctx := context.Background()
	for _, test := range []struct {
		name string
		call func() error
	}{
		{name: "token needs node identity", call: func() error { _, err := service.GenerateToken(ctx, 0); return err }},
		{name: "labeled token needs node identity", call: func() error { _, err := service.GenerateTokenWithLabel(ctx, "worker"); return err }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); err == nil {
				t.Fatal("operation succeeded, want an error")
			}
		})
	}
	if _, ok := service.ConsumeTokenDelivery("missing"); ok {
		t.Fatal("ConsumeTokenDelivery() accepted a missing handle")
	}
}
