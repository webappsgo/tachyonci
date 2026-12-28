package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestAgentBinaryRequiresLiveTokenAndServesVerifiedRelease(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	validOwner, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "binary-owner", Email: "binary-owner@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create valid agent owner: %v", err)
	}
	expiredOwner, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "expired-binary-owner", Email: "expired-binary-owner@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("create expired agent owner: %v", err)
	}
	directory := filepath.Join(paths.DataDir(), "agent")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	filename := paths.ProjectName + "-agent-linux-amd64"
	binary := []byte("agent-release-payload")
	checksum := sha256.Sum256(binary)
	checksumHex := hex.EncodeToString(checksum[:])
	if err := os.WriteFile(filepath.Join(directory, filename), binary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(fmt.Sprintf("%s  %s\n", checksumHex, filename)), 0o600); err != nil {
		t.Fatal(err)
	}

	issueToken := func(ownerID int, agentID, expiration string) string {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/agents", nil)
		token, _, err := srv.createAgentToken(request, agentOwner{Type: "user", ID: ownerID, AgentID: agentID}, agentID, expiration)
		if err != nil {
			t.Fatalf("create test agent token: %v", err)
		}
		return token
	}
	validToken := issueToken(validOwner.ID, "agent-binary-valid", "never")
	expiredToken := issueToken(expiredOwner.ID, "agent-binary-expired", "1h")
	expiredHash := sha256.Sum256([]byte(expiredToken))
	if _, err := srv.db.Exec(context.Background(), `UPDATE tokens SET expires_at = ? WHERE token_hash = ?`, time.Now().Add(-time.Minute).Unix(), hex.EncodeToString(expiredHash[:])); err != nil {
		t.Fatal(err)
	}

	request := func(method, path, token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		srv.server.Handler.ServeHTTP(response, req)
		return response
	}

	binaryPath := "/api/v1/users/agents/agent/binaries/" + filename
	if response := request(http.MethodGet, binaryPath, ""); response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("anonymous binary request = %d, WWW-Authenticate=%q", response.Code, response.Header().Get("WWW-Authenticate"))
	}
	if response := request(http.MethodGet, binaryPath, expiredToken); response.Code != http.StatusUnauthorized {
		t.Fatalf("expired agent token returned %d, want 401", response.Code)
	}
	if response := request(http.MethodPost, binaryPath, validToken); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST binary request = %d, Allow=%q, want 405 / GET, HEAD", response.Code, response.Header().Get("Allow"))
	}

	get := request(http.MethodGet, binaryPath, validToken)
	if get.Code != http.StatusOK || !bytes.Equal(get.Body.Bytes(), binary) {
		t.Fatalf("GET binary response = %d, body %q", get.Code, get.Body.Bytes())
	}
	cacheControl := strings.ToLower(get.Header().Get("Cache-Control"))
	if get.Header().Get("Content-Type") != "application/octet-stream" {
		t.Errorf("GET binary Content-Type = %q", get.Header().Get("Content-Type"))
	}
	if get.Header().Get("Content-Disposition") != fmt.Sprintf("attachment; filename=%q", filename) {
		t.Errorf("GET binary Content-Disposition = %q", get.Header().Get("Content-Disposition"))
	}
	if get.Header().Get("X-Checksum-SHA256") != checksumHex {
		t.Errorf("GET binary checksum = %q, want %q", get.Header().Get("X-Checksum-SHA256"), checksumHex)
	}
	if !strings.Contains(cacheControl, "no-store") {
		t.Errorf("GET binary Cache-Control = %q", cacheControl)
	}
	if legacy := request(http.MethodGet, "/agent/binaries/"+filename, validToken); legacy.Code != http.StatusNotFound {
		t.Fatalf("unscoped legacy binary route = %d, want 404", legacy.Code)
	}

	head := request(http.MethodHead, binaryPath, validToken)
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("X-Checksum-SHA256") != checksumHex {
		t.Fatalf("HEAD binary response = %d, body length %d, checksum %q", head.Code, head.Body.Len(), head.Header().Get("X-Checksum-SHA256"))
	}
	if head.Header().Get("Content-Length") != fmt.Sprint(len(binary)) {
		t.Errorf("HEAD Content-Length = %q, want %d", head.Header().Get("Content-Length"), len(binary))
	}

	traversal := httptest.NewRequest(http.MethodGet, binaryPath, nil)
	traversal.URL.Path = "/api/v1/users/agents/agent/binaries/../secrets.yml"
	traversal.Header.Set("Authorization", "Bearer "+validToken)
	traversalResponse := httptest.NewRecorder()
	srv.handleAgentBinary(traversalResponse, traversal)
	if traversalResponse.Code != http.StatusNotFound {
		t.Fatalf("traversal binary request returned %d, want 404", traversalResponse.Code)
	}

	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(strings.Repeat("0", 64)+"  "+filename+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if response := request(http.MethodGet, binaryPath, validToken); response.Code != http.StatusNotFound {
		t.Fatalf("checksum-mismatched release returned %d, want 404", response.Code)
	}
}
