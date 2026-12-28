package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
)

func writeNodeServiceError(w http.ResponseWriter, err error, fallback int) {
	status := fallback
	if errors.Is(err, ErrSharedRemoteDatabaseRequired) {
		status = http.StatusConflict
	} else if errors.Is(err, ErrNodeNotFound) {
		status = http.StatusNotFound
	}
	apiresponse.ErrorForStatus(w, status, err.Error())
}

// Handler handles HTTP requests for nodes
type Handler struct {
	service *Service
}

// NewHandler creates a new node handler
func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

// ListNodes returns the registered nodes to server-owned response adapters.
func (h *Handler) ListNodes(ctx context.Context) ([]*Node, error) {
	return h.service.List(ctx)
}

// GetNodeByID returns a node to server-owned response adapters.
func (h *Handler) GetNodeByID(ctx context.Context, id string) (*Node, error) {
	return h.service.GetByID(ctx, id)
}

// NodeIDFromRequest extracts a validated node ID from a request path.
func NodeIDFromRequest(r *http.Request) (string, error) {
	return nodeIDFromRequest(r)
}

// Register handles node registration
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	var reg NodeRegistration
	if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}

	// Validate required fields
	if reg.Hostname == "" || reg.Token == "" {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "Missing required fields")
		return
	}

	node, err := h.service.Register(r.Context(), &reg)
	if err != nil {
		writeNodeServiceError(w, err, http.StatusBadRequest)
		return
	}

	apiresponse.Write(w, http.StatusCreated, node)
}

// List handles listing all nodes
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	nodes, err := h.service.List(r.Context())
	if err != nil {
		writeNodeServiceError(w, err, http.StatusInternalServerError)
		return
	}

	apiresponse.Write(w, http.StatusOK, nodes)
}

// Get handles getting a specific node
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	// Extract ID from path
	id, err := nodeIDFromRequest(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.node_id_invalid")
		return
	}

	node, err := h.service.GetByID(r.Context(), id)
	if err != nil {
		writeNodeServiceError(w, err, http.StatusNotFound)
		return
	}

	apiresponse.Write(w, http.StatusOK, node)
}

// Update handles updating a node
func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPatch {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	// Extract ID from path
	id, err := nodeIDFromRequest(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.node_id_invalid")
		return
	}

	// Get existing node
	node, err := h.service.GetByID(r.Context(), id)
	if err != nil {
		writeNodeServiceError(w, err, http.StatusNotFound)
		return
	}

	// Decode update
	var updates map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}

	// Apply updates
	if hostname, ok := updates["hostname"].(string); ok {
		node.Hostname = hostname
	}
	if labels, ok := updates["labels"].(map[string]interface{}); ok {
		node.Labels = make(map[string]string)
		for k, v := range labels {
			if str, ok := v.(string); ok {
				node.Labels[k] = str
			}
		}
	}

	if err := h.service.Update(r.Context(), node); err != nil {
		writeNodeServiceError(w, err, http.StatusInternalServerError)
		return
	}

	apiresponse.Write(w, http.StatusOK, node)
}

// Delete handles deleting a node
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	// Extract ID from path
	id, err := nodeIDFromRequest(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.node_id_invalid")
		return
	}

	if err := h.service.Delete(r.Context(), id); err != nil {
		writeNodeServiceError(w, err, http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Heartbeat handles node heartbeat
func (h *Handler) Heartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	// Extract ID from path
	id, err := nodeIDFromRequest(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.node_id_invalid")
		return
	}

	if err := h.service.UpdateHeartbeat(r.Context(), id); err != nil {
		writeNodeServiceError(w, err, http.StatusInternalServerError)
		return
	}

	apiresponse.Success(w, map[string]string{"status": "ok"})
}

// Drain handles draining a node
func (h *Handler) Drain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	// Extract ID from path
	id, err := nodeIDFromRequest(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.node_id_invalid")
		return
	}

	if err := h.service.Drain(r.Context(), id); err != nil {
		writeNodeServiceError(w, err, http.StatusInternalServerError)
		return
	}

	apiresponse.Success(w, map[string]string{"status": "draining"})
}

// GenerateToken handles generating a new node join token
func (h *Handler) GenerateToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	if r.URL.Query().Has("expiry") {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "node token lifetime is fixed at 15 minutes")
		return
	}
	var request struct {
		Label string `json:"label"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&request)
	if err != nil && err != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}
	if err == nil && decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}
	request.Label = strings.TrimSpace(request.Label)
	if length := len([]rune(request.Label)); length > 80 {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "label must contain 1-80 characters")
		return
	}
	token, err := h.service.GenerateTokenWithLabel(r.Context(), request.Label)
	if err != nil {
		writeNodeServiceError(w, err, http.StatusInternalServerError)
		return
	}

	apiresponse.Write(w, http.StatusCreated, map[string]interface{}{
		"token":      token.Token,
		"label":      token.Label,
		"expires_at": token.ExpiresAt,
	})
}

// Helper function to extract ID from path
func extractIDFromPath(path, prefix string) (string, error) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	prefixParts := strings.Split(strings.Trim(prefix, "/"), "/")
	if len(prefixParts) == 0 {
		return "", fmt.Errorf("invalid node ID path")
	}
	resource := prefixParts[len(prefixParts)-1]
	for index := 2; index < len(parts)-1; index++ {
		if parts[index] == resource {
			value := parts[index+1]
			if !validNodeIdentityID(value) {
				return "", fmt.Errorf("invalid node ID")
			}
			return value, nil
		}
	}
	return "", fmt.Errorf("invalid node ID path")
}

func nodeIDFromRequest(r *http.Request) (string, error) {
	if value := r.PathValue("node_id"); value != "" {
		if !validNodeIdentityID(value) {
			return "", fmt.Errorf("invalid node ID")
		}
		return value, nil
	}
	return extractIDFromPath(r.URL.Path, "/api/v1/nodes/")
}
