package node

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

// Service handles node business logic
type Service struct {
	repo              *Repository
	nodes             map[string]*Node
	mu                sync.RWMutex
	tokenGenerationMu sync.Mutex
	tokenDeliveryMu   sync.Mutex
	tokenDeliveries   map[string]tokenDelivery
	healthCheckStop   chan struct{}
}

type tokenDelivery struct {
	value     string
	expiresAt time.Time
}

// NewService creates a new node service
func NewService(db *database.Database) *Service {
	return &Service{
		repo:            NewRepository(db),
		nodes:           make(map[string]*Node),
		tokenDeliveries: make(map[string]tokenDelivery),
		healthCheckStop: make(chan struct{}),
	}
}

func (s *Service) Register(ctx context.Context, reg *NodeRegistration) (*Node, error) {
	return nil, fmt.Errorf("node enrollment must use the cluster bootstrap workflow")
}

// GetByID retrieves a node by ID
func (s *Service) GetByID(ctx context.Context, id string) (*Node, error) {
	node, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	// Update cache
	s.mu.Lock()
	s.nodes[id] = node
	s.mu.Unlock()

	return node, nil
}

// List retrieves all nodes
func (s *Service) List(ctx context.Context) ([]*Node, error) {
	return s.repo.List(ctx)
}

// ListOnline retrieves all online nodes
func (s *Service) ListOnline(ctx context.Context) ([]*Node, error) {
	return s.repo.ListByStatus(ctx, "healthy")
}

// Update updates a node
func (s *Service) Update(ctx context.Context, node *Node) error {
	if err := s.repo.Update(ctx, node); err != nil {
		return err
	}

	// Update cache
	s.mu.Lock()
	s.nodes[node.ID] = node
	s.mu.Unlock()

	return nil
}

// UpdateHeartbeat updates the last heartbeat for a node
func (s *Service) UpdateHeartbeat(ctx context.Context, id string) error {
	if err := s.repo.UpdateHeartbeat(ctx, id); err != nil {
		return err
	}

	// Update cache
	s.mu.Lock()
	if node, ok := s.nodes[id]; ok {
		node.LastHeartbeat = time.Now()
		node.Status = "healthy"
	}
	s.mu.Unlock()

	return nil
}

// Drain records operator state without changing heartbeat health.
func (s *Service) Drain(ctx context.Context, id string) error {
	if err := s.repo.Drain(ctx, id); err != nil {
		return err
	}

	s.mu.Lock()
	if node, ok := s.nodes[id]; ok {
		node.Draining = true
	}
	s.mu.Unlock()

	return nil
}

// Delete deletes a node
func (s *Service) Delete(ctx context.Context, id string) error {
	if err := s.repo.Delete(ctx, id); err != nil {
		return err
	}

	// Remove from cache
	s.mu.Lock()
	delete(s.nodes, id)
	s.mu.Unlock()

	return nil
}

// RemoveSelf atomically deletes a leaving node and revokes its application
// secret versions before removing it from the in-memory node cache.
func (s *Service) RemoveSelf(ctx context.Context, id string, reported map[string]int64) error {
	if !s.repo.remoteDatabase() {
		return ErrSharedRemoteDatabaseRequired
	}
	if err := s.repo.db.RemoveClusterNodeWithRevocations(ctx, id, reported); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.nodes, id)
	s.mu.Unlock()
	return nil
}

// GenerateTokenForNode creates a hostname-bound, one-use token in the shared database.
func (s *Service) GenerateTokenForNode(ctx context.Context, hostname, label, createdBy, createdOn string) (*NodeToken, error) {
	if !s.repo.remoteDatabase() {
		return nil, fmt.Errorf("cluster join tokens require a shared remote database")
	}
	hostname, err := normalizeJoinHostname(hostname)
	if err != nil {
		return nil, err
	}
	label = strings.TrimSpace(label)
	if len([]rune(label)) > 80 {
		return nil, fmt.Errorf("node token label must be at most 80 characters")
	}
	if strings.TrimSpace(createdBy) == "" || !validNodeIdentityID(createdOn) {
		return nil, fmt.Errorf("node token creator and creating node are required")
	}
	s.tokenGenerationMu.Lock()
	defer s.tokenGenerationMu.Unlock()

	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	secret := make([]byte, 0, 32)
	random := make([]byte, 64)
	for len(secret) < 32 {
		if _, err := rand.Read(random); err != nil {
			return nil, fmt.Errorf("generate node token: %w", err)
		}
		for _, value := range random {
			if value >= 248 {
				continue
			}
			secret = append(secret, alphabet[int(value)%len(alphabet)])
			if len(secret) == 32 {
				break
			}
		}
	}
	now := time.Now().UTC()
	id, err := newUUID()
	if err != nil {
		return nil, fmt.Errorf("generate node token ID: %w", err)
	}
	token := &NodeToken{
		ID:        id,
		Token:     "node_" + string(secret),
		Hostname:  hostname,
		Label:     label,
		CreatedBy: strings.TrimSpace(createdBy),
		CreatedOn: createdOn,
		CreatedAt: now,
		ExpiresAt: now.Add(15 * time.Minute),
	}
	if err := s.repo.CreateToken(ctx, token); err != nil {
		return nil, err
	}
	return token, nil
}

func (s *Service) GenerateToken(ctx context.Context, expiryMinutes int) (*NodeToken, error) {
	return nil, fmt.Errorf("node token generation requires hostname, creator, and creating node identity")
}

func (s *Service) GenerateTokenWithLabel(ctx context.Context, label string) (*NodeToken, error) {
	return nil, fmt.Errorf("node token generation requires hostname, creator, and creating node identity")
}

func newUUID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}

func normalizeJoinHostname(hostname string) (string, error) {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if hostname == "" || len(hostname) > 253 || strings.HasSuffix(hostname, ".") {
		return "", fmt.Errorf("invalid RFC 1123 node hostname")
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid RFC 1123 node hostname")
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", fmt.Errorf("invalid RFC 1123 node hostname")
			}
		}
	}
	return hostname, nil
}

func validNodeIdentityID(value string) bool {
	if len(value) < 1 || len(value) > 63 || !isLowerAlphaNumeric(value[0]) || !isLowerAlphaNumeric(value[len(value)-1]) {
		return false
	}
	for _, char := range value {
		if !isLowerAlphaNumeric(byte(char)) && char != '-' {
			return false
		}
	}
	return true
}

func isLowerAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

// ConsumeJoinToken validates and consumes a token for its bound host atomically.
func (s *Service) ConsumeJoinToken(ctx context.Context, token, hostname string) (*NodeToken, error) {
	if !s.repo.remoteDatabase() || !validJoinTokenFormat(token) {
		return nil, ErrInvalidJoinToken
	}
	hostname, err := normalizeJoinHostname(hostname)
	if err != nil {
		return nil, ErrInvalidJoinToken
	}
	return s.repo.ConsumeJoinToken(ctx, token, hostname)
}

// CompleteJoin registers the joining node and associates it with its token atomically.
func (s *Service) CompleteJoin(ctx context.Context, tokenID string, node *Node) error {
	if !s.repo.remoteDatabase() {
		return fmt.Errorf("cluster nodes require a shared remote database")
	}
	if node == nil || !validNodeIdentityID(node.ID) || strings.TrimSpace(node.DisplayName) == "" || node.PublicURL == "" {
		return fmt.Errorf("node identity is incomplete")
	}
	hostname, err := normalizeJoinHostname(node.Hostname)
	if err != nil {
		return fmt.Errorf("invalid node hostname")
	}
	node.Hostname = hostname
	if err := s.repo.CompleteJoin(ctx, tokenID, node); err != nil {
		return err
	}
	s.mu.Lock()
	s.nodes[node.ID] = node
	s.mu.Unlock()
	return nil
}

var ErrInvalidJoinToken = fmt.Errorf("invalid or unavailable node join token")

// CreateTokenDelivery stores a short-lived server-side view and returns an
// opaque handle for the one-use browser cookie.
func (s *Service) CreateTokenDelivery(token string) (string, error) {
	if !s.repo.remoteDatabase() || !validJoinTokenFormat(token) {
		return "", fmt.Errorf("invalid node join token")
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("create one-time token view: %w", err)
	}
	handle := base64.RawURLEncoding.EncodeToString(random[:])
	now := time.Now()
	s.tokenDeliveryMu.Lock()
	defer s.tokenDeliveryMu.Unlock()
	for key, delivery := range s.tokenDeliveries {
		if !now.Before(delivery.expiresAt) {
			delete(s.tokenDeliveries, key)
		}
	}
	if len(s.tokenDeliveries) >= 1000 {
		return "", fmt.Errorf("one-time token view capacity reached")
	}
	s.tokenDeliveries[handle] = tokenDelivery{value: token, expiresAt: now.Add(time.Minute)}
	return handle, nil
}

// ConsumeTokenDelivery returns a token at most once and only during its short
// view window.
func (s *Service) ConsumeTokenDelivery(handle string) (string, bool) {
	s.tokenDeliveryMu.Lock()
	defer s.tokenDeliveryMu.Unlock()
	delivery, ok := s.tokenDeliveries[handle]
	delete(s.tokenDeliveries, handle)
	if !ok || !time.Now().Before(delivery.expiresAt) {
		return "", false
	}
	return delivery.value, true
}

// ValidateToken validates a node join token
func (s *Service) ValidateToken(ctx context.Context, tokenStr string, hostname ...string) error {
	if !s.repo.remoteDatabase() || !validJoinTokenFormat(tokenStr) {
		return ErrInvalidJoinToken
	}
	targetHostname := ""
	if len(hostname) > 0 {
		var err error
		targetHostname, err = normalizeJoinHostname(hostname[0])
		if err != nil {
			return ErrInvalidJoinToken
		}
	}
	token, err := s.repo.GetToken(ctx, tokenStr, targetHostname)
	if err != nil {
		return ErrInvalidJoinToken
	}

	now := time.Now().UTC()
	if now.After(token.ExpiresAt) || token.LockoutUntil != nil && now.Before(*token.LockoutUntil) {
		return ErrInvalidJoinToken
	}

	if token.UsedAt != nil {
		return ErrInvalidJoinToken
	}

	return nil
}

func validJoinTokenFormat(value string) bool {
	if len(value) != len("node_")+32 || !strings.HasPrefix(value, "node_") {
		return false
	}
	for _, char := range value[len("node_"):] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", char) {
			return false
		}
	}
	return true
}

// SelectNodeForBuild selects the best node for a build based on requirements
func (s *Service) SelectNodeForBuild(ctx context.Context, requirements map[string]interface{}) (*Node, error) {
	nodes, err := s.ListOnline(ctx)
	if err != nil {
		return nil, err
	}

	if len(nodes) == 0 {
		return nil, fmt.Errorf("no online nodes available")
	}

	// Filter by architecture if specified
	arch, _ := requirements["architecture"].(string)
	if arch != "" {
		var filtered []*Node
		for _, node := range nodes {
			if node.Architecture == arch {
				filtered = append(filtered, node)
			}
		}
		nodes = filtered
	}

	// Filter by OS if specified
	osReq, _ := requirements["os"].(string)
	if osReq != "" {
		var filtered []*Node
		for _, node := range nodes {
			if node.OS == osReq {
				filtered = append(filtered, node)
			}
		}
		nodes = filtered
	}

	// Filter by labels if specified
	labels, _ := requirements["labels"].(map[string]string)
	if len(labels) > 0 {
		var filtered []*Node
		for _, node := range nodes {
			matches := true
			for key, value := range labels {
				if node.Labels[key] != value {
					matches = false
					break
				}
			}
			if matches {
				filtered = append(filtered, node)
			}
		}
		nodes = filtered
	}

	if len(nodes) == 0 {
		return nil, fmt.Errorf("no nodes match requirements")
	}

	available := buildEligibleNodes(nodes)

	if len(available) == 0 {
		return nil, fmt.Errorf("no available nodes")
	}

	// Select node with least load
	var selected *Node
	minLoad := float64(1000000)

	for _, node := range available {
		capacity := node.Capacity
		currentBuilds, _ := capacity["current_builds"].(float64)
		maxConcurrent, _ := capacity["max_concurrent"].(float64)

		if maxConcurrent == 0 {
			maxConcurrent = 5 // Default
		}

		load := currentBuilds / maxConcurrent
		if load < minLoad {
			minLoad = load
			selected = node
		}
	}

	return selected, nil
}

func buildEligibleNodes(nodes []*Node) []*Node {
	available := make([]*Node, 0, len(nodes))
	for _, node := range nodes {
		if node != nil && !node.Draining {
			available = append(available, node)
		}
	}
	return available
}

// StartHealthCheck starts the health check goroutine
func (s *Service) StartHealthCheck(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.checkNodeHealth(ctx)
		case <-s.healthCheckStop:
			return
		case <-ctx.Done():
			return
		}
	}
}

// checkNodeHealth checks the health of all nodes
func (s *Service) checkNodeHealth(ctx context.Context) {
	nodes, err := s.List(ctx)
	if err != nil {
		log.Printf("Failed to list nodes for health check: %v", err)
		return
	}

	now := time.Now().UTC()

	for _, node := range nodes {
		status := heartbeatStatus(node.LastHeartbeat, now)
		if status == "healthy" && node.Status == "degraded" {
			continue
		}
		if status == node.Status {
			continue
		}
		if err := s.repo.UpdateStatus(ctx, node.ID, status); err != nil {
			log.Printf("Failed to mark node %s %s: %v", node.Hostname, status, err)
			continue
		}
		age := now.Sub(node.LastHeartbeat)
		if status == "degraded" || status == "offline" {
			log.Printf("Node %s is %s (no heartbeat for %v)", node.Hostname, status, age)
		}
		s.mu.Lock()
		if cached, ok := s.nodes[node.ID]; ok {
			cached.Status = status
		}
		s.mu.Unlock()
	}
}

func heartbeatStatus(lastHeartbeat, now time.Time) string {
	age := now.Sub(lastHeartbeat)
	if age >= 5*time.Minute {
		return "offline"
	}
	if age > 90*time.Second {
		return "degraded"
	}
	return "healthy"
}

// StopHealthCheck stops the health check goroutine
func (s *Service) StopHealthCheck() {
	close(s.healthCheckStop)
}
