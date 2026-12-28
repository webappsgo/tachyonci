package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"time"

	nodes "github.com/webappsgo/tachyonci/src/node"
)

const clusterPrimaryState = "cluster.primary"

type clusterPrimaryStore interface {
	GetClusterState(context.Context, string) (string, bool, error)
	CompareAndSetClusterState(context.Context, string, string, string) (bool, error)
}

type clusterPrimaryRecord struct {
	NodeID string `json:"node_id"`
	Epoch  uint64 `json:"epoch"`
}

func (s *Server) initializeClusterState(ctx context.Context) error {
	if s == nil || s.db == nil || !isRemoteDatabaseDialect(s.db.Dialect()) {
		return nil
	}
	if _, found, err := s.db.GetClusterState(ctx, "cluster.id"); err != nil {
		return fmt.Errorf("check cluster initialization: %w", err)
	} else if found {
		return nil
	}
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		return fmt.Errorf("initialize cluster node identity: %w", err)
	}
	clusterIDBytes := make([]byte, 6)
	if _, err := rand.Read(clusterIDBytes); err != nil {
		return fmt.Errorf("generate cluster ID: %w", err)
	}
	clusterName := s.config.Server.ApplicationName
	if clusterName == "" {
		clusterName = "tachyonci"
	}
	apiKeyHash := ""
	if apiKey := os.Getenv("CLUSTER_API_KEY"); apiKey != "" {
		if !validClusterAPIKey(apiKey) {
			return fmt.Errorf("CLUSTER_API_KEY does not meet the cluster API key format requirements")
		}
		digest := sha256.Sum256([]byte(apiKey))
		apiKeyHash = hex.EncodeToString(digest[:])
	}
	_, err = s.db.InitializeClusterState(ctx, "cluster_"+hex.EncodeToString(clusterIDBytes), clusterName+" cluster", identity.ID, apiKeyHash)
	if err != nil {
		return err
	}
	return nil
}

// IsClusterPrimary returns whether this node holds the current primary epoch.
// If the recorded primary is unhealthy, the lowest-ID healthy node attempts
// the documented compare-and-set transition.
func (s *Server) IsClusterPrimary(ctx context.Context) (bool, error) {
	if s == nil || s.db == nil || !isRemoteDatabaseDialect(s.db.Dialect()) {
		return false, nil
	}
	registered, err := nodes.NewRepository(s.db).List(ctx)
	if err != nil {
		return false, fmt.Errorf("list cluster nodes for primary election: %w", err)
	}
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		return false, fmt.Errorf("read local cluster identity: %w", err)
	}
	return electClusterPrimary(ctx, s.db, registered, identity.ID, time.Now().UTC())
}

func electClusterPrimary(ctx context.Context, store clusterPrimaryStore, registered []*nodes.Node, localNodeID string, now time.Time) (bool, error) {
	state, found, err := store.GetClusterState(ctx, clusterPrimaryState)
	if err != nil {
		return false, fmt.Errorf("read recorded cluster primary: %w", err)
	}
	if !found {
		return false, nil
	}
	var primary clusterPrimaryRecord
	if err := json.Unmarshal([]byte(state), &primary); err != nil || primary.NodeID == "" || primary.Epoch == 0 {
		return false, fmt.Errorf("recorded cluster primary is invalid")
	}
	healthy := make([]*nodes.Node, 0, len(registered))
	primaryHealthy := false
	for _, candidate := range registered {
		if candidate.Status != "healthy" || candidate.LastHeartbeat.IsZero() || !candidate.LastHeartbeat.After(now.Add(-90*time.Second)) {
			continue
		}
		healthy = append(healthy, candidate)
		if candidate.ID == primary.NodeID {
			primaryHealthy = true
		}
	}
	if primaryHealthy {
		return primary.NodeID == localNodeID, nil
	}
	if len(healthy) == 0 {
		return false, nil
	}
	sort.Slice(healthy, func(i, j int) bool { return healthy[i].ID < healthy[j].ID })
	primary.NodeID = healthy[0].ID
	primary.Epoch++
	encoded, err := json.Marshal(primary)
	if err != nil {
		return false, err
	}
	changed, err := store.CompareAndSetClusterState(ctx, clusterPrimaryState, state, string(encoded))
	if err != nil {
		return false, fmt.Errorf("elect cluster primary: %w", err)
	}
	return changed && primary.NodeID == localNodeID, nil
}

// ScheduledClusterPrune removes expired nodes only on the elected primary.
func (s *Server) ScheduledClusterPrune(ctx context.Context) error {
	if s == nil || s.db == nil || !isRemoteDatabaseDialect(s.db.Dialect()) {
		return nil
	}
	threshold := s.config.Cluster.PruneAfter
	if threshold <= 0 {
		return nil
	}
	isPrimary, err := s.IsClusterPrimary(ctx)
	if err != nil {
		return err
	}
	if !isPrimary {
		return nil
	}
	now := time.Now().UTC()
	repository := nodes.NewRepository(s.db)
	registered, err := repository.List(ctx)
	if err != nil {
		return fmt.Errorf("list cluster nodes for pruning: %w", err)
	}
	secretVersions, err := currentClusterSecretVersions(ctx, s.db)
	if err != nil {
		return fmt.Errorf("read current cluster secret versions: %w", err)
	}
	s.logClusterSecretVersionDrift(registered, secretVersions, now)
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		return fmt.Errorf("read local cluster identity: %w", err)
	}
	cutoff := now.Add(-threshold)
	for _, candidate := range registered {
		if candidate.ID == identity.ID || !candidate.LastHeartbeat.IsZero() && !candidate.LastHeartbeat.Before(cutoff) {
			continue
		}
		reported := map[string]int64{
			"installation_secret": int64(candidate.InstallationSecretVersion),
			"cookie_signing_key":  int64(candidate.CookieSigningKeyVersion),
			"csrf_token_secret":   int64(candidate.CSRFTokenSecretVersion),
		}
		removed, err := s.db.PruneClusterNode(ctx, candidate.ID, reported, cutoff)
		if err != nil {
			return fmt.Errorf("prune stale cluster node %q: %w", candidate.ID, err)
		}
		if !removed {
			continue
		}
		if s.auditService != nil {
			lastHeartbeat := "never"
			if !candidate.LastHeartbeat.IsZero() {
				lastHeartbeat = candidate.LastHeartbeat.UTC().Format(time.RFC3339Nano)
			}
			detail := fmt.Sprintf("node_id=%s last_heartbeat=%s prune_after=%s", candidate.ID, lastHeartbeat, threshold)
			if err := s.auditService.LogAction(ctx, 0, "system", "cluster.node_pruned", "cluster_node", 0, detail, true, nil); err != nil {
				return fmt.Errorf("audit pruned cluster node %q: %w", candidate.ID, err)
			}
		}
	}
	return nil
}

func (s *Server) logClusterSecretVersionDrift(registered []*nodes.Node, current map[string]int, now time.Time) {
	observed := make(map[string]string)
	for _, clusterNode := range registered {
		if clusterNode == nil || clusterNode.Status != "healthy" || clusterNode.LastHeartbeat.IsZero() || !clusterNode.LastHeartbeat.After(now.Add(-90*time.Second)) {
			continue
		}
		for name, version := range current {
			var reported int
			switch name {
			case "installation_secret":
				reported = clusterNode.InstallationSecretVersion
			case "cookie_signing_key":
				reported = clusterNode.CookieSigningKeyVersion
			case "csrf_token_secret":
				reported = clusterNode.CSRFTokenSecretVersion
			default:
				continue
			}
			if reported >= version {
				continue
			}
			key := clusterNode.ID + "\x00" + name
			state := fmt.Sprintf("%d/%d", reported, version)
			observed[key] = state
			s.clusterSecretDriftsMu.Lock()
			if s.clusterSecretDrifts == nil {
				s.clusterSecretDrifts = make(map[string]string)
			}
			previous := s.clusterSecretDrifts[key]
			s.clusterSecretDrifts[key] = state
			s.clusterSecretDriftsMu.Unlock()
			if previous != state {
				slog.Warn("cluster.secret_version_drift", "node_id", clusterNode.ID, "secret", name, "reported_version", reported, "current_version", version, "version_delta", version-reported)
			}
		}
	}
	s.clusterSecretDriftsMu.Lock()
	for key := range s.clusterSecretDrifts {
		if _, found := observed[key]; !found {
			delete(s.clusterSecretDrifts, key)
		}
	}
	s.clusterSecretDriftsMu.Unlock()
}
