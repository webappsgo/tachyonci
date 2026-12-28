package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	nodes "github.com/webappsgo/tachyonci/src/node"
	"github.com/webappsgo/tachyonci/src/paths"
)

var clusterNodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var clusterDNSLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

const nodeJoinTokenDeliveryCookie = "tachyonci_node_join_token_delivery"
const clusterAPIKeyState = database.ClusterAPIKeyStateKey

type clusterStateStore interface {
	GetClusterState(context.Context, string) (string, bool, error)
	SetClusterState(context.Context, string, string) error
	DeleteClusterState(context.Context, string) error
	Dialect() string
}

func (s *Server) clusterStateBackend() clusterStateStore {
	if s.clusterStateStore != nil {
		return s.clusterStateStore
	}
	return s.db
}

type clusterAPIKeyAuditReasonKey struct{}

type clusterNodeSettings struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	PublicURL   string `json:"public_url"`
}

func (s *Server) registerClusterNodeRoutes(api string) {
	base := api + "/server/" + s.config.Server.AdminPath + "/nodes"
	adminRoute := func(handler http.HandlerFunc) http.Handler {
		return s.adminMiddleware.RequireAdmin(handler)
	}
	registerAdminRoute := func(method, path, summary string, handler http.HandlerFunc) {
		protected := adminRoute(handler)
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(method, path), Summary: summary,
			Auth: "operator", Handler: http.HandlerFunc(protected.ServeHTTP),
		})
	}
	registerAdminRoute(http.MethodGet, base, "List registered cluster nodes", s.handleClusterNodeListAPI)
	registerAdminRoute(http.MethodPost, base+"/tokens", "Generate a one-time cluster join token", s.handleClusterNodeTokenAPI)
	registerAdminRoute(http.MethodPost, base+"/leave", "Remove this node from the cluster", s.handleClusterNodeLeaveAPI)
	joinPath := base + "/join"
	s.addRegisteredRoute(Route{
		Method: http.MethodPost, Kind: string(RouteClassAPI), Path: joinPath,
		OperationID: routeOperationID(http.MethodPost, joinPath),
		Summary:     "Join a cluster with a one-time enrollment token", Auth: "token",
		Handler: http.HandlerFunc(s.handleClusterNodeJoinAPI),
	})
	registerAdminRoute(http.MethodGet, base+"/{node_id}", "Read cluster node details", s.handleClusterNodeDetailAPI)
	registerAdminRoute(http.MethodGet, base+"/settings", "Read this node's identity settings", s.handleClusterNodeSettingsAPI)
	registerAdminRoute(http.MethodPatch, base+"/settings", "Update this node's identity settings", s.handleClusterNodeSettingsAPI)
	registerAdminRoute(http.MethodPut, base+"/api-key", "Set the cluster API key", s.handleClusterAPIKeyAPI)
	registerAdminRoute(http.MethodDelete, base+"/api-key", "Remove the cluster API key", s.handleClusterAPIKeyAPI)
	identityPath := api + "/server/cluster/identity"
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassAPI), Path: identityPath,
		OperationID: routeOperationID(http.MethodGet, identityPath),
		Summary:     "Read this node's identity for automated cluster joining", Auth: "operator",
		Handler: s.handleClusterIdentityAPI,
	})
}

const clusterNodeHeartbeatStaleAfter = 90 * time.Second

func clusterNodeAPISummary(n *nodes.Node) map[string]any {
	var lastHeartbeat any
	if !n.LastHeartbeat.IsZero() {
		lastHeartbeat = n.LastHeartbeat
	}
	return map[string]any{
		"id": n.ID, "display_name": n.DisplayName, "public_url": n.PublicURL,
		"hostname": n.Hostname, "version": n.Version, "commit_hash": n.CommitHash,
		"status": n.Status, "last_heartbeat": lastHeartbeat,
		"joined_at": n.JoinedAt, "uptime_seconds": n.UptimeSeconds,
	}
}

func clusterNodeMetric(info map[string]interface{}, key string) (any, bool) {
	value, ok := info[key]
	if !ok || value == nil {
		return nil, false
	}
	switch value.(type) {
	case float64, float32, int, int32, int64, uint, uint32, uint64:
		return value, true
	default:
		return nil, false
	}
}

func clusterNodeSection(info map[string]interface{}, now, heartbeat time.Time) (map[string]any, map[string]any, map[string]any) {
	stale := heartbeat.IsZero() || now.Sub(heartbeat) > clusterNodeHeartbeatStaleAfter
	system := make(map[string]any, 6)
	systemDegraded := stale
	for _, key := range []string{"cpu_percent", "memory_used_bytes", "memory_total_bytes", "disk_used_bytes", "disk_total_bytes"} {
		value, ok := clusterNodeMetric(info, key)
		if stale || !ok {
			value = nil
			systemDegraded = true
		}
		system[key] = value
	}
	if systemDegraded {
		system["status"] = "degraded"
	} else {
		system["status"] = "healthy"
	}

	database := map[string]any{"status": "degraded", "latency_ms": nil}
	if !stale {
		if raw, ok := info["database"].(map[string]interface{}); ok {
			status, _ := raw["status"].(string)
			latency, hasLatency := clusterNodeMetric(raw, "latency_ms")
			if status == "unavailable" {
				database["status"] = "unavailable"
			} else if status == "healthy" && hasLatency {
				database["status"], database["latency_ms"] = "healthy", latency
			} else if status == "degraded" {
				database["status"] = "degraded"
				if hasLatency {
					database["latency_ms"] = latency
				}
			}
		}
	}

	tor := map[string]any{"status": "unavailable", "onion_address": nil}
	if !stale {
		if raw, ok := info["tor"].(map[string]interface{}); ok {
			status, _ := raw["status"].(string)
			switch status {
			case "disabled":
				tor["status"] = "disabled"
			case "enabled":
				address, _ := raw["onion_address"].(string)
				if strings.HasSuffix(strings.ToLower(address), ".onion") {
					tor["status"], tor["onion_address"] = "enabled", address
				} else {
					tor["status"] = "unavailable"
				}
			case "unavailable":
				tor["status"] = "unavailable"
			}
		}
	}
	return system, database, tor
}

func (s *Server) handleClusterNodeListAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	items, err := s.nodeHandler.ListNodes(r.Context())
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, nodes.ErrSharedRemoteDatabaseRequired) {
			status = http.StatusConflict
		}
		apiresponse.ErrorForStatus(w, status, err.Error())
		return
	}
	result := make([]map[string]any, 0, len(items))
	for _, item := range items {
		result = append(result, clusterNodeAPISummary(item))
	}
	apiresponse.Write(w, http.StatusOK, map[string]any{"nodes": result})
}

func (s *Server) handleClusterNodeDetailAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	id, err := nodes.NodeIDFromRequest(r)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.node_id_invalid")
		return
	}
	item, err := s.nodeHandler.GetNodeByID(r.Context(), id)
	if err != nil {
		status := http.StatusNotFound
		if errors.Is(err, nodes.ErrSharedRemoteDatabaseRequired) {
			status = http.StatusConflict
		}
		apiresponse.ErrorForStatus(w, status, err.Error())
		return
	}
	result := clusterNodeAPISummary(item)
	system, database, tor := clusterNodeSection(item.SystemInfo, time.Now(), item.LastHeartbeat)
	result["system"], result["database"], result["tor"] = system, database, tor
	apiresponse.Write(w, http.StatusOK, result)
}

func (s *Server) handleClusterNodeTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	var request struct {
		Hostname string `json:"hostname"`
		Label    string `json:"label"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}
	hostname, valid := normalizeClusterJoinHostname(request.Hostname)
	if !valid {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "admin.nodes.error_join_hostname")
		return
	}
	label := strings.TrimSpace(request.Label)
	if len([]rune(label)) > 80 {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "admin.nodes.error_join_label")
		return
	}
	if !s.clusterJoinReady(r.Context()) {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusConflict, "cluster_not_ready", "admin.nodes.cluster_not_ready")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil || s.nodeService == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.api_unauthorized")
		return
	}
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_save")
		return
	}
	token, err := s.nodeService.GenerateTokenForNode(r.Context(), hostname, label, strconv.Itoa(account.ID), identity.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_save")
		return
	}
	if s.auditService != nil {
		_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "cluster.join_token_created", "cluster", 0, "hostname="+hostname+" label="+label, true, nil)
	}
	apiresponse.Write(w, http.StatusCreated, map[string]any{
		"token": token.Token, "hostname": token.Hostname, "label": token.Label, "expires_at": token.ExpiresAt,
	})
}

type clusterJoinRequest struct {
	Token    string `json:"token"`
	Version  string `json:"version"`
	Hostname string `json:"hostname"`
}

func (s *Server) handleClusterNodeJoinAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if !s.requestCookieSecure(r) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusForbidden, "errors.forbidden")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request clusterJoinRequest
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}
	if strings.TrimSpace(request.Version) != config.Version() {
		apiresponse.ErrorForStatus(w, http.StatusConflict, "server version mismatch")
		return
	}
	hostname, valid := normalizeClusterJoinHostname(request.Hostname)
	if !valid || s.nodeService == nil || s.db == nil || !s.config.Cluster.Enabled {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.api_unauthorized")
		return
	}
	if err := s.ensureHostnameAvailable(r.Context(), hostname); err != nil {
		if errors.Is(err, errClusterHostnameRegistered) {
			apiresponse.ErrorForStatus(w, http.StatusConflict, i18n.T(requestPageLanguage(r), "admin.nodes.error_join_hostname"))
		} else {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_save")
		}
		return
	}
	token, err := s.nodeService.ConsumeJoinToken(r.Context(), request.Token, hostname)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.api_unauthorized")
		return
	}
	clusterID, found, err := s.db.GetClusterState(r.Context(), "cluster.id")
	if err != nil || !found || strings.TrimSpace(clusterID) == "" {
		apiresponse.ErrorForStatus(w, http.StatusConflict, "cluster identity is unavailable")
		return
	}
	_, err = s.currentClusterNodeSettings()
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not read node identity")
		return
	}
	cipher, err := nodes.NewBootstrapCipher(request.Token, clusterID, hostname)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not prepare cluster bootstrap")
		return
	}
	secretValues, err := s.db.ListAppSecretValues(r.Context())
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not read shared application secrets")
		return
	}
	configSecrets, err := config.ClusterJoinSecretValues()
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not read shared configuration secrets")
		return
	}
	for _, connectionKey := range []string{"security.encryption_key", "db.password", "db.token", "db.url", "cache.password", "cache.url"} {
		delete(configSecrets, connectionKey)
	}
	secretBundle := map[string]any{"app_secrets": secretValues, "config": configSecrets}
	secretsJSON, err := json.Marshal(secretBundle)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not encode cluster secrets")
		return
	}
	encryptedSecrets, err := cipher.Encrypt("secrets.encrypted", secretsJSON)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not encrypt cluster secrets")
		return
	}
	tlsFiles := make(map[string]string)
	for _, name := range []string{s.config.Database.SSLCa, s.config.Database.SSLCert, s.config.Database.SSLKey, s.config.Cache.TLSCA, s.config.Cache.TLSCert, s.config.Cache.TLSKey} {
		if strings.TrimSpace(name) == "" {
			continue
		}
		contents, err := readClusterTLSFile(name)
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not read connection TLS files")
			return
		}
		tlsFiles[filepath.Base(name)] = string(contents)
	}
	tlsJSON, err := json.Marshal(tlsFiles)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not encode connection TLS files")
		return
	}
	encryptedTLS, err := cipher.Encrypt("tls_files.encrypted", tlsJSON)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not encrypt connection TLS files")
		return
	}
	encrypt := func(field, value string) (string, bool) {
		encoded, encryptErr := cipher.Encrypt(field, []byte(value))
		return encoded, encryptErr == nil
	}
	databaseConfig := s.config.Database
	cacheConfig := s.config.Cache
	databasePort, _ := strconv.Atoi(databaseConfig.Port)
	databaseData := map[string]any{
		"driver": firstNonEmpty(databaseConfig.Driver, databaseConfig.Type), "host": databaseConfig.Host,
		"port": databasePort, "name": databaseConfig.Name, "username": databaseConfig.Username,
		"sslmode": databaseConfig.SSLMode, "ssl_ca": clusterTLSName(databaseConfig.SSLCa), "ssl_cert": clusterTLSName(databaseConfig.SSLCert), "ssl_key": clusterTLSName(databaseConfig.SSLKey),
	}
	if databaseConfig.URL != "" {
		encoded, ok := encrypt("database.url_encrypted", databaseConfig.URL)
		if !ok {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not encrypt database URL")
			return
		}
		databaseData["url_encrypted"] = encoded
	} else {
		encoded, ok := encrypt("database.password_encrypted", databaseConfig.Password)
		if !ok {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not encrypt database password")
			return
		}
		databaseData["password_encrypted"] = encoded
	}
	cacheData := map[string]any{
		"type": cacheConfig.Type, "host": cacheConfig.Host, "port": cacheConfig.Port, "db": cacheConfig.DB,
		"username": cacheConfig.Username, "tls": cacheConfig.TLS, "tls_skip_verify": cacheConfig.TLSSkipVerify,
		"tls_ca": clusterTLSName(cacheConfig.TLSCA), "tls_cert": clusterTLSName(cacheConfig.TLSCert), "tls_key": clusterTLSName(cacheConfig.TLSKey),
	}
	if cacheConfig.URL != "" {
		encoded, ok := encrypt("cache.url_encrypted", cacheConfig.URL)
		if !ok {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not encrypt cache URL")
			return
		}
		cacheData["url_encrypted"] = encoded
	} else {
		encoded, ok := encrypt("cache.password_encrypted", cacheConfig.Password)
		if !ok {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not encrypt cache password")
			return
		}
		cacheData["password_encrypted"] = encoded
	}
	encodedKey, ok := encrypt("encryption.key_encrypted", s.config.EncryptionKey)
	if !ok {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not encrypt shared encryption key")
		return
	}
	apiresponse.Success(w, map[string]any{
		"cluster":  map[string]string{"id": clusterID, "name": s.config.Server.ApplicationName},
		"database": databaseData, "cache": cacheData,
		"encryption": map[string]string{"key_encrypted": encodedKey},
		"secrets":    map[string]string{"encrypted": encryptedSecrets},
		"tls_files":  map[string]string{"encrypted": encryptedTLS}, "token_id": token.ID,
	})
}

func (s *Server) handleClusterNodeLeaveAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	s.clusterLeaveMu.Lock()
	defer s.clusterLeaveMu.Unlock()
	var request struct {
		Confirm string `json:"confirm"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF || request.Confirm != "LEAVE" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "admin.nodes.error_leave_confirm")
		return
	}
	if s.clusterLeavePending {
		apiresponse.ErrorWithStatus(w, http.StatusConflict, "LEAVE_IN_PROGRESS", "node leave is already in progress")
		return
	}
	if !s.config.Cluster.Enabled || s.nodeService == nil || s.db == nil {
		apiresponse.ErrorWithStatus(w, http.StatusConflict, "NOT_CLUSTERED", "node is not connected to a cluster")
		return
	}
	if s.updateRestartChannel == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "admin.nodes.error_leave_failed")
		return
	}
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_leave_failed")
		return
	}
	exported, err := s.preserveClusterDataLocally(r.Context())
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_leave_failed")
		return
	}
	defer exported.Cleanup()
	assetRollback, assetCleanup, err := installClusterLeaveAssets(paths.DataDir(), exported.SharedAssets)
	if err != nil {
		if rollbackErr := exported.Rollback(); rollbackErr != nil {
			slog.Error("cluster leave local database rollback failed", "error", rollbackErr)
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_leave_failed")
		return
	}
	defer assetCleanup()
	committed := false
	markerWritten := false
	var configRollback func() error
	defer func() {
		if !committed {
			if configRollback != nil {
				if err := configRollback(); err != nil {
					slog.Error("cluster leave config rollback failed", "error", err)
				}
			}
			if err := assetRollback(); err != nil {
				slog.Error("cluster leave asset rollback failed", "error", err)
			}
			if err := exported.Rollback(); err != nil {
				slog.Error("cluster leave local database rollback failed", "error", err)
			}
			if markerWritten {
				if err := clearClusterRemovalMarker(); err != nil {
					slog.Error("cluster leave marker rollback failed", "error", err)
				}
				s.clusterRemoved.Store(clusterRemovalPending())
			}
		}
	}()
	if err := writeClusterRemovalMarker(); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_leave_failed")
		return
	}
	markerWritten = true
	s.clusterRemoved.Store(true)
	configRollback, err = config.ApplyClusterLeaveSQLitePrepared(exported.SharedSettings, exported.StandaloneKey, exported.StandaloneSecrets)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_leave_failed")
		return
	}
	removedNode, err := s.nodeService.GetByID(r.Context(), identity.ID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "admin.nodes.error_leave_failed")
		return
	}
	registeredNodes, err := s.nodeService.List(r.Context())
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_leave_failed")
		return
	}
	if err := handoffClusterPrimary(r.Context(), s.db, registeredNodes, identity.ID, time.Now().UTC()); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "admin.nodes.error_leave_failed")
		return
	}
	if err := s.nodeService.RemoveSelf(r.Context(), identity.ID, map[string]int64{
		"installation_secret": int64(removedNode.InstallationSecretVersion),
		"cookie_signing_key":  int64(removedNode.CookieSigningKeyVersion),
		"csrf_token_secret":   int64(removedNode.CSRFTokenSecretVersion),
	}); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "admin.nodes.error_leave_failed")
		return
	}
	if s.auditService != nil {
		if err := s.auditService.LogAction(r.Context(), 0, "system", "cluster.node_removed", "cluster_node", 0, "node_id="+identity.ID, true, nil); err != nil {
			slog.Error("cluster node removal audit failed", "node_id", identity.ID, "error", err)
		}
	}
	if s.securityKeyManager != nil {
		if err := s.securityKeyManager.Delete(); err != nil {
			slog.Error("removed-node PGP key cleanup failed", "error", err)
		}
	}
	s.installationSecretMu.Lock()
	for index := range s.installationSecret {
		s.installationSecret[index] = 0
	}
	for index := range s.installationSecretPrevious {
		s.installationSecretPrevious[index] = 0
	}
	s.installationSecret = nil
	s.installationSecretPrevious = nil
	s.installationSecretPreviousUntil = time.Time{}
	s.installationSecretMu.Unlock()
	if s.auditService != nil {
		if err := s.auditService.LogAction(r.Context(), 0, "system", "cluster.removed_self_cleanup", "cluster", 0, "local cluster credentials and PGP key material were removed", true, nil); err != nil {
			slog.Error("removed-node cleanup audit failed", "error", err)
		}
	}
	committed = true
	s.clusterLeavePending = true
	select {
	case s.updateRestartChannel <- struct{}{}:
	default:
	}
	apiresponse.Success(w, map[string]any{
		"node_id":  identity.ID,
		"mode":     "standalone",
		"exported": exported.Report.Exported,
		"excluded": exported.Report.Excluded,
	})
}

func (s *Server) ensureHostnameAvailable(ctx context.Context, hostname string) error {
	registered, err := s.nodeService.List(ctx)
	if err != nil {
		return err
	}
	for _, item := range registered {
		if strings.EqualFold(item.Hostname, hostname) {
			return errClusterHostnameRegistered
		}
	}
	return nil
}

var errClusterHostnameRegistered = errors.New("cluster node hostname is already registered")

func readClusterTLSFile(name string) ([]byte, error) {
	if strings.TrimSpace(name) == "" || strings.ContainsRune(name, '\x00') {
		return nil, fmt.Errorf("invalid TLS file path")
	}
	sslRoot, err := filepath.Abs(paths.SSLDir())
	if err != nil {
		return nil, err
	}
	rootInfo, err := os.Lstat(sslRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("connection TLS directory is unsafe or unavailable")
	}
	path := name
	if !filepath.IsAbs(path) {
		path = filepath.Join(sslRoot, path)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(sslRoot, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("TLS file is outside the connection TLS directory")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 1<<20 {
		return nil, fmt.Errorf("unsafe or unavailable TLS file")
	}
	rootReal, err := filepath.EvalSymlinks(sslRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve connection TLS directory: %w", err)
	}
	pathReal, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("resolve connection TLS file: %w", err)
	}
	realRelative, err := filepath.Rel(rootReal, pathReal)
	if err != nil || realRelative == ".." || strings.HasPrefix(realRelative, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("connection TLS file resolves outside its directory")
	}
	return os.ReadFile(path)
}

func clusterTLSName(name string) string {
	if strings.TrimSpace(name) == "" {
		return ""
	}
	return filepath.Base(name)
}

func clusterDatabaseDSN(databaseConfig config.DatabaseConfig) (string, error) {
	driver := strings.ToLower(strings.TrimSpace(firstNonEmpty(databaseConfig.Driver, databaseConfig.Type)))
	host := strings.TrimSpace(databaseConfig.Host)
	if host == "" || strings.TrimSpace(databaseConfig.Name) == "" {
		return "", fmt.Errorf("cluster database host and name are required")
	}
	port := strings.TrimSpace(databaseConfig.Port)
	if port == "" || port == "0" {
		switch driver {
		case "postgres", "postgresql":
			port = "5432"
		case "mysql", "mariadb":
			port = "3306"
		case "mssql", "sqlserver":
			port = "1433"
		default:
			return "", fmt.Errorf("unsupported cluster database driver")
		}
	}
	address := net.JoinHostPort(strings.Trim(host, "[]"), port)
	user := url.UserPassword(databaseConfig.Username, databaseConfig.Password)
	switch driver {
	case "postgres", "postgresql":
		dsn := (&url.URL{Scheme: "postgres", User: user, Host: address, Path: "/" + databaseConfig.Name}).String()
		if mode := strings.TrimSpace(databaseConfig.SSLMode); mode != "" {
			dsn += "?sslmode=" + url.QueryEscape(mode)
		}
		return dsn, nil
	case "mysql", "mariadb":
		scheme := driver
		dsn := (&url.URL{Scheme: scheme, User: user, Host: address, Path: "/" + databaseConfig.Name}).String()
		if databaseConfig.SSLCa == "" && databaseConfig.SSLMode != "" {
			query := url.Values{}
			if databaseConfig.SSLMode == "disable" {
				query.Set("tls", "false")
			} else {
				query.Set("tls", "true")
			}
			dsn += "?" + query.Encode()
		}
		return dsn, nil
	case "mssql", "sqlserver":
		query := url.Values{"database": []string{databaseConfig.Name}}
		if databaseConfig.SSLMode == "disable" {
			query.Set("encrypt", "disable")
		} else {
			query.Set("encrypt", "true")
		}
		return (&url.URL{Scheme: "sqlserver", User: user, Host: address, RawQuery: query.Encode()}).String(), nil
	default:
		return "", fmt.Errorf("unsupported cluster database driver")
	}
}

func normalizeClusterJoinHostname(value string) (string, bool) {
	hostname := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if hostname == "" || len(hostname) > 253 || net.ParseIP(hostname) != nil || strings.ContainsAny(hostname, ":/\\@?#\t\r\n ") {
		return "", false
	}
	for _, label := range strings.Split(hostname, ".") {
		if !clusterDNSLabelPattern.MatchString(label) {
			return "", false
		}
	}
	return hostname, true
}

func (s *Server) clusterJoinReady(ctx context.Context) bool {
	if s == nil || s.db == nil || s.config == nil || s.cacheRuntime == nil || s.cacheRuntime.client == nil {
		return false
	}
	switch s.db.Dialect() {
	case "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
	default:
		return false
	}
	cacheType := strings.ToLower(strings.TrimSpace(s.config.Cache.Type))
	if cacheType != "valkey" && cacheType != "redis" {
		return false
	}
	if !s.cacheRuntime.client.Enabled() {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if s.db.Ping(probeCtx) != nil || s.cacheRuntime.client.Probe(probeCtx) != nil {
		return false
	}
	return true
}

func (s *Server) handleClusterAPIKeyAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	state := s.clusterStateBackend()
	if state == nil {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "cluster state store is unavailable")
		return
	}
	if state.Dialect() == "sqlite" {
		apiresponse.ErrorForStatus(w, http.StatusConflict, "cluster API keys require a shared remote database")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var request struct {
			Key string `json:"key"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
			return
		}
		if !validClusterAPIKey(request.Key) {
			apiresponse.ErrorForStatus(w, http.StatusUnprocessableEntity, "cluster API key must be 64-512 printable ASCII characters without spaces")
			return
		}
		digest := sha256.Sum256([]byte(request.Key))
		if err := state.SetClusterState(r.Context(), clusterAPIKeyState, hex.EncodeToString(digest[:])); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not save cluster API key")
			return
		}
		if account := admin.FromContext(r.Context()); account != nil && s.auditService != nil {
			detail := "cluster API key replaced"
			if reason, ok := r.Context().Value(clusterAPIKeyAuditReasonKey{}).(string); ok && reason != "" {
				detail = "reason=" + reason
			}
			_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "cluster.api_key_set", "cluster", 0, detail, true, nil)
		}
		apiresponse.Success(w, map[string]bool{"configured": true})
	case http.MethodDelete:
		if err := state.DeleteClusterState(r.Context(), clusterAPIKeyState); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not remove cluster API key")
			return
		}
		if account := admin.FromContext(r.Context()); account != nil && s.auditService != nil {
			detail := "cluster API key removed"
			if reason, ok := r.Context().Value(clusterAPIKeyAuditReasonKey{}).(string); ok && reason != "" {
				detail = "reason=" + reason
			}
			_ = s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, "cluster.api_key_removed", "cluster", 0, detail, true, nil)
		}
		apiresponse.Success(w, map[string]bool{"configured": false})
	default:
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func validClusterAPIKey(key string) bool {
	if len(key) < 64 || len(key) > 512 {
		return false
	}
	for _, character := range key {
		if character < '!' || character > '~' {
			return false
		}
	}
	return true
}

func (s *Server) handleClusterIdentityAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	state := s.clusterStateBackend()
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || !validClusterAPIKey(fields[1]) || state == nil || state.Dialect() == "sqlite" {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.api_unauthorized")
		return
	}
	stored, found, err := state.GetClusterState(r.Context(), clusterAPIKeyState)
	if err != nil || !found {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.api_unauthorized")
		return
	}
	digest := sha256.Sum256([]byte(fields[1]))
	if subtle.ConstantTimeCompare([]byte(stored), []byte(hex.EncodeToString(digest[:]))) != 1 {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.api_unauthorized")
		return
	}
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "could not read node identity")
		return
	}
	var clusterID any
	storedID, exists, readErr := state.GetClusterState(r.Context(), "cluster.id")
	if readErr != nil {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "could not read cluster identity")
		return
	}
	if exists {
		clusterID = storedID
	}
	role, primaryURL := "standalone", ""
	joinURL := ""
	if exists {
		primaryValue, primaryFound, primaryErr := state.GetClusterState(r.Context(), clusterPrimaryState)
		if primaryErr != nil {
			apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "could not read cluster primary")
			return
		}
		if primaryFound {
			var primary clusterPrimaryRecord
			if json.Unmarshal([]byte(primaryValue), &primary) != nil || primary.NodeID == "" || primary.Epoch == 0 {
				apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "cluster primary state is invalid")
				return
			}
			role = "member"
			if primary.NodeID == identity.ID {
				role = "primary"
				primaryURL = strings.TrimRight(identity.PublicURL, "/")
				if primaryURL != "" {
					joinURL = primaryURL + "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/nodes/join"
				}
			} else if primaryNode, err := nodes.NewRepository(s.db).GetByID(r.Context(), primary.NodeID); err == nil {
				primaryURL = strings.TrimRight(primaryNode.PublicURL, "/")
			}
		}
	}
	apiresponse.Success(w, map[string]any{
		"instance_id": s.instanceID, "node_id": identity.ID, "cluster_id": clusterID,
		"role": role, "primary_url": primaryURL, "join_url": joinURL,
	})
}

func (s *Server) currentClusterNodeSettings() (clusterNodeSettings, error) {
	s.clusterIdentityMu.RLock()
	clusterConfig := s.config.Cluster
	serverConfig := s.config.Server
	s.clusterIdentityMu.RUnlock()
	identity := clusterNodeSettings{
		ID:          strings.TrimSpace(clusterConfig.NodeID),
		DisplayName: strings.TrimSpace(clusterConfig.DisplayName),
		PublicURL:   strings.TrimSpace(clusterConfig.PublicURL),
	}
	hostname, _ := os.Hostname()
	domain := ""
	for _, candidate := range serverConfig.URLDomains {
		if host, _, _, valid := parsePublicHost(strings.TrimSpace(candidate)); valid && publicDNSHostname(host) {
			domain = host
			break
		}
	}
	if domain == "" {
		candidate := fallbackURLHostname(serverConfig.URLDomains, systemURLHostname(), os.Getenv("HOSTNAME"), interfacePublicURLAddresses())
		if _, _, _, valid := parsePublicHost(candidate); valid && publicDNSHostname(candidate) {
			domain = candidate
		}
	}
	if identity.DisplayName == "" {
		identity.DisplayName = strings.TrimSuffix(strings.TrimSpace(serverConfig.Domain), ".")
	}
	if identity.DisplayName == "" {
		identity.DisplayName = strings.TrimSuffix(hostname, ".")
	}
	if identity.DisplayName == "" {
		identity.DisplayName = "TachyonCI node"
	}
	if identity.PublicURL == "" && domain != "" {
		identity.PublicURL = "https://" + strings.TrimSuffix(domain, ".")
	}
	s.clusterNodeIDOnce.Do(func() {
		if identity.ID == "" {
			identity.ID = defaultClusterNodeID(hostname)
		}
		s.clusterIdentityMu.Lock()
		defer s.clusterIdentityMu.Unlock()
		persisted := s.config.Cluster
		persisted.NodeID = identity.ID
		persisted.DisplayName = identity.DisplayName
		persisted.PublicURL = identity.PublicURL
		if err := config.SaveClusterIdentity(persisted); err != nil {
			s.clusterNodeInitErr = err
			return
		}
		s.config.Cluster = persisted
	})
	if s.clusterNodeInitErr != nil {
		return clusterNodeSettings{}, s.clusterNodeInitErr
	}
	s.clusterIdentityMu.RLock()
	identity.ID = s.config.Cluster.NodeID
	identity.DisplayName = s.config.Cluster.DisplayName
	identity.PublicURL = s.config.Cluster.PublicURL
	s.clusterIdentityMu.RUnlock()
	return identity, nil
}

func defaultClusterNodeID(hostname string) string {
	label := strings.ToLower(strings.SplitN(strings.TrimSuffix(strings.TrimSpace(hostname), "."), ".", 2)[0])
	if clusterNodeIDPattern.MatchString(label) {
		return label
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "node-00000000"
	}
	return "node-" + hex.EncodeToString(suffix[:])
}

func (s *Server) handleClusterNodeSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		identity, err := s.currentClusterNodeSettings()
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "admin.nodes.error_save"))
			return
		}
		apiresponse.Success(w, identity)
	case http.MethodPatch:
		var request struct {
			ID          *string `json:"id"`
			DisplayName *string `json:"display_name"`
			PublicURL   *string `json:"public_url"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, i18n.T(requestPageLanguage(r), "admin.nodes.error_invalid_request"))
			return
		}
		identity, err := s.currentClusterNodeSettings()
		if err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "admin.nodes.error_save"))
			return
		}
		s.clusterIdentityMu.Lock()
		defer s.clusterIdentityMu.Unlock()
		if request.ID != nil {
			if s.config.Cluster.Enabled {
				apiresponse.ErrorForStatus(w, http.StatusConflict, i18n.T(requestPageLanguage(r), "admin.nodes.error_id_locked"))
				return
			}
			identity.ID = strings.TrimSpace(*request.ID)
		}
		if request.DisplayName != nil {
			identity.DisplayName = strings.TrimSpace(*request.DisplayName)
		}
		if request.PublicURL != nil {
			identity.PublicURL = strings.TrimSpace(*request.PublicURL)
		}
		if !clusterNodeIDPattern.MatchString(identity.ID) {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, i18n.T(requestPageLanguage(r), "admin.nodes.error_id_format"))
			return
		}
		if count := len([]rune(identity.DisplayName)); count < 1 || count > 80 {
			apiresponse.ErrorForStatus(w, http.StatusBadRequest, i18n.T(requestPageLanguage(r), "admin.nodes.error_display_name"))
			return
		}
		if identity.PublicURL != "" {
			if err := validateClusterPublicURL(r.Context(), identity.PublicURL); err != nil {
				apiresponse.ErrorForStatus(w, http.StatusBadRequest, i18n.T(requestPageLanguage(r), "admin.nodes.error_public_url"))
				return
			}
		}
		newConfig := s.config.Cluster
		newConfig.NodeID, newConfig.DisplayName, newConfig.PublicURL = identity.ID, identity.DisplayName, identity.PublicURL
		if err := config.SaveClusterIdentity(newConfig); err != nil {
			apiresponse.ErrorForStatus(w, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "admin.nodes.error_save"))
			return
		}
		s.config.Cluster = newConfig
		apiresponse.Success(w, identity)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatus(w, http.StatusMethodNotAllowed, i18n.T(requestPageLanguage(r), "admin.nodes.error_invalid_request"))
	}
}

func validateClusterPublicURL(ctx context.Context, value string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" || parsed.Opaque != "" || parsed.Hostname() == "" {
		return fmt.Errorf("public URL must be an HTTPS origin without credentials, path, query or fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if net.ParseIP(host) != nil || len(host) > 253 || !strings.Contains(host, ".") {
		return fmt.Errorf("public URL host must be a public DNS name")
	}
	for _, label := range strings.Split(host, ".") {
		if !clusterDNSLabelPattern.MatchString(label) {
			return fmt.Errorf("public URL host must be a public DNS name")
		}
	}
	for _, suffix := range []string{".internal", ".localhost", ".local", ".lan", ".corp", ".private", ".test", ".example", ".invalid", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return fmt.Errorf("public URL host must be a public DNS name")
		}
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("public URL port is invalid")
	}
	resolver := net.DefaultResolver
	addresses, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("public URL host did not resolve")
	}
	for _, address := range addresses {
		if !publicUnicastAddress(address) {
			return fmt.Errorf("public URL host resolves to a non-public address")
		}
	}
	for _, address := range addresses {
		if err := checkClusterHealth(ctx, parsed, address, port); err == nil {
			return nil
		}
	}
	return fmt.Errorf("public URL health check failed")
}

func publicDNSHostname(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if net.ParseIP(host) != nil || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !clusterDNSLabelPattern.MatchString(label) {
			return false
		}
	}
	for _, suffix := range []string{".internal", ".localhost", ".local", ".lan", ".corp", ".private", ".test", ".example", ".invalid", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

func publicUnicastAddress(address netip.Addr) bool {
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	if address.Is4() {
		reserved := []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"),
			netip.MustParsePrefix("240.0.0.0/4"),
		}
		for _, prefix := range reserved {
			if prefix.Contains(address) {
				return false
			}
		}
		return true
	}
	return !netip.MustParsePrefix("2001:db8::/32").Contains(address) && !netip.MustParsePrefix("2001:10::/28").Contains(address)
}

func checkClusterHealth(ctx context.Context, origin *url.URL, address netip.Addr, port string) error {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: origin.Hostname(), MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(address.String(), port))
		},
	}
	defer transport.CloseIdleConnections()
	target := *origin
	target.Path = "/server/healthz"
	target.RawPath = ""
	target.RawQuery = ""
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health status is %d", response.StatusCode)
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&body); err != nil || body.Status != "healthy" {
		return fmt.Errorf("health response is not healthy")
	}
	return nil
}

func (s *Server) handleAdminNodeSettingsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if err := r.ParseForm(); err != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			http.Error(w, i18n.T(requestPageLanguage(r), "admin.nodes.error_form_expired"), http.StatusBadRequest)
			return
		}
		if action := r.FormValue("action"); action == "set_cluster_api_key" || action == "remove_cluster_api_key" {
			s.handleAdminClusterAPIKeyPageAction(w, r, account, action)
			return
		}
		settings := map[string]string{"display_name": r.FormValue("display_name"), "public_url": r.FormValue("public_url")}
		if !s.config.Cluster.Enabled {
			settings["id"] = r.FormValue("node_id")
		}
		body, _ := json.Marshal(settings)
		request := r.Clone(admin.WithContext(r.Context(), &admin.Account{ID: int(account.ID), Username: account.Username}))
		request.Method = http.MethodPatch
		request.Body = io.NopCloser(strings.NewReader(string(body)))
		response := httptest.NewRecorder()
		s.handleClusterNodeSettingsAPI(response, request)
		if response.Code < 200 || response.Code >= 300 {
			s.handleError(w, r, response.Code, i18n.T(requestPageLanguage(r), "admin.nodes.error_save"), fmt.Errorf("settings update returned %d", response.Code))
			return
		}
		http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/nodes/settings?saved=1", http.StatusSeeOther)
		return
	}
	lang := requestPageLanguage(r)
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(lang, "admin.nodes.error_save"), err)
		return
	}
	security, err := s.adminService.GetSecurityStatus(r.Context(), int(account.ID))
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(lang, "admin.nodes.error_save"), err)
		return
	}
	state := s.clusterStateBackend()
	clusterAPIKeyAvailable := state != nil && state.Dialect() != "sqlite"
	var storedKeyHash string
	var keyConfigured bool
	if clusterAPIKeyAvailable {
		storedKeyHash, keyConfigured, err = state.GetClusterState(r.Context(), clusterAPIKeyState)
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, i18n.T(lang, "admin.nodes.error_save"), err)
			return
		}
	}
	data := AdminSectionPageData{PageData: PageData{Title: i18n.T(lang, "admin.nodes.settings_title"), Active: "nodes", User: account}, Description: i18n.T(lang, "admin.nodes.settings_description"), NodeSettingsSection: true, NodeIdentity: identity, NodeIDLocked: s.config.Cluster.Enabled, NodeTOTPEnabled: security.TOTPEnabled, NodeHasPasskey: enabledAdminPasskey(security.Passkeys), ClusterAPIKeyAvailable: clusterAPIKeyAvailable, ClusterAPIKeyConfigured: keyConfigured && storedKeyHash != ""}
	if r.URL.Query().Get("saved") == "1" {
		data.Notice = i18n.T(lang, "admin.nodes.save_identity")
	}
	switch r.URL.Query().Get("result") {
	case "cluster_api_key_set":
		data.Notice = i18n.T(lang, "admin.nodes.cluster_api_key_saved")
	case "cluster_api_key_removed":
		data.Notice = i18n.T(lang, "admin.nodes.cluster_api_key_removed")
	case "cluster_api_key_error":
		data.Error = i18n.T(lang, "admin.nodes.cluster_api_key_error")
	}
	s.populatePageData(&data.PageData, r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render node settings", err)
	}
}

func (s *Server) handleAdminClusterAPIKeyPageAction(w http.ResponseWriter, r *http.Request, account *UserContext, action string) {
	pagePath := "/server/" + s.config.Server.AdminPath + "/nodes/settings"
	redirectError := func() { http.Redirect(w, r, pagePath+"?result=cluster_api_key_error", http.StatusSeeOther) }
	if s.adminService == nil || (action != "set_cluster_api_key" && action != "remove_cluster_api_key") {
		redirectError()
		return
	}
	phrase := "SET CLUSTER API KEY"
	method := http.MethodPut
	if action == "remove_cluster_api_key" {
		phrase = "REMOVE CLUSTER API KEY"
		method = http.MethodDelete
	}
	confirmation := strings.TrimSpace(r.FormValue("confirmation"))
	reason := strings.Join(strings.Fields(r.FormValue("reason")), " ")
	if confirmation != phrase || utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
		redirectError()
		return
	}
	if _, err := s.adminService.VerifyCurrentPassword(r.Context(), int(account.ID), r.FormValue("current_password")); err != nil {
		redirectError()
		return
	}
	security, err := s.adminService.GetSecurityStatus(r.Context(), int(account.ID))
	if err != nil || !s.verifyAdminTokenSecondFactor(r, int(account.ID), security, r.FormValue("totp_code"), r.FormValue("passkey_challenge_id"), json.RawMessage(r.FormValue("passkey_credential"))) {
		redirectError()
		return
	}
	var body io.Reader = http.NoBody
	if method == http.MethodPut {
		key := r.FormValue("key")
		if !validClusterAPIKey(key) {
			redirectError()
			return
		}
		payload, err := json.Marshal(map[string]string{"key": key})
		if err != nil {
			redirectError()
			return
		}
		body = strings.NewReader(string(payload))
	}
	request := r.Clone(context.WithValue(admin.WithContext(r.Context(), &admin.Account{ID: int(account.ID), Username: account.Username}), clusterAPIKeyAuditReasonKey{}, reason))
	request.Method = method
	request.Body = io.NopCloser(body)
	response := httptest.NewRecorder()
	s.handleClusterAPIKeyAPI(response, request)
	if response.Code < 200 || response.Code >= 300 {
		redirectError()
		return
	}
	result := "cluster_api_key_set"
	if method == http.MethodDelete {
		result = "cluster_api_key_removed"
	}
	http.Redirect(w, r, pagePath+"?result="+result, http.StatusSeeOther)
}

func (s *Server) handleAdminNodeAddPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	lang := requestPageLanguage(r)
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(lang, "admin.nodes.error_save"), err)
		return
	}
	stateKey := "admin.nodes.standalone"
	if s.db != nil && isRemoteDatabaseDialect(s.db.Dialect()) {
		stateKey = "admin.nodes.cluster_enabled"
	}
	data := AdminSectionPageData{
		PageData:             PageData{Title: i18n.T(lang, "admin.nodes.add_title"), Active: "nodes", User: account},
		Description:          i18n.T(lang, "admin.nodes.add_description"),
		NodeAddSection:       true,
		NodeAddStatusKey:     stateKey,
		NodeIdentity:         identity,
		NodePrimaryURL:       identity.PublicURL,
		NodePrimaryAdminPath: s.config.Server.AdminPath,
		NodeJoinSection:      !s.config.Cluster.Enabled,
		NodeJoinAdminPath:    "administration",
	}
	data.NodeJoinReady = s.clusterJoinReady(r.Context())
	if r.URL.Query().Get("joined") == "1" {
		data.Notice = i18n.T(lang, "admin.nodes.joined_cluster")
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
		if err := r.ParseForm(); err != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			status = http.StatusBadRequest
			data.Error = i18n.T(lang, "admin.nodes.error_form_expired")
		} else {
			hostname := strings.TrimSpace(r.FormValue("hostname"))
			label := strings.TrimSpace(r.FormValue("label"))
			data.NodeJoinHostname = hostname
			data.NodeJoinLabel = label
			if !data.NodeJoinReady || s.nodeService == nil {
				status = http.StatusConflict
				data.Error = i18n.T(lang, "admin.nodes.cluster_not_ready")
			} else if normalized, valid := normalizeClusterJoinHostname(hostname); !valid {
				status = http.StatusUnprocessableEntity
				data.Error = i18n.T(lang, "admin.nodes.error_join_hostname")
				data.NodeAddHostnameError = data.Error
			} else if len([]rune(label)) > 80 {
				status = http.StatusUnprocessableEntity
				data.Error = i18n.T(lang, "admin.nodes.error_join_label")
				data.NodeAddLabelError = data.Error
			} else {
				hostname = normalized
				data.NodeJoinHostname = hostname
				token, tokenErr := s.nodeService.GenerateTokenForNode(r.Context(), hostname, label, strconv.FormatInt(account.ID, 10), identity.ID)
				if tokenErr != nil {
					s.handleError(w, r, http.StatusInternalServerError, i18n.T(lang, "admin.nodes.error_save"), tokenErr)
					return
				}
				deliveryHandle, deliveryErr := s.nodeService.CreateTokenDelivery(token.Token)
				if deliveryErr != nil {
					s.handleError(w, r, http.StatusInternalServerError, i18n.T(lang, "admin.nodes.error_save"), deliveryErr)
					return
				}
				http.SetCookie(w, &http.Cookie{
					Name: nodeJoinTokenDeliveryCookie, Value: deliveryHandle,
					Path:   "/server/" + s.config.Server.AdminPath + "/nodes/add",
					MaxAge: 60, HttpOnly: true, Secure: s.requestCookieSecure(r),
					SameSite: http.SameSiteStrictMode,
				})
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/nodes/add", http.StatusSeeOther)
				return
			}
		}
	}
	if cookie, cookieErr := r.Cookie(nodeJoinTokenDeliveryCookie); cookieErr == nil {
		http.SetCookie(w, &http.Cookie{
			Name: nodeJoinTokenDeliveryCookie, Value: "",
			Path:   "/server/" + s.config.Server.AdminPath + "/nodes/add",
			MaxAge: -1, HttpOnly: true, Secure: s.requestCookieSecure(r),
			SameSite: http.SameSiteStrictMode,
		})
		if s.nodeService != nil {
			if token, available := s.nodeService.ConsumeTokenDelivery(cookie.Value); available && validNodeJoinToken(token) {
				data.Notice = i18n.T(lang, "admin.nodes.token_delivery_notice") + ": " + token
			}
		}
	}
	s.populatePageData(&data.PageData, r)
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	data.NoIndex = true
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render node addition page", err)
	}
}

func (s *Server) handleAdminNodeJoinPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	lang := requestPageLanguage(r)
	if s.config.Cluster.Enabled {
		s.renderNodeJoinError(w, r, account, http.StatusConflict, "", "administration", i18n.T(lang, "admin.nodes.error_join_failed"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	if err := r.ParseForm(); err != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		localizedHTTPError(w, r, http.StatusBadRequest, "admin.nodes.error_form_expired")
		return
	}
	primaryURL := strings.TrimSpace(r.FormValue("primary_url"))
	adminPath := strings.Trim(strings.TrimSpace(r.FormValue("primary_admin_path")), "/")
	joinToken := strings.TrimSpace(r.FormValue("join_token"))
	if primaryURL == "" || !validNodeJoinToken(joinToken) || !regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`).MatchString(adminPath) {
		s.renderNodeJoinError(w, r, account, http.StatusUnprocessableEntity, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_join_failed"))
		return
	}
	parsed, err := url.Parse(primaryURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
		s.renderNodeJoinError(w, r, account, http.StatusUnprocessableEntity, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_join_primary_url"))
		return
	}
	identity, err := s.currentClusterNodeSettings()
	if err != nil || identity.PublicURL == "" || validateClusterPublicURL(r.Context(), identity.PublicURL) != nil {
		s.renderNodeJoinError(w, r, account, http.StatusConflict, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_public_url"))
		return
	}
	hostname, err := os.Hostname()
	if err != nil {
		s.renderNodeJoinError(w, r, account, http.StatusInternalServerError, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_join_failed"))
		return
	}
	hostname, valid := normalizeClusterJoinHostname(hostname)
	if !valid {
		s.renderNodeJoinError(w, r, account, http.StatusConflict, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_join_hostname"))
		return
	}
	joinURL := strings.TrimRight(primaryURL, "/") + "/api/" + s.config.Server.APIVersion + "/server/" + adminPath + "/nodes/join"
	requestBody, err := json.Marshal(clusterJoinRequest{Token: joinToken, Version: config.Version(), Hostname: hostname})
	if err != nil {
		s.renderNodeJoinError(w, r, account, http.StatusInternalServerError, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_join_failed"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, joinURL, strings.NewReader(string(requestBody)))
	if err != nil {
		s.renderNodeJoinError(w, r, account, http.StatusBadRequest, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_join_failed"))
		return
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		s.renderNodeJoinError(w, r, account, http.StatusBadGateway, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_join_failed"))
		return
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			slog.Warn("close cluster join response", "error", err)
		}
	}()
	if response.StatusCode != http.StatusOK {
		s.renderNodeJoinError(w, r, account, http.StatusBadGateway, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_join_failed"))
		return
	}
	var envelope struct {
		OK   bool            `json:"ok"`
		Data json.RawMessage `json:"data"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 16<<20))
	if err := decoder.Decode(&envelope); err != nil || !envelope.OK || decoder.Decode(new(any)) != io.EOF {
		s.renderNodeJoinError(w, r, account, http.StatusBadGateway, primaryURL, adminPath, i18n.T(lang, "admin.nodes.error_join_failed"))
		return
	}
	if err := s.completeClusterJoin(ctx, joinToken, hostname, identity, envelope.Data); err != nil {
		status := http.StatusBadGateway
		message := i18n.T(lang, "admin.nodes.error_join_failed")
		if errors.Is(err, errClusterNodeIdentityRegistered) {
			status = http.StatusConflict
			message = i18n.T(lang, "admin.nodes.error_id_exists")
		}
		s.renderNodeJoinError(w, r, account, status, primaryURL, adminPath, message)
		return
	}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/nodes/add?joined=1", http.StatusSeeOther)
}

func (s *Server) renderNodeJoinError(w http.ResponseWriter, r *http.Request, account *UserContext, status int, primaryURL, adminPath, message string) {
	lang := requestPageLanguage(r)
	data := AdminSectionPageData{
		PageData:    PageData{Title: i18n.T(lang, "admin.nodes.add_title"), Active: "nodes", User: account},
		Description: i18n.T(lang, "admin.nodes.add_description"), NodeAddSection: true,
		NodeJoinSection: true, NodeJoinPrimaryURL: primaryURL, NodeJoinAdminPath: adminPath,
		NodeJoinError: message, NodeJoinReady: true,
	}
	if message == i18n.T(lang, "admin.nodes.error_join_primary_url") {
		data.NodeJoinURLError = message
	}
	s.populatePageData(&data.PageData, r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	data.NoIndex = true
	w.WriteHeader(status)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render node join page", err)
	}
}

func (s *Server) completeClusterJoin(ctx context.Context, joinToken, hostname string, identity clusterNodeSettings, raw json.RawMessage) error {
	if s.updateRestartChannel == nil {
		return fmt.Errorf("application restart service is unavailable")
	}
	var payload struct {
		Cluster struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"cluster"`
		Database struct {
			Driver   string `json:"driver"`
			URL      string `json:"url_encrypted"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Name     string `json:"name"`
			Username string `json:"username"`
			Password string `json:"password_encrypted"`
			SSLMode  string `json:"sslmode"`
			SSLCa    string `json:"ssl_ca"`
			SSLCert  string `json:"ssl_cert"`
			SSLKey   string `json:"ssl_key"`
		} `json:"database"`
		Cache struct {
			Type          string `json:"type"`
			URL           string `json:"url_encrypted"`
			Host          string `json:"host"`
			Port          int    `json:"port"`
			DB            int    `json:"db"`
			Username      string `json:"username"`
			Password      string `json:"password_encrypted"`
			TLS           bool   `json:"tls"`
			TLSSkipVerify bool   `json:"tls_skip_verify"`
			TLSCA         string `json:"tls_ca"`
			TLSCert       string `json:"tls_cert"`
			TLSKey        string `json:"tls_key"`
		} `json:"cache"`
		Encryption struct {
			Key string `json:"key_encrypted"`
		} `json:"encryption"`
		Secrets struct {
			Encrypted string `json:"encrypted"`
		} `json:"secrets"`
		TLSFiles struct {
			Encrypted string `json:"encrypted"`
		} `json:"tls_files"`
		TokenID string `json:"token_id"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || payload.Cluster.ID == "" || payload.TokenID == "" {
		return fmt.Errorf("cluster bootstrap payload is incomplete")
	}
	cipher, err := nodes.NewBootstrapCipher(joinToken, payload.Cluster.ID, hostname)
	if err != nil {
		return err
	}
	decrypt := func(field, value string) ([]byte, error) { return cipher.Decrypt(field, value) }
	keyBytes, err := decrypt("encryption.key_encrypted", payload.Encryption.Key)
	if err != nil {
		return err
	}
	secretsBytes, err := decrypt("secrets.encrypted", payload.Secrets.Encrypted)
	if err != nil {
		return err
	}
	tlsBytes, err := decrypt("tls_files.encrypted", payload.TLSFiles.Encrypted)
	if err != nil {
		return err
	}
	var secretBundle struct {
		AppSecrets map[string]string `json:"app_secrets"`
		Config     map[string]string `json:"config"`
	}
	if err := json.Unmarshal(secretsBytes, &secretBundle); err != nil || len(secretBundle.AppSecrets) == 0 {
		return fmt.Errorf("cluster bootstrap secret map is incomplete")
	}
	encryptionKeyVersion, err := strconv.Atoi(secretBundle.Config["security.encryption_key_version"])
	if err != nil || encryptionKeyVersion < 1 {
		return fmt.Errorf("cluster bootstrap encryption key version is unavailable")
	}
	var tlsValues map[string]string
	if err := json.Unmarshal(tlsBytes, &tlsValues); err != nil {
		return err
	}
	tlsFiles := make(map[string][]byte, len(tlsValues))
	for name, value := range tlsValues {
		tlsFiles[name] = []byte(value)
	}
	joinDatabase := config.DatabaseConfig{Driver: payload.Database.Driver, Type: payload.Database.Driver, Host: payload.Database.Host, Port: strconv.Itoa(payload.Database.Port), Name: payload.Database.Name, Username: payload.Database.Username, SSLMode: payload.Database.SSLMode, SSLCa: payload.Database.SSLCa, SSLCert: payload.Database.SSLCert, SSLKey: payload.Database.SSLKey}
	if payload.Database.URL != "" {
		value, err := decrypt("database.url_encrypted", payload.Database.URL)
		if err != nil {
			return err
		}
		joinDatabase.URL, joinDatabase.DSN = string(value), string(value)
		delete(secretBundle.Config, "db.password")
		delete(secretBundle.Config, "db.token")
	} else {
		value, err := decrypt("database.password_encrypted", payload.Database.Password)
		if err != nil {
			return err
		}
		joinDatabase.Password = string(value)
		delete(secretBundle.Config, "db.url")
		if joinDatabase.Password == "" {
			delete(secretBundle.Config, "db.password")
		}
		joinDatabase.DSN, err = clusterDatabaseDSN(joinDatabase)
		if err != nil {
			return err
		}
	}
	joinCache := config.CacheConfig{Type: payload.Cache.Type, Host: payload.Cache.Host, Port: payload.Cache.Port, DB: payload.Cache.DB, Username: payload.Cache.Username, TLS: payload.Cache.TLS, TLSSkipVerify: payload.Cache.TLSSkipVerify, TLSCA: payload.Cache.TLSCA, TLSCert: payload.Cache.TLSCert, TLSKey: payload.Cache.TLSKey}
	if payload.Cache.URL != "" {
		value, err := decrypt("cache.url_encrypted", payload.Cache.URL)
		if err != nil {
			return err
		}
		joinCache.URL = string(value)
		delete(secretBundle.Config, "cache.password")
	} else {
		value, err := decrypt("cache.password_encrypted", payload.Cache.Password)
		if err != nil {
			return err
		}
		joinCache.Password = string(value)
		if joinCache.Password == "" {
			delete(secretBundle.Config, "cache.password")
		}
	}
	if s.db == nil {
		return fmt.Errorf("local database is unavailable")
	}
	probeConfig := joinDatabase
	probeCA, cleanupProbeCA, err := prepareClusterJoinProbeCA(joinDatabase.SSLCa, tlsFiles)
	if err != nil {
		return err
	}
	defer cleanupProbeCA()
	probeConfig.SSLCa = probeCA
	probeDB, err := database.New(ctx, probeConfig)
	if err != nil {
		return err
	}
	defer func() {
		if err := probeDB.Close(); err != nil {
			slog.Warn("close cluster join probe database", "error", err)
		}
	}()
	if err := probeDB.Ping(ctx); err != nil {
		return err
	}
	remoteSecrets, err := probeDB.ListAppSecretValues(ctx)
	if err != nil || !sameStringValues(remoteSecrets, secretBundle.AppSecrets) {
		return fmt.Errorf("cluster application secrets do not match the shared database")
	}
	remoteNodes := nodes.NewService(probeDB)
	if _, err := remoteNodes.GetByID(ctx, identity.ID); err == nil {
		return errClusterNodeIdentityRegistered
	}
	joiningNode := &nodes.Node{ID: identity.ID, DisplayName: identity.DisplayName, PublicURL: identity.PublicURL, Hostname: hostname, Version: config.Version(), CommitHash: config.CommitID(), Status: "healthy", LastHeartbeat: time.Now().UTC(), JoinedAt: time.Now().UTC()}
	if err := remoteNodes.CompleteJoin(ctx, payload.TokenID, joiningNode); err != nil {
		return err
	}
	if err := config.ApplyClusterJoinFiles(config.ClusterJoinFiles{Database: joinDatabase, Cache: joinCache, EncryptionKey: string(keyBytes), EncryptionKeyVersion: encryptionKeyVersion, Cluster: config.ClusterConfig{Enabled: true, NodeID: identity.ID, DisplayName: identity.DisplayName, PublicURL: identity.PublicURL}, Secrets: secretBundle.Config, AppSecrets: secretBundle.AppSecrets, TLSFiles: tlsFiles}); err != nil {
		_ = remoteNodes.Delete(ctx, identity.ID)
		return err
	}
	if err := clearClusterRemovalMarker(); err != nil {
		return fmt.Errorf("clear cluster removal marker after successful rejoin: %w", err)
	}
	select {
	case s.updateRestartChannel <- struct{}{}:
	default:
	}
	return nil
}

func prepareClusterJoinProbeCA(name string, tlsFiles map[string][]byte) (string, func(), error) {
	if strings.TrimSpace(name) == "" {
		return "", func() {}, nil
	}
	filename := filepath.Base(name)
	contents, found := tlsFiles[filename]
	if !found || len(contents) == 0 {
		return "", func() {}, fmt.Errorf("cluster database CA file was not transferred")
	}
	dir := paths.SSLDir()
	dirInfo, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", func() {}, fmt.Errorf("prepare connection TLS directory: %w", err)
		}
		dirInfo, err = os.Lstat(dir)
	}
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return "", func() {}, fmt.Errorf("connection TLS directory is unsafe")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", func() {}, fmt.Errorf("secure connection TLS directory: %w", err)
	}
	file, err := os.CreateTemp(dir, ".cluster-join-probe-*.pem")
	if err != nil {
		return "", func() {}, fmt.Errorf("prepare cluster database CA probe: %w", err)
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		cleanup()
		return "", func() {}, err
	}
	if _, err := file.Write(contents); err != nil {
		_ = file.Close()
		cleanup()
		return "", func() {}, err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		cleanup()
		return "", func() {}, err
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return filepath.Base(path), cleanup, nil
}

func sameStringValues(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

var errClusterNodeIdentityRegistered = errors.New("cluster node identity is already registered")

func isRemoteDatabaseDialect(dialect string) bool {
	switch strings.ToLower(strings.TrimSpace(dialect)) {
	case "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

func validNodeJoinToken(value string) bool {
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

func (s *Server) handleAdminNodeRemovePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	lang := requestPageLanguage(r)
	state := i18n.T(lang, "admin.nodes.not_clustered")
	if s.config.Cluster.Enabled {
		state = i18n.T(lang, "admin.nodes.cluster_enabled")
	}
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(lang, "admin.nodes.error_save"), err)
		return
	}
	data := AdminSectionPageData{
		PageData:          PageData{Title: i18n.T(lang, "admin.nodes.remove_title"), Active: "nodes", User: account},
		Description:       i18n.T(lang, "admin.nodes.remove_description"),
		Entries:           []AdminSectionEntry{{Name: i18n.T(lang, "admin.nodes.id_label"), Value: identity.ID}, {Name: i18n.T(lang, "admin.nodes.table_status"), Value: state}},
		NodeRemoveSection: s.config.Cluster.Enabled,
		NodeIDLocked:      s.config.Cluster.Enabled,
		NodeIdentity:      identity,
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
		if err := r.ParseForm(); err != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			status = http.StatusBadRequest
			data.NodeRemoveError = i18n.T(lang, "admin.nodes.error_form_expired")
		} else if strings.TrimSpace(r.FormValue("confirm")) != "LEAVE" {
			status = http.StatusUnprocessableEntity
			data.NodeRemoveError = i18n.T(lang, "admin.nodes.error_leave_confirm")
		} else if !s.config.Cluster.Enabled {
			status = http.StatusConflict
			data.NodeRemoveError = i18n.T(lang, "admin.nodes.error_leave_failed")
		} else {
			response := httptest.NewRecorder()
			request := r.Clone(admin.WithContext(r.Context(), &admin.Account{ID: int(account.ID), Username: account.Username}))
			request.Method = http.MethodPost
			request.Body = io.NopCloser(strings.NewReader(`{"confirm":"LEAVE"}`))
			s.handleClusterNodeLeaveAPI(response, request)
			if response.Code >= 200 && response.Code < 300 {
				var envelope struct {
					Data clusterLeaveSuccess `json:"data"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
					s.handleError(w, r, http.StatusInternalServerError, "Unable to read cluster leave report", err)
					return
				}
				report, err := encodeClusterLeaveSuccess(envelope.Data)
				if err != nil {
					s.handleError(w, r, http.StatusInternalServerError, "Unable to prepare cluster leave report", err)
					return
				}
				target := "/server/" + s.config.Server.AdminPath + "/nodes?leave_report=" + url.QueryEscape(report)
				http.Redirect(w, r, target, http.StatusSeeOther)
				return
			}
			status = http.StatusBadGateway
			data.NodeRemoveError = i18n.T(lang, "admin.nodes.error_leave_failed")
		}
	}
	if r.URL.Query().Get("left") == "1" {
		data.Notice = i18n.T(lang, "admin.nodes.leaving_cluster")
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	w.WriteHeader(status)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render node removal page", err)
	}
}

func (s *Server) handleAdminNodesPage(w http.ResponseWriter, r *http.Request, account *UserContext) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	data := AdminSectionPageData{
		PageData:        PageData{Title: i18n.T(requestPageLanguage(r), "admin.nodes.list_title"), Active: "nodes", User: account},
		Description:     i18n.T(requestPageLanguage(r), "admin.nodes.list_description"),
		NodeIDLocked:    s.config.Cluster.Enabled,
		NodeListSection: true,
	}
	if encoded := r.URL.Query().Get("leave_report"); encoded != "" {
		if report, err := decodeClusterLeaveSuccess(encoded); err == nil {
			data.NodeLeaveReport = &report
		}
	}
	if s.nodeService != nil {
		registered, err := s.nodeService.List(r.Context())
		if err != nil {
			if errors.Is(err, nodes.ErrSharedRemoteDatabaseRequired) {
				data.NodeListUnavailable = true
			} else {
				s.handleError(w, r, http.StatusInternalServerError, "Unable to load nodes", err)
				return
			}
		}
		for _, node := range registered {
			status := i18n.T(requestPageLanguage(r), "admin.nodes.degraded")
			switch node.Status {
			case "online", "healthy":
				status = i18n.T(requestPageLanguage(r), "admin.nodes.healthy")
			case "offline":
				status = i18n.T(requestPageLanguage(r), "admin.nodes.offline")
			}
			lastSeen := i18n.T(requestPageLanguage(r), "admin.nodes.never")
			if !node.LastHeartbeat.IsZero() {
				lastSeen = node.LastHeartbeat.UTC().Format(time.RFC3339)
			}
			displayName := node.DisplayName
			if displayName == "" {
				displayName = node.Hostname
			}
			data.NodeRows = append(data.NodeRows, AdminNodeRow{
				ID: node.ID, DisplayName: displayName, Hostname: node.Hostname, Status: status,
				Uptime: formatNodeUptime(node.UptimeSeconds), Version: node.Version, LastHeartbeat: lastSeen,
			})
		}
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render node list", err)
	}
}

func (s *Server) handleAdminNodeDetailPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	id := r.PathValue("node")
	if !clusterNodeIDPattern.MatchString(id) || s.nodeService == nil {
		s.handle404(w, r)
		return
	}
	node, err := s.nodeService.GetByID(r.Context(), id)
	if err != nil {
		s.handle404(w, r)
		return
	}
	lang := requestPageLanguage(r)
	unknown := i18n.T(lang, "admin.nodes.unavailable")
	infoEntries := []AdminSectionEntry{
		{Name: i18n.T(lang, "admin.nodes.field_name"), Value: firstNonEmpty(node.DisplayName, node.Hostname)},
		{Name: i18n.T(lang, "admin.nodes.field_hostname"), Value: node.Hostname},
		{Name: i18n.T(lang, "admin.nodes.field_ip"), Value: node.IPAddress},
		{Name: i18n.T(lang, "admin.nodes.field_version"), Value: node.Version},
		{Name: i18n.T(lang, "admin.nodes.field_arch"), Value: node.Architecture},
		{Name: i18n.T(lang, "admin.nodes.field_os"), Value: node.OS},
		{Name: i18n.T(lang, "admin.nodes.field_role"), Value: node.Role},
		{Name: i18n.T(lang, "agent_page.uptime"), Value: formatNodeUptime(node.UptimeSeconds)},
	}
	statusEntries := []AdminSectionEntry{
		{Name: i18n.T(lang, "admin.nodes.field_status"), Value: node.Status},
		{Name: i18n.T(lang, "admin.nodes.field_heartbeat"), Value: formatNodeHeartbeat(node.LastHeartbeat)},
	}
	systemEntries := []AdminSectionEntry{
		{Name: i18n.T(lang, "agent_page.cpu"), Value: nodeSystemValue(node.SystemInfo, "cpu_percent")},
		{Name: i18n.T(lang, "agent_page.memory"), Value: nodeMemoryValue(node.SystemInfo, lang)},
		{Name: i18n.T(lang, "agent_page.disk"), Value: nodeDiskValue(node.SystemInfo, lang)},
	}
	databaseEntries := []AdminSectionEntry{
		{Name: i18n.T(lang, "admin.nodes.field_status"), Value: localizedNodeStatus(lang, nodeNestedSystemValue(node.SystemInfo, "database", "status"))},
		{Name: i18n.T(lang, "admin.nodes.field_latency"), Value: nodeNestedSystemValue(node.SystemInfo, "database", "latency_ms")},
	}
	torEntries := []AdminSectionEntry{
		{Name: i18n.T(lang, "admin.nodes.field_status"), Value: localizedTorStatus(lang, nodeNestedSystemValue(node.SystemInfo, "tor", "status"))},
		{Name: i18n.T(lang, "admin.nodes.field_onion_address"), Value: nodeNestedSystemValue(node.SystemInfo, "tor", "onion_address")},
	}
	for _, entries := range [][]AdminSectionEntry{infoEntries, statusEntries, systemEntries, databaseEntries, torEntries} {
		for index := range entries {
			if strings.TrimSpace(entries[index].Value) == "" {
				entries[index].Value = unknown
			}
		}
	}
	data := AdminSectionPageData{
		PageData:    PageData{Title: i18n.T(lang, "admin.nodes.detail_title"), Active: "nodes", User: account},
		Description: i18n.T(lang, "admin.nodes.detail_description"),
		NodeDetailSections: []AdminNodeDetailSection{
			{ID: "info", Title: i18n.T(lang, "admin.nodes.field_name"), Entries: infoEntries},
			{ID: "status", Title: i18n.T(lang, "admin.nodes.field_status"), Entries: statusEntries},
			{ID: "system", Title: i18n.T(lang, "agent_page.system_info"), Entries: systemEntries},
			{ID: "database", Title: i18n.T(lang, "admin.nodes.field_database"), Entries: databaseEntries},
			{ID: "tor", Title: i18n.T(lang, "admin.nodes.field_tor"), Entries: torEntries},
		},
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render node details", err)
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func formatNodeHeartbeat(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}

func formatNodeUptime(seconds int64) string {
	if seconds < 0 || seconds > (1<<63-1)/int64(time.Second) {
		return ""
	}
	return (time.Duration(seconds) * time.Second).String()
}

func nodeSystemValue(systemInfo map[string]interface{}, key string) string {
	value, ok := nodeSystemNumber(systemInfo, key)
	if !ok || value < 0 {
		return ""
	}
	return fmt.Sprintf("%.1f%%", value)
}

func nodeMemoryValue(systemInfo map[string]interface{}, lang string) string {
	used, usedOK := nodeSystemNumber(systemInfo, "memory_used_bytes")
	total, totalOK := nodeSystemNumber(systemInfo, "memory_total_bytes")
	if !usedOK || !totalOK {
		return ""
	}
	return fmt.Sprintf("%s / %s %s", formatNodeBytes(used), formatNodeBytes(total), i18n.T(lang, "common.size.bytes"))
}

func nodeDiskValue(systemInfo map[string]interface{}, lang string) string {
	used, usedOK := nodeSystemNumber(systemInfo, "disk_used_bytes")
	total, totalOK := nodeSystemNumber(systemInfo, "disk_total_bytes")
	if !usedOK || !totalOK {
		return ""
	}
	return fmt.Sprintf("%s / %s %s", formatNodeBytes(used), formatNodeBytes(total), i18n.T(lang, "common.size.bytes"))
}

func localizedNodeStatus(lang, value string) string {
	switch value {
	case "healthy", "online":
		return i18n.T(lang, "admin.nodes.healthy")
	case "degraded":
		return i18n.T(lang, "admin.nodes.degraded")
	case "offline":
		return i18n.T(lang, "admin.nodes.offline")
	default:
		return value
	}
}

func localizedTorStatus(lang, value string) string {
	switch value {
	case "enabled":
		return i18n.T(lang, "admin.nodes.tor_enabled")
	case "disabled":
		return i18n.T(lang, "admin.nodes.tor_disabled")
	case "unavailable":
		return i18n.T(lang, "admin.nodes.unavailable")
	default:
		return value
	}
}

func formatNodeBytes(value float64) string {
	if value < 0 || value > float64(1<<64-1) {
		return ""
	}
	return fmt.Sprintf("%.0f", value)
}

func nodeNestedSystemValue(systemInfo map[string]interface{}, section, key string) string {
	nested, ok := systemInfo[section].(map[string]interface{})
	if !ok {
		return ""
	}
	value, exists := nested[key]
	if !exists || value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func nodeSystemNumber(systemInfo map[string]interface{}, key string) (float64, bool) {
	value, exists := systemInfo[key]
	if !exists || value == nil {
		return 0, false
	}
	switch number := value.(type) {
	case float64:
		return number, true
	case float32:
		return float64(number), true
	case int:
		return float64(number), true
	case int64:
		return float64(number), true
	case uint64:
		return float64(number), true
	case json.Number:
		parsed, err := number.Float64()
		return parsed, err == nil
	default:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(fmt.Sprint(value)), 64)
		return parsed, err == nil
	}
}
