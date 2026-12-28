package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/infrastructure"
	nodes "github.com/webappsgo/tachyonci/src/node"
	"github.com/webappsgo/tachyonci/src/notification"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/privacy"
	"github.com/webappsgo/tachyonci/src/securityreport"
	servermetrics "github.com/webappsgo/tachyonci/src/server/metrics"
	"github.com/webappsgo/tachyonci/src/user"
)

type clusterLeaveStore struct {
	server  string
	users   string
	archive string
	root    string
}

type clusterLeaveExport struct {
	Rollback          func() error
	Cleanup           func()
	StandaloneKey     string
	StandaloneSecrets map[string]string
	SharedSettings    map[string]string
	SharedAssets      map[string]string
	Report            clusterLeaveReport
}

type clusterLeaveReport struct {
	Exported []clusterLeaveExportedTable `json:"exported"`
	Excluded []clusterLeaveExcludedTable `json:"excluded"`
}

type clusterLeaveSuccess struct {
	NodeID string `json:"node_id"`
	Mode   string `json:"mode"`
	clusterLeaveReport
}

type clusterLeaveExportedTable struct {
	Table string `json:"table"`
	Rows  int64  `json:"rows"`
}

type clusterLeaveExcludedTable struct {
	Table       string `json:"table"`
	Destination string `json:"destination"`
}

const clusterRemovedMarker = "cluster.removed"

func clusterRemovalPending() bool {
	_, err := os.Lstat(filepath.Join(paths.DataDir(), clusterRemovedMarker))
	return err == nil || !os.IsNotExist(err)
}

func writeClusterRemovalMarker() error {
	directory := paths.DataDir()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create cluster removal marker directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("cluster removal marker directory is unsafe")
	}
	temporary, err := os.CreateTemp(directory, ".cluster-removed-*.tmp")
	if err != nil {
		return fmt.Errorf("create cluster removal marker: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.WriteString(time.Now().UTC().Format(time.RFC3339Nano) + "\n"); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, filepath.Join(directory, clusterRemovedMarker)); err != nil {
		return fmt.Errorf("install cluster removal marker: %w", err)
	}
	return nil
}

func clearClusterRemovalMarker() error {
	err := os.Remove(filepath.Join(paths.DataDir(), clusterRemovedMarker))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func clusterRemovalGateAllows(r *http.Request, cfg *config.Config) bool {
	if r == nil || cfg == nil {
		return false
	}
	path := r.URL.Path
	api := "/api/" + strings.Trim(cfg.Server.APIVersion, "/")
	for _, authPath := range []string{
		"/server/auth/login", "/server/auth/2fa", "/server/auth/csrf",
		"/server/auth/passkey/", "/server/auth/oidc/", "/server/auth/ldap", "/server/auth/ldap/",
		"/server/auth/saml", "/server/auth/saml/", "/server/auth/external/username",
		api + "/server/auth/login", api + "/server/auth/2fa", api + "/server/auth/recovery/use",
		api + "/server/auth/password/change-required", api + "/server/auth/passkey/",
		api + "/server/auth/oidc/", api + "/server/auth/ldap", api + "/server/auth/ldap/",
		api + "/server/auth/saml", api + "/server/auth/saml/", api + "/server/auth/check", api + "/server/auth/logout",
	} {
		if path == authPath || strings.HasSuffix(authPath, "/") && strings.HasPrefix(path, authPath) {
			return true
		}
	}
	for _, prefix := range []string{"/static/", "/assets/", "/branding-cache/", "/locales/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	switch path {
	case "/favicon.ico", "/manifest.json", "/sw.js":
		return true
	}
	adminRoot := "/server/" + strings.Trim(cfg.Server.AdminPath, "/")
	if path == adminRoot+"/nodes/add" && r.Method == http.MethodGet {
		return true
	}
	if path == adminRoot+"/nodes/add/join" && r.Method == http.MethodPost {
		return true
	}
	return false
}

func (s *Server) ClusterHeartbeat(ctx context.Context) error {
	if s == nil || s.config == nil || !s.config.Cluster.Enabled || s.db == nil || !isRemoteDatabaseDialect(s.db.Dialect()) || s.clusterRemoved.Load() {
		return nil
	}
	if err := s.refreshClusterSecretVersions(ctx); err != nil {
		return err
	}
	identity, err := s.currentClusterNodeSettings()
	if err != nil {
		return fmt.Errorf("read cluster node identity for heartbeat: %w", err)
	}
	installationVersion, err := s.clusterSecretVersion("installation_secret")
	if err != nil {
		return err
	}
	cookieVersion, err := s.clusterSecretVersion("cookie_signing_key")
	if err != nil {
		return err
	}
	csrfVersion, err := s.clusterSecretVersion("csrf_token_secret")
	if err != nil {
		return err
	}
	learnedVersion := time.Time{}
	if snapshot := s.learnedOrigins.Load(); snapshot != nil {
		for _, observed := range snapshot.observedAt {
			candidate := time.Unix(observed, 0).UTC()
			if candidate.After(learnedVersion) {
				learnedVersion = candidate
			}
		}
	}
	systemInfo := s.clusterHeartbeatSystemInfo(ctx)
	heartbeat := &nodes.Node{
		ID: identity.ID, Version: config.Version(), CommitHash: config.CommitID(), Status: "healthy",
		UptimeSeconds: max(0, int64(time.Since(s.startedAt).Seconds())),
		SystemInfo:    systemInfo, InstallationSecretVersion: installationVersion,
		ServerSecurityEncryptionKeyVersion: s.config.EncryptionKeyVersion,
		CookieSigningKeyVersion:            cookieVersion, CSRFTokenSecretVersion: csrfVersion,
		LearnedOriginsVersion: learnedVersion,
	}
	repository := nodes.NewRepository(s.db)
	updated, err := repository.UpdateClusterHeartbeat(ctx, heartbeat)
	if err != nil {
		return err
	}
	if !updated {
		if _, err := repository.GetByID(ctx, identity.ID); err == nil {
			return nil
		} else if !errors.Is(err, nodes.ErrNodeNotFound) {
			return fmt.Errorf("check cluster node heartbeat row: %w", err)
		}
		primaryValue, found, err := s.db.GetClusterState(ctx, clusterPrimaryState)
		if err != nil {
			return fmt.Errorf("check initial cluster primary: %w", err)
		}
		var primary clusterPrimaryRecord
		if found && json.Unmarshal([]byte(primaryValue), &primary) == nil && primary.NodeID == identity.ID {
			hostname, _ := os.Hostname()
			if hostname == "" || identity.PublicURL == "" {
				return fmt.Errorf("initial cluster primary requires a hostname and public URL")
			}
			now := time.Now().UTC()
			initial := *heartbeat
			initial.Hostname, initial.DisplayName, initial.PublicURL = hostname, identity.DisplayName, identity.PublicURL
			initial.Status, initial.JoinedAt, initial.LastHeartbeat = "healthy", now, now
			if err := repository.Create(ctx, &initial); err != nil {
				if _, readErr := repository.GetByID(ctx, identity.ID); readErr == nil {
					return nil
				}
				return fmt.Errorf("register initial cluster primary: %w", err)
			}
			return nil
		}
		return s.cleanupRemovedClusterNode(ctx)
	}
	return nil
}

func (s *Server) refreshClusterSecretVersions(ctx context.Context) error {
	versions, err := currentClusterSecretVersions(ctx, s.db)
	if err != nil {
		return fmt.Errorf("read current cluster secret versions: %w", err)
	}
	loadedInstallationVersion, err := s.clusterSecretVersion("installation_secret")
	if err != nil || loadedInstallationVersion != versions["installation_secret"] {
		if err := s.reloadInstallationSecretRing(ctx); err != nil {
			return fmt.Errorf("reload installation secret before cluster heartbeat: %w", err)
		}
	}
	if s.authManager == nil || s.adminSessions == nil {
		return fmt.Errorf("refresh cluster cookie signing keys: session managers are unavailable")
	}
	if err := s.authManager.RefreshCookieSigningKeys(); err != nil {
		return fmt.Errorf("refresh user cookie signing keys before cluster heartbeat: %w", err)
	}
	if err := s.adminSessions.RefreshCookieSigningKeys(); err != nil {
		return fmt.Errorf("refresh administrator cookie signing keys before cluster heartbeat: %w", err)
	}
	for name, version := range versions {
		s.recordClusterSecretVersion(name, version)
	}
	return nil
}

func (s *Server) clusterSecretVersion(name string) (int, error) {
	s.clusterSecretVersionsMu.RLock()
	defer s.clusterSecretVersionsMu.RUnlock()
	version, found := s.clusterSecretVersions[name]
	if !found || version < 1 {
		return 0, fmt.Errorf("loaded cluster secret version %q is unavailable", name)
	}
	return version, nil
}

func (s *Server) recordClusterSecretVersion(name string, version int) {
	s.clusterSecretVersionsMu.Lock()
	defer s.clusterSecretVersionsMu.Unlock()
	if s.clusterSecretVersions == nil {
		s.clusterSecretVersions = make(map[string]int)
	}
	s.clusterSecretVersions[name] = version
}

func (s *Server) clusterHeartbeatSystemInfo(ctx context.Context) map[string]any {
	var collected *servermetrics.SystemMetrics
	if s.metricsCollector != nil {
		metrics := s.metricsCollector.GetSystemMetrics()
		collected = &metrics
	}
	info := clusterHeartbeatMetrics(collected)
	started := time.Now()
	databaseStatus := "healthy"
	var latency any = time.Since(started).Milliseconds()
	if err := s.db.Ping(ctx); err != nil {
		databaseStatus = "unavailable"
		latency = nil
	}
	info["database"] = map[string]any{"status": databaseStatus, "latency_ms": latency}
	torStatus := map[string]any{"status": "disabled", "onion_address": nil}
	if s.torManager != nil {
		status := s.torManager.Status()
		state := "unavailable"
		if status.State == "connected" {
			state = "enabled"
		}
		torStatus["status"] = state
		if status.OnionAddress != "" {
			torStatus["onion_address"] = status.OnionAddress
		}
	}
	info["tor"] = torStatus
	return info
}

func clusterHeartbeatMetrics(metrics *servermetrics.SystemMetrics) map[string]any {
	info := map[string]any{"cpu_percent": nil, "memory_used_bytes": nil, "memory_total_bytes": nil, "disk_used_bytes": nil, "disk_total_bytes": nil}
	if metrics == nil {
		return info
	}
	info["cpu_percent"] = metrics.CPUUsagePercent
	info["memory_used_bytes"] = metrics.MemoryUsageBytes
	info["memory_total_bytes"] = metrics.MemoryTotalBytes
	if metrics.DiskTotalBytes > 0 {
		info["disk_used_bytes"] = metrics.DiskUsageBytes
		info["disk_total_bytes"] = metrics.DiskTotalBytes
	}
	return info
}

func (s *Server) cleanupRemovedClusterNode(ctx context.Context) error {
	s.clusterLeaveMu.Lock()
	defer s.clusterLeaveMu.Unlock()
	if s.clusterRemoved.Load() {
		return nil
	}
	if err := writeClusterRemovalMarker(); err != nil {
		return err
	}
	s.clusterRemoved.Store(true)
	committed := false
	defer func() {
		if !committed {
			if err := clearClusterRemovalMarker(); err != nil {
				slog.Error("cluster heartbeat removal marker rollback failed", "error", err)
			}
			s.clusterRemoved.Store(clusterRemovalPending())
		}
	}()
	exported, err := s.preserveClusterDataLocally(ctx)
	if err != nil {
		return err
	}
	defer exported.Cleanup()
	assetRollback, assetCleanup, err := installClusterLeaveAssets(paths.DataDir(), exported.SharedAssets)
	if err != nil {
		if rollbackErr := exported.Rollback(); rollbackErr != nil {
			slog.Error("cluster heartbeat local database rollback failed", "error", rollbackErr)
		}
		return err
	}
	defer assetCleanup()
	defer func() {
		if !committed {
			if err := assetRollback(); err != nil {
				slog.Error("cluster heartbeat asset rollback failed", "error", err)
			}
			if err := exported.Rollback(); err != nil {
				slog.Error("cluster heartbeat local database rollback failed", "error", err)
			}
		}
	}()
	if err := config.ApplyClusterLeaveSQLite(exported.SharedSettings, exported.StandaloneKey, exported.StandaloneSecrets); err != nil {
		return err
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
		if err := s.auditService.LogAction(ctx, 0, "system", "cluster.removed_self_cleanup", "cluster", 0, "cluster membership was revoked; local cluster credentials and PGP key material were removed", true, nil); err != nil {
			slog.Error("removed-node cleanup audit failed", "error", err)
		}
	}
	committed = true
	s.clusterLeavePending = true
	select {
	case s.updateRestartChannel <- struct{}{}:
	default:
	}
	return nil
}

type clusterPrimaryLeaveStore interface {
	GetClusterState(context.Context, string) (string, bool, error)
	CompareAndSetClusterState(context.Context, string, string, string) (bool, error)
	DeleteClusterStateIfValue(context.Context, string, string) (bool, error)
}

func handoffClusterPrimary(ctx context.Context, store clusterPrimaryLeaveStore, registered []*nodes.Node, departingID string, now time.Time) error {
	if store == nil || strings.TrimSpace(departingID) == "" {
		return fmt.Errorf("cluster primary handoff is unavailable")
	}
	for attempt := 0; attempt < 8; attempt++ {
		state, found, err := store.GetClusterState(ctx, clusterPrimaryState)
		if err != nil {
			return fmt.Errorf("read primary before node removal: %w", err)
		}
		if !found {
			return nil
		}
		var current clusterPrimaryRecord
		if err := json.Unmarshal([]byte(state), &current); err != nil || current.NodeID == "" || current.Epoch == 0 {
			return fmt.Errorf("recorded primary is invalid before node removal")
		}
		if current.NodeID != departingID {
			return nil
		}
		var candidate *nodes.Node
		for _, node := range registered {
			if node == nil || node.ID == departingID || node.Status != "healthy" || node.LastHeartbeat.IsZero() || !node.LastHeartbeat.After(now.Add(-90*time.Second)) {
				continue
			}
			if candidate == nil || node.ID < candidate.ID {
				candidate = node
			}
		}
		if candidate == nil {
			deleted, err := store.DeleteClusterStateIfValue(ctx, clusterPrimaryState, state)
			if err != nil {
				return fmt.Errorf("remove primary record before last-node departure: %w", err)
			}
			if deleted {
				return nil
			}
			continue
		}
		next := clusterPrimaryRecord{NodeID: candidate.ID, Epoch: current.Epoch + 1}
		encoded, err := json.Marshal(next)
		if err != nil {
			return fmt.Errorf("encode next cluster primary: %w", err)
		}
		changed, err := store.CompareAndSetClusterState(ctx, clusterPrimaryState, state, string(encoded))
		if err != nil {
			return fmt.Errorf("hand off cluster primary: %w", err)
		}
		if changed {
			return nil
		}
	}
	return fmt.Errorf("cluster primary changed repeatedly during node removal")
}

type clusterTable struct {
	schema string
	name   string
}

type clusterReadQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Server) preserveClusterDataLocally(ctx context.Context) (clusterLeaveExport, error) {
	if s.db == nil || !isRemoteDatabaseDialect(s.db.Dialect()) {
		return clusterLeaveExport{}, fmt.Errorf("cluster leave requires a connected remote database")
	}
	standaloneKey, err := config.GenerateEncryptionKey()
	if err != nil {
		return clusterLeaveExport{}, fmt.Errorf("generate standalone encryption key: %w", err)
	}
	root, err := clusterLeaveTempRoot()
	if err != nil {
		return clusterLeaveExport{}, err
	}
	run, err := os.MkdirTemp(root, paths.InternalName+"-leave-")
	if err != nil {
		return clusterLeaveExport{}, fmt.Errorf("create temporary local database directory: %w", err)
	}
	cleanup := func() {
		if err := os.RemoveAll(run); err != nil {
			slog.Warn("cluster leave temporary data cleanup failed", "error", err)
		}
	}
	if err := os.Chmod(run, 0o700); err != nil {
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("secure temporary local database directory: %w", err)
	}
	serverPath := filepath.Join(run, database.ServerDatabase)
	archivePath := filepath.Join(run, "remote-cluster-data.db")
	local, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", Driver: "sqlite", DSN: serverPath, MaxConns: 4, MaxIdleConn: 1,
	})
	if err != nil {
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("create local SQLite stores: %w", err)
	}
	archive, err := database.OpenSQLiteStore(archivePath, 1)
	if err != nil {
		_ = local.Close()
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("create remote data archive: %w", err)
	}
	if err := initializeClusterLeaveArchive(ctx, archive); err != nil {
		_ = archive.Close()
		_ = local.Close()
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("initialize remote data archive: %w", err)
	}
	var sharedSettings, sharedAssets, standaloneSecrets map[string]string
	err = s.db.WithPrimarySession(ctx, func(sessionCtx context.Context, connection *sql.Conn) error {
		sourceTx, err := connection.BeginTx(sessionCtx, &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: true})
		if err != nil {
			return fmt.Errorf("begin consistent cluster leave snapshot: %w", err)
		}
		defer func() { _ = sourceTx.Rollback() }()
		sharedSettings, sharedAssets, err = readClusterSharedSettings(sessionCtx, sourceTx, s.db.Dialect())
		if err != nil {
			return err
		}
		standaloneSecrets, err = exportClusterLeaveSecrets(sessionCtx, sourceTx, s.db.Dialect(), s.config.EncryptionKey, standaloneKey)
		if err != nil {
			return fmt.Errorf("export shared secrets for standalone mode: %w", err)
		}
		if err := copyClusterDatabase(sessionCtx, sourceTx, s.db.Dialect(), local, archive); err != nil {
			return fmt.Errorf("copy cluster data into local SQLite stores: %w", err)
		}
		if err := sourceTx.Commit(); err != nil {
			return fmt.Errorf("finish consistent cluster leave snapshot: %w", err)
		}
		return nil
	})
	if err != nil {
		_ = archive.Close()
		_ = local.Close()
		cleanup()
		return clusterLeaveExport{}, err
	}
	if err := reencryptClusterLeaveData(ctx, local, s.config.EncryptionKey, standaloneKey); err != nil {
		_ = archive.Close()
		_ = local.Close()
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("re-encrypt standalone SQLite data: %w", err)
	}
	if err := verifyClusterSQLiteDatabase(ctx, local); err != nil {
		_ = archive.Close()
		_ = local.Close()
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("verify local SQLite stores: %w", err)
	}
	report, err := clusterLeaveReportForDatabase(ctx, local)
	if err != nil {
		_ = archive.Close()
		_ = local.Close()
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("build cluster leave report: %w", err)
	}
	if err := verifyClusterLeaveArchive(ctx, archive); err != nil {
		_ = archive.Close()
		_ = local.Close()
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("verify remote data archive: %w", err)
	}
	if err := archive.Close(); err != nil {
		_ = local.Close()
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("close remote data archive: %w", err)
	}
	if err := local.Close(); err != nil {
		cleanup()
		return clusterLeaveExport{}, fmt.Errorf("close staged SQLite stores: %w", err)
	}
	staged := clusterLeaveStore{
		server:  serverPath,
		users:   filepath.Join(run, database.UsersDatabase),
		archive: archivePath,
		root:    run,
	}
	rollback, err := installClusterLeaveStores(staged)
	if err != nil {
		cleanup()
		return clusterLeaveExport{}, err
	}
	return clusterLeaveExport{
		Rollback: rollback, Cleanup: cleanup, StandaloneKey: standaloneKey,
		StandaloneSecrets: standaloneSecrets, SharedSettings: sharedSettings, SharedAssets: sharedAssets,
		Report: report,
	}, nil
}

func clusterLeaveReportForDatabase(ctx context.Context, db *database.Database) (clusterLeaveReport, error) {
	tables, err := listSQLiteTablesForDatabase(ctx, db)
	if err != nil {
		return clusterLeaveReport{}, err
	}
	report := clusterLeaveReport{
		Exported: make([]clusterLeaveExportedTable, 0, len(tables)),
		Excluded: []clusterLeaveExcludedTable{
			{Table: "srv_config", Destination: "file"},
			{Table: "srv_config_meta", Destination: "file"},
			{Table: "srv_secrets", Destination: "file"},
			{Table: "srv_nodes", Destination: "none"},
			{Table: "srv_cluster_join_tokens", Destination: "none"},
			{Table: "srv_cluster_state", Destination: "none"},
			{Table: "srv_outbox", Destination: "none"},
			{Table: "srv_replica_acks", Destination: "none"},
		},
	}
	for _, table := range tables {
		var count int64
		query := "SELECT COUNT(*) FROM " + quoteSQLiteClusterIdentifier(table.name)
		if err := db.ReadSQLiteFile(ctx, sqliteFileForClusterTable(table), func(q database.ReadQuerier) error {
			return q.QueryRow(query).Scan(&count)
		}); err != nil {
			return clusterLeaveReport{}, fmt.Errorf("count local table %s.%s: %w", table.schema, table.name, err)
		}
		report.Exported = append(report.Exported, clusterLeaveExportedTable{Table: table.name, Rows: count})
	}
	return report, nil
}

func quoteSQLiteClusterIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}

func sqliteFileForClusterTable(table clusterTable) string {
	if table.schema == "users" {
		return database.UsersDatabase
	}
	return database.ServerDatabase
}

func isClusterLeaveExcludedTable(table string) bool {
	switch strings.ToLower(table) {
	case "srv_nodes", "srv_cluster_join_tokens", "srv_cluster_state", "srv_outbox", "srv_replica_acks", "srv_secrets":
		return true
	default:
		return false
	}
}

func encodeClusterLeaveSuccess(result clusterLeaveSuccess) (string, error) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if err := json.NewEncoder(writer).Encode(result); err != nil {
		_ = writer.Close()
		return "", fmt.Errorf("encode cluster leave report: %w", err)
	}
	if err := writer.Close(); err != nil {
		return "", fmt.Errorf("compress cluster leave report: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(compressed.Bytes()), nil
}

func decodeClusterLeaveSuccess(encoded string) (clusterLeaveSuccess, error) {
	if len(encoded) == 0 || len(encoded) > 48*1024 {
		return clusterLeaveSuccess{}, fmt.Errorf("cluster leave report size is invalid")
	}
	compressed, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return clusterLeaveSuccess{}, fmt.Errorf("decode cluster leave report: %w", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return clusterLeaveSuccess{}, fmt.Errorf("open cluster leave report: %w", err)
	}
	defer func() { _ = reader.Close() }()
	var result clusterLeaveSuccess
	decoder := json.NewDecoder(io.LimitReader(reader, 1024*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return clusterLeaveSuccess{}, fmt.Errorf("parse cluster leave report: %w", err)
	}
	if result.NodeID == "" || !clusterNodeIDPattern.MatchString(result.NodeID) || result.Mode != "standalone" || len(result.Exported) > 512 || len(result.Excluded) > 32 {
		return clusterLeaveSuccess{}, fmt.Errorf("cluster leave report fields are invalid")
	}
	for _, table := range result.Exported {
		if strings.TrimSpace(table.Table) == "" || table.Rows < 0 {
			return clusterLeaveSuccess{}, fmt.Errorf("cluster leave report exported table is invalid")
		}
	}
	for _, table := range result.Excluded {
		if strings.TrimSpace(table.Table) == "" || (table.Destination != "file" && table.Destination != "none") {
			return clusterLeaveSuccess{}, fmt.Errorf("cluster leave report excluded table is invalid")
		}
	}
	return result, nil
}

func exportClusterLeaveSecrets(ctx context.Context, source clusterReadQueryer, dialect, oldKey, newKey string) (map[string]string, error) {
	if source == nil || strings.TrimSpace(oldKey) == "" || strings.TrimSpace(newKey) == "" || oldKey == newKey {
		return nil, fmt.Errorf("cluster secret export keys are unavailable")
	}
	table, err := database.ResolveTableName(dialect, "secrets")
	if err != nil {
		return nil, fmt.Errorf("resolve shared secret table: %w", err)
	}
	quotedTable, err := quoteClusterRemoteIdentifier(dialect, table)
	if err != nil {
		return nil, err
	}
	keyColumn := `"key"`
	switch strings.ToLower(strings.TrimSpace(dialect)) {
	case "mysql", "mariadb":
		keyColumn = "`key`"
	case "mssql", "sqlserver":
		keyColumn = "[key]"
	}
	rows, err := source.QueryContext(ctx, "SELECT "+keyColumn+", value_enc FROM "+quotedTable+" ORDER BY "+keyColumn)
	if err != nil {
		return nil, fmt.Errorf("read shared secrets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	values := make(map[string]string)
	for rows.Next() {
		var name, encrypted string
		if err := rows.Scan(&name, &encrypted); err != nil {
			return nil, fmt.Errorf("scan shared secret: %w", err)
		}
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("shared secret key is invalid")
		}
		canonical := strings.TrimPrefix(name, "server.")
		if canonical == "security.encryption_key" {
			return nil, fmt.Errorf("shared secret table contains the cluster encryption key")
		}
		if canonical == "security.encryption_key_version" || canonical == "db.password" || canonical == "db.token" || canonical == "db.url" {
			continue
		}
		if _, exists := values[name]; exists {
			return nil, fmt.Errorf("duplicate shared secret key")
		}
		plaintext, err := config.DecryptSensitiveValue(encrypted, oldKey, name)
		if err != nil {
			return nil, fmt.Errorf("decrypt shared secret %q: %w", name, err)
		}
		values[name], err = config.EncryptSensitiveValue(plaintext, newKey, name)
		if err != nil {
			return nil, fmt.Errorf("encrypt shared secret %q: %w", name, err)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read shared secrets: %w", err)
	}
	return values, rows.Close()
}

func reencryptClusterLeaveData(ctx context.Context, local *database.Database, oldKey, newKey string) error {
	if local == nil || strings.TrimSpace(oldKey) == "" || strings.TrimSpace(newKey) == "" || oldKey == newKey {
		return fmt.Errorf("cluster leave encryption keys are unavailable")
	}
	credentials := credential.NewService(credential.NewRepositoryWithDatabase(local), oldKey)
	if err := credentials.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt user and project credentials: %w", err)
	}
	connections := infrastructure.NewService(local, oldKey, local.Dialect())
	if err := connections.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt infrastructure credentials: %w", err)
	}
	notifications := notification.NewDatabaseSQLRepository(local, oldKey)
	if err := notifications.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt notification credentials: %w", err)
	}
	userTOTP, err := user.NewTOTPService(local, oldKey)
	if err != nil {
		return fmt.Errorf("initialize user MFA re-encryption: %w", err)
	}
	if err := userTOTP.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt user MFA: %w", err)
	}
	adminService := admin.NewService(local, user.NewService(local), admin.NewSetupTokenStore(paths.ConfigDir()))
	adminService.SetEncryptionKey(oldKey)
	if err := adminService.ReencryptTOTPAtRest(ctx, oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt administrator MFA: %w", err)
	}
	reports, err := securityreport.NewService(securityreport.NewSQLRepositoryWithDatabase(local), oldKey)
	if err != nil {
		return fmt.Errorf("initialize security report re-encryption: %w", err)
	}
	if err := reports.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt security reports: %w", err)
	}
	if err := local.ReencryptPrivacyCleanupReferences(ctx, oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt privacy cleanup references: %w", err)
	}
	if err := privacy.ReencryptExportFiles(ctx, local, filepath.Join(paths.DataDir(), "exports"), oldKey, newKey); err != nil {
		return fmt.Errorf("re-encrypt personal-data exports: %w", err)
	}
	return nil
}

func clusterLeaveTempRoot() (string, error) {
	base := strings.TrimSpace(os.Getenv("TMPDIR"))
	if base == "" {
		home := strings.TrimSpace(os.Getenv("HOME"))
		if home == "" {
			return "", fmt.Errorf("HOME is required for the project temporary directory")
		}
		base = filepath.Join(home, ".local", "tmp")
	}
	root := filepath.Join(base, paths.ProjectOrg, paths.InternalName, "runs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create project temporary directory: %w", err)
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("project temporary directory is unsafe")
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return "", fmt.Errorf("secure project temporary directory: %w", err)
	}
	return root, nil
}

func initializeClusterLeaveArchive(ctx context.Context, archive *database.SQLiteStore) error {
	if archive == nil {
		return fmt.Errorf("remote data archive is unavailable")
	}
	return archive.Write(ctx, func(tx *sql.Tx) error {
		for _, statement := range []string{
			`CREATE TABLE cluster_leave_tables (source_schema TEXT NOT NULL, source_table TEXT NOT NULL, columns_json TEXT NOT NULL, row_count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (source_schema, source_table))`,
			`CREATE TABLE cluster_leave_rows (source_schema TEXT NOT NULL, source_table TEXT NOT NULL, row_number INTEGER NOT NULL, values_json TEXT NOT NULL, PRIMARY KEY (source_schema, source_table, row_number))`,
		} {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("create archive schema: %w", err)
			}
		}
		return nil
	})
}

func copyClusterDatabase(ctx context.Context, source clusterReadQueryer, sourceDialect string, destination *database.Database, archive *database.SQLiteStore) error {
	if source == nil || destination == nil {
		return fmt.Errorf("source or destination database is unavailable")
	}
	if archive == nil {
		return fmt.Errorf("remote data archive is unavailable")
	}
	tables, err := listSQLiteTablesForDatabase(ctx, destination)
	if err != nil {
		return err
	}
	sourceTables, err := listRemoteClusterTables(ctx, source, sourceDialect)
	if err != nil {
		return err
	}
	targets := make(map[string]clusterTable, len(tables))
	for _, table := range tables {
		physical, err := database.ResolveTableName(sourceDialect, table.name)
		if err != nil {
			return fmt.Errorf("resolve remote table for local %s.%s: %w", table.schema, table.name, err)
		}
		key, err := clusterRemoteTableKey(sourceDialect, physical)
		if err != nil {
			return err
		}
		if _, exists := targets[key]; exists {
			return fmt.Errorf("multiple local tables map to remote table %q", physical)
		}
		targets[key] = table
	}
	configTable, err := database.ResolveTableName(sourceDialect, "config")
	if err != nil {
		return fmt.Errorf("resolve remote shared settings table: %w", err)
	}
	configMetaTable, err := database.ResolveTableName(sourceDialect, "config_meta")
	if err != nil {
		return fmt.Errorf("resolve remote config metadata table: %w", err)
	}
	configKey, err := clusterRemoteTableKey(sourceDialect, configTable)
	if err != nil {
		return err
	}
	configMetaKey, err := clusterRemoteTableKey(sourceDialect, configMetaTable)
	if err != nil {
		return err
	}
	matched := make(map[string]clusterTable, len(targets))
	remoteByKey := make(map[string]clusterTable, len(sourceTables))
	var unmappedRemote []string
	archiveTables := append([]clusterTable(nil), sourceTables...)
	for _, sourceTable := range sourceTables {
		physical := remoteClusterPhysicalTable(sourceDialect, sourceTable)
		key, err := clusterRemoteTableKey(sourceDialect, physical)
		if err != nil {
			return err
		}
		remoteByKey[key] = sourceTable
		if target, ok := targets[key]; ok {
			matched[key] = target
			continue
		}
		if key == configKey || key == configMetaKey || isClusterLeaveExcludedTable(key) {
			continue
		}
		unmappedRemote = append(unmappedRemote, physical)
	}
	for key, table := range targets {
		if _, ok := matched[key]; !ok {
			return fmt.Errorf("local SQLite table %s.%s has no remote source table", table.schema, table.name)
		}
	}
	for _, table := range archiveTables {
		if err := archiveClusterTable(ctx, source, sourceDialect, archive, table); err != nil {
			return fmt.Errorf("archive remote table %s.%s: %w", table.schema, table.name, err)
		}
	}
	if err := verifyClusterLeaveArchive(ctx, archive); err != nil {
		return fmt.Errorf("verify archived snapshot: %w", err)
	}
	if len(unmappedRemote) != 0 {
		return fmt.Errorf("remote application tables have no registered SQLite target: %s", strings.Join(unmappedRemote, ", "))
	}
	orderedTables, err := orderClusterTablesForImport(ctx, destination, tables)
	if err != nil {
		return err
	}
	for _, table := range orderedTables {
		physical, err := database.ResolveTableName(sourceDialect, table.name)
		if err != nil {
			return fmt.Errorf("resolve remote table for local %s.%s: %w", table.schema, table.name, err)
		}
		key, err := clusterRemoteTableKey(sourceDialect, physical)
		if err != nil {
			return err
		}
		remoteTable, ok := remoteByKey[key]
		if !ok {
			return fmt.Errorf("remote source for local table %s.%s is missing", table.schema, table.name)
		}
		if err := importArchivedClusterTable(ctx, archive, destination, table, remoteTable.schema, remoteTable.name); err != nil {
			return fmt.Errorf("import table %s.%s: %w", table.schema, table.name, err)
		}
	}
	return nil
}

type clusterArchiveColumn struct {
	Name         string `json:"name"`
	DatabaseType string `json:"database_type"`
	ScanType     string `json:"scan_type"`
	Nullable     bool   `json:"nullable"`
	HasNullable  bool   `json:"has_nullable"`
	Length       int64  `json:"length"`
	HasLength    bool   `json:"has_length"`
	Precision    int64  `json:"precision"`
	Scale        int64  `json:"scale"`
	HasPrecision bool   `json:"has_precision"`
}

type clusterArchiveValue struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func archiveClusterTable(ctx context.Context, source clusterReadQueryer, dialect string, archive *database.SQLiteStore, table clusterTable) error {
	physical := remoteClusterPhysicalTable(dialect, table)
	quotedSource, err := quoteClusterRemoteIdentifier(dialect, physical)
	if err != nil {
		return err
	}
	rows, err := source.QueryContext(ctx, "SELECT * FROM "+quotedSource)
	if err != nil {
		return fmt.Errorf("read source rows: %w", err)
	}
	columns, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		return err
	}
	columnTypes, err := rows.ColumnTypes()
	if err != nil {
		_ = rows.Close()
		return err
	}
	if len(columns) == 0 || len(columnTypes) != len(columns) {
		_ = rows.Close()
		return fmt.Errorf("source table has no readable columns")
	}
	metadata := make([]clusterArchiveColumn, len(columns))
	for index, column := range columnTypes {
		metadata[index].Name = columns[index]
		metadata[index].DatabaseType = column.DatabaseTypeName()
		if column.ScanType() != nil {
			metadata[index].ScanType = column.ScanType().String()
		}
		metadata[index].Nullable, metadata[index].HasNullable = column.Nullable()
		metadata[index].Length, metadata[index].HasLength = column.Length()
		metadata[index].Precision, metadata[index].Scale, metadata[index].HasPrecision = column.DecimalSize()
	}
	columnsJSON, err := json.Marshal(metadata)
	if err != nil {
		_ = rows.Close()
		return err
	}
	if err := archive.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO cluster_leave_tables (source_schema, source_table, columns_json, row_count) VALUES (?, ?, ?, 0)`, table.schema, table.name, string(columnsJSON))
		return err
	}); err != nil {
		_ = rows.Close()
		return fmt.Errorf("record source table metadata: %w", err)
	}
	destinations := make([]any, len(columns))
	values := make([]any, len(columns))
	for index := range destinations {
		destinations[index] = &values[index]
	}
	var rowNumber int64
	const importBatchSize = 500
	batch := make([]string, 0, importBatchSize)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		start := rowNumber - int64(len(batch))
		if err := archive.Write(ctx, func(tx *sql.Tx) error {
			for index, rowJSON := range batch {
				archivedNumber := start + int64(index) + 1
				if _, err := tx.ExecContext(ctx, `INSERT INTO cluster_leave_rows (source_schema, source_table, row_number, values_json) VALUES (?, ?, ?, ?)`, table.schema, table.name, archivedNumber, rowJSON); err != nil {
					return fmt.Errorf("write archived row %d: %w", archivedNumber, err)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		batch = batch[:0]
		return nil
	}
	for rows.Next() {
		if err := rows.Scan(destinations...); err != nil {
			_ = rows.Close()
			return err
		}
		encoded := make([]clusterArchiveValue, len(values))
		for index, value := range values {
			encoded[index], err = encodeClusterArchiveValue(value)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("encode column %q: %w", columns[index], err)
			}
		}
		rowJSON, err := json.Marshal(encoded)
		if err != nil {
			_ = rows.Close()
			return err
		}
		batch = append(batch, string(rowJSON))
		rowNumber++
		if len(batch) == importBatchSize {
			if err := flush(); err != nil {
				_ = rows.Close()
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	var sourceCount int64
	if err := source.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+quotedSource).Scan(&sourceCount); err != nil {
		return fmt.Errorf("count source rows: %w", err)
	}
	if rowNumber != sourceCount {
		return fmt.Errorf("archive row-count verification failed (source=%d archived=%d)", sourceCount, rowNumber)
	}
	if err := archive.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE cluster_leave_tables SET row_count = ? WHERE source_schema = ? AND source_table = ?`, rowNumber, table.schema, table.name)
		return err
	}); err != nil {
		return fmt.Errorf("record archived row count: %w", err)
	}
	return nil
}

func encodeClusterArchiveValue(value any) (clusterArchiveValue, error) {
	switch typed := value.(type) {
	case nil:
		return clusterArchiveValue{Type: "null"}, nil
	case bool:
		return clusterArchiveValue{Type: "bool", Value: strconv.FormatBool(typed)}, nil
	case int64:
		return clusterArchiveValue{Type: "int64", Value: strconv.FormatInt(typed, 10)}, nil
	case float64:
		return clusterArchiveValue{Type: "float64", Value: strconv.FormatFloat(typed, 'g', -1, 64)}, nil
	case []byte:
		return clusterArchiveValue{Type: "bytes", Value: base64.StdEncoding.EncodeToString(typed)}, nil
	case string:
		return clusterArchiveValue{Type: "string", Value: typed}, nil
	case time.Time:
		return clusterArchiveValue{Type: "time", Value: typed.Format(time.RFC3339Nano)}, nil
	default:
		return clusterArchiveValue{}, fmt.Errorf("unsupported database value type %T", value)
	}
}

func verifyClusterLeaveArchive(ctx context.Context, archive *database.SQLiteStore) error {
	if archive == nil {
		return fmt.Errorf("remote data archive is unavailable")
	}
	return archive.Read(ctx, func(q database.ReadQuerier) error {
		var integrity string
		if err := q.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil {
			return err
		}
		if integrity != "ok" {
			return fmt.Errorf("integrity check: %s", integrity)
		}
		var mismatch int
		if err := q.QueryRow(`SELECT COUNT(*) FROM cluster_leave_tables AS t WHERE t.row_count != (SELECT COUNT(*) FROM cluster_leave_rows AS r WHERE r.source_schema = t.source_schema AND r.source_table = t.source_table)`).Scan(&mismatch); err != nil {
			return err
		}
		if mismatch != 0 {
			return fmt.Errorf("%d archived table row counts differ", mismatch)
		}
		return nil
	})
}

func listRemoteClusterTables(ctx context.Context, source clusterReadQueryer, dialect string) ([]clusterTable, error) {
	var query string
	switch strings.ToLower(strings.TrimSpace(dialect)) {
	case "sqlite", "libsql", "turso":
		query = "SELECT 'main', name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
	case "postgres", "postgresql":
		query = "SELECT table_schema, table_name FROM information_schema.tables WHERE table_type = 'BASE TABLE' AND table_schema = current_schema() ORDER BY table_name"
	case "mysql", "mariadb":
		query = "SELECT table_schema, table_name FROM information_schema.tables WHERE table_type = 'BASE TABLE' AND table_schema = DATABASE() ORDER BY table_name"
	case "mssql", "sqlserver":
		query = "SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE = 'BASE TABLE' AND TABLE_SCHEMA = 'dbo' ORDER BY TABLE_NAME"
	default:
		return nil, fmt.Errorf("unsupported remote database dialect %q", dialect)
	}
	rows, err := source.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list remote database tables: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Warn("close remote table inventory rows", "error", err)
		}
	}()
	var tables []clusterTable
	for rows.Next() {
		var table clusterTable
		if err := rows.Scan(&table.schema, &table.name); err != nil {
			return nil, fmt.Errorf("read remote table inventory: %w", err)
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read remote table inventory: %w", err)
	}
	return tables, nil
}

func remoteClusterPhysicalTable(dialect string, table clusterTable) string {
	if strings.EqualFold(dialect, "mssql") || strings.EqualFold(dialect, "sqlserver") {
		return table.schema + "." + table.name
	}
	return table.name
}

func clusterRemoteTableKey(dialect, physical string) (string, error) {
	quotedParts := strings.Split(physical, ".")
	if strings.EqualFold(strings.TrimSpace(dialect), "mssql") || strings.EqualFold(strings.TrimSpace(dialect), "sqlserver") {
		if len(quotedParts) != 2 || !strings.EqualFold(quotedParts[0], "dbo") {
			return "", fmt.Errorf("remote table %q is outside the supported dbo schema", physical)
		}
		return strings.ToLower(quotedParts[1]), nil
	}
	if len(quotedParts) != 1 || quotedParts[0] == "" {
		return "", fmt.Errorf("invalid remote table identifier %q", physical)
	}
	return strings.ToLower(quotedParts[0]), nil
}

func readClusterSharedSettings(ctx context.Context, source clusterReadQueryer, dialect string) (map[string]string, map[string]string, error) {
	physical, err := database.ResolveTableName(dialect, "config")
	if err != nil {
		return nil, nil, fmt.Errorf("resolve remote shared settings table: %w", err)
	}
	quoted, err := quoteClusterRemoteIdentifier(dialect, physical)
	if err != nil {
		return nil, nil, err
	}
	rows, err := source.QueryContext(ctx, "SELECT key, value FROM "+quoted+" ORDER BY key")
	if err != nil {
		return nil, nil, fmt.Errorf("read current remote shared settings: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Warn("close remote shared settings rows", "error", err)
		}
	}()
	settings := make(map[string]string)
	assets := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, nil, fmt.Errorf("read remote shared setting: %w", err)
		}
		if strings.HasPrefix(key, "assets.") {
			assets[key] = value
			continue
		}
		settings[key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("read remote shared settings: %w", err)
	}
	return settings, assets, nil
}

func listSQLiteTablesForDatabase(ctx context.Context, db *database.Database) ([]clusterTable, error) {
	var tables []clusterTable
	for _, target := range []struct{ file, schema string }{{database.ServerDatabase, "main"}, {database.UsersDatabase, "users"}} {
		if err := db.ReadSQLiteFile(ctx, target.file, func(q database.ReadQuerier) error {
			rows, err := q.Query("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
			if err != nil {
				return fmt.Errorf("list local %s tables: %w", target.schema, err)
			}
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					_ = rows.Close()
					return err
				}
				tables = append(tables, clusterTable{schema: target.schema, name: name})
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			return rows.Close()
		}); err != nil {
			return nil, err
		}
	}
	sort.Slice(tables, func(i, j int) bool {
		if tables[i].schema == tables[j].schema {
			return tables[i].name < tables[j].name
		}
		return tables[i].schema < tables[j].schema
	})
	return tables, nil
}

func orderClusterTablesForImport(ctx context.Context, db *database.Database, tables []clusterTable) ([]clusterTable, error) {
	byName := make(map[string]clusterTable, len(tables))
	for _, table := range tables {
		byName[strings.ToLower(table.schema+"."+table.name)] = table
	}
	dependencies := make(map[string][]string, len(tables))
	for key, table := range byName {
		if err := db.ReadSQLiteFile(ctx, sqliteFileForClusterTable(table), func(q database.ReadQuerier) error {
			rows, err := q.Query("PRAGMA foreign_key_list(" + quoteSQLiteClusterIdentifier(table.name) + ")")
			if err != nil {
				return fmt.Errorf("inspect foreign keys for %s.%s: %w", table.schema, table.name, err)
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var id, sequence int
				var parent, from, to, onUpdate, onDelete, match string
				if err := rows.Scan(&id, &sequence, &parent, &from, &to, &onUpdate, &onDelete, &match); err != nil {
					return err
				}
				parentKey := strings.ToLower(table.schema + "." + parent)
				if _, exists := byName[parentKey]; exists {
					dependencies[key] = append(dependencies[key], parentKey)
				}
			}
			return rows.Err()
		}); err != nil {
			return nil, err
		}
	}
	keys := make([]string, 0, len(byName))
	for key := range byName {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	state := make(map[string]uint8, len(keys))
	ordered := make([]clusterTable, 0, len(tables))
	var visit func(string) error
	visit = func(key string) error {
		if state[key] == 2 {
			return nil
		}
		if state[key] == 1 {
			return fmt.Errorf("local SQLite foreign-key cycle includes %s", key)
		}
		state[key] = 1
		for _, parent := range dependencies[key] {
			if err := visit(parent); err != nil {
				return err
			}
		}
		state[key] = 2
		ordered = append(ordered, byName[key])
		return nil
	}
	for _, key := range keys {
		if err := visit(key); err != nil {
			return nil, err
		}
	}
	return ordered, nil
}

func sqliteTableColumnsForDatabase(ctx context.Context, db *database.Database, table clusterTable) ([]string, error) {
	var columns []string
	err := db.ReadSQLiteFile(ctx, sqliteFileForClusterTable(table), func(q database.ReadQuerier) error {
		rows, err := q.Query("PRAGMA table_info(" + quoteSQLiteClusterIdentifier(table.name) + ")")
		if err != nil {
			return fmt.Errorf("read local table columns: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, dataType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return err
			}
			columns = append(columns, name)
		}
		return rows.Err()
	})
	return columns, err
}

func importArchivedClusterTable(ctx context.Context, archive *database.SQLiteStore, destination *database.Database, table clusterTable, remoteSchema, remoteTable string) error {
	var columnJSON string
	var expected int64
	if err := archive.Read(ctx, func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT columns_json, row_count FROM cluster_leave_tables WHERE source_schema = ? AND source_table = ?`, remoteSchema, remoteTable).Scan(&columnJSON, &expected)
	}); err != nil {
		return fmt.Errorf("read archived table metadata: %w", err)
	}
	var metadata []clusterArchiveColumn
	if err := json.Unmarshal([]byte(columnJSON), &metadata); err != nil {
		return fmt.Errorf("decode archived table metadata: %w", err)
	}
	columns := make([]string, len(metadata))
	for index, column := range metadata {
		columns[index] = column.Name
	}
	localColumns, err := sqliteTableColumnsForDatabase(ctx, destination, table)
	if err != nil {
		return err
	}
	if !sameColumnNames(columns, localColumns) {
		return fmt.Errorf("source and local table columns differ")
	}
	if table.name == "server_roles" {
		if err := destination.WriteForTable(ctx, table.name, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM server_roles WHERE builtin = 1`)
			return err
		}); err != nil {
			return fmt.Errorf("clear local built-in role seeds before import: %w", err)
		}
	}
	if table.name == "account_lockout_migrations" {
		if err := destination.WriteForTable(ctx, table.name, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM account_lockout_migrations`)
			return err
		}); err != nil {
			return fmt.Errorf("clear local lockout migration state before import: %w", err)
		}
	}
	var existing int64
	if err := destination.ReadSQLiteFile(ctx, sqliteFileForClusterTable(table), func(q database.ReadQuerier) error {
		return q.QueryRow("SELECT COUNT(*) FROM " + quoteSQLiteClusterIdentifier(table.name)).Scan(&existing)
	}); err != nil {
		return fmt.Errorf("count staged destination rows: %w", err)
	}
	if existing != 0 {
		return fmt.Errorf("staged destination table already contains %d rows", existing)
	}
	quotedColumns := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	for index, column := range columns {
		quotedColumns[index] = quoteSQLiteClusterIdentifier(column)
		placeholders[index] = "?"
	}
	statement := "INSERT INTO " + quoteSQLiteClusterIdentifier(table.name) + " (" + strings.Join(quotedColumns, ",") + ") VALUES (" + strings.Join(placeholders, ",") + ")"
	var lastRow int64
	var haveLastRow bool
	var imported int64
	for {
		batch, err := readClusterLeaveArchiveBatch(ctx, archive, remoteSchema, remoteTable, lastRow, 500)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			break
		}
		values := make([][]any, len(batch))
		expectedRow := batch[0].Number
		if haveLastRow {
			expectedRow = lastRow + 1
		}
		for rowIndex, row := range batch {
			if row.Number != expectedRow {
				return fmt.Errorf("archived row sequence gap at %d: got %d", expectedRow, row.Number)
			}
			expectedRow++
			var encoded []clusterArchiveValue
			if err := json.Unmarshal([]byte(row.Values), &encoded); err != nil {
				return fmt.Errorf("decode archived row %d: %w", row.Number, err)
			}
			if len(encoded) != len(metadata) {
				return fmt.Errorf("archived row %d has %d values for %d columns", row.Number, len(encoded), len(metadata))
			}
			values[rowIndex] = make([]any, len(encoded))
			for columnIndex, value := range encoded {
				decoded, err := decodeClusterArchiveValue(value)
				if err != nil {
					return fmt.Errorf("decode archived row %d column %q: %w", row.Number, columns[columnIndex], err)
				}
				if raw, ok := decoded.([]byte); ok && !clusterBinaryType(metadata[columnIndex].DatabaseType) {
					decoded = string(raw)
				}
				values[rowIndex][columnIndex] = decoded
			}
		}
		if err := destination.WriteImportBatchForTable(ctx, table.name, len(batch), func(tx *sql.Tx) error {
			for _, row := range values {
				if _, err := tx.ExecContext(ctx, statement, row...); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return fmt.Errorf("write local batch: %w", err)
		}
		lastRow = batch[len(batch)-1].Number
		haveLastRow = true
		imported += int64(len(batch))
		runtime.Gosched()
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	var actual int64
	if err := destination.ReadSQLiteFile(ctx, sqliteFileForClusterTable(table), func(q database.ReadQuerier) error {
		return q.QueryRow("SELECT COUNT(*) FROM " + quoteSQLiteClusterIdentifier(table.name)).Scan(&actual)
	}); err != nil {
		return fmt.Errorf("count imported rows: %w", err)
	}
	if imported != expected || actual != expected {
		return fmt.Errorf("row-count verification failed (snapshot=%d imported=%d local=%d)", expected, imported, actual)
	}
	return nil
}

type clusterLeaveArchivedRow struct {
	Number int64
	Values string
}

func readClusterLeaveArchiveBatch(ctx context.Context, archive *database.SQLiteStore, schema, table string, after int64, limit int) ([]clusterLeaveArchivedRow, error) {
	batch := make([]clusterLeaveArchivedRow, 0, limit)
	err := archive.Read(ctx, func(q database.ReadQuerier) error {
		rows, err := q.Query(`SELECT row_number, values_json FROM cluster_leave_rows WHERE source_schema = ? AND source_table = ? AND row_number > ? ORDER BY row_number LIMIT ?`, schema, table, after, limit)
		if err != nil {
			return err
		}
		for rows.Next() {
			var row clusterLeaveArchivedRow
			if err := rows.Scan(&row.Number, &row.Values); err != nil {
				_ = rows.Close()
				return err
			}
			batch = append(batch, row)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		return rows.Close()
	})
	return batch, err
}

func decodeClusterArchiveValue(value clusterArchiveValue) (any, error) {
	switch value.Type {
	case "null":
		return nil, nil
	case "bool":
		return config.ParseBool(value.Value, false)
	case "int64":
		return strconv.ParseInt(value.Value, 10, 64)
	case "float64":
		return strconv.ParseFloat(value.Value, 64)
	case "bytes":
		return base64.StdEncoding.DecodeString(value.Value)
	case "string":
		return value.Value, nil
	case "time":
		return time.Parse(time.RFC3339Nano, value.Value)
	default:
		return nil, fmt.Errorf("unsupported archived value type %q", value.Type)
	}
}

func sameColumnNames(source, target []string) bool {
	if len(source) != len(target) {
		return false
	}
	for index := range source {
		if source[index] != target[index] {
			return false
		}
	}
	return true
}

func quoteClusterRemoteIdentifier(dialect, value string) (string, error) {
	parts := strings.Split(value, ".")
	for index, part := range parts {
		if part == "" || strings.ContainsAny(part, "\x00\r\n") {
			return "", fmt.Errorf("invalid source table identifier")
		}
		switch strings.ToLower(strings.TrimSpace(dialect)) {
		case "mysql", "mariadb":
			parts[index] = "`" + strings.ReplaceAll(part, "`", "``") + "`"
		default:
			parts[index] = `"` + strings.ReplaceAll(part, `"`, `""`) + `"`
		}
	}
	return strings.Join(parts, "."), nil
}

func clusterBinaryType(name string) bool {
	name = strings.ToUpper(name)
	for _, marker := range []string{"BINARY", "BLOB", "BYTEA", "IMAGE", "VARBINARY", "ROWVERSION", "TIMESTAMP"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func verifyClusterSQLiteDatabase(ctx context.Context, db *database.Database) error {
	for _, target := range []struct{ file, schema string }{{database.ServerDatabase, "main"}, {database.UsersDatabase, "users"}} {
		if err := db.ReadSQLiteFile(ctx, target.file, func(q database.ReadQuerier) error {
			var integrity string
			if err := q.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil {
				return fmt.Errorf("check %s integrity: %w", target.schema, err)
			}
			if integrity != "ok" {
				return fmt.Errorf("%s integrity check: %s", target.schema, integrity)
			}
			rows, err := q.Query("PRAGMA foreign_key_check")
			if err != nil {
				return fmt.Errorf("check %s foreign keys: %w", target.schema, err)
			}
			if rows.Next() {
				var table string
				var rowID sql.NullInt64
				var parent string
				var foreignKey int
				if err := rows.Scan(&table, &rowID, &parent, &foreignKey); err != nil {
					_ = rows.Close()
					return err
				}
				_ = rows.Close()
				return fmt.Errorf("%s foreign-key check found a violation in %s", target.schema, table)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			return rows.Close()
		}); err != nil {
			return err
		}
	}
	return nil
}

func installClusterLeaveStores(staged clusterLeaveStore) (func() error, error) {
	destination := paths.DatabaseDir()
	if err := os.MkdirAll(destination, 0o700); err != nil {
		return nil, fmt.Errorf("create local database directory: %w", err)
	}
	dirInfo, err := os.Lstat(destination)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("local database directory is unsafe")
	}
	if err := os.Chmod(destination, 0o700); err != nil {
		return nil, fmt.Errorf("secure local database directory: %w", err)
	}
	files := []struct{ name, source string }{
		{name: database.ServerDatabase, source: staged.server},
		{name: database.UsersDatabase, source: staged.users},
		{name: "remote-cluster-data.db", source: staged.archive},
		{name: database.ServerDatabase + "-wal"},
		{name: database.ServerDatabase + "-shm"},
		{name: database.ServerDatabase + "-journal"},
		{name: database.UsersDatabase + "-wal"},
		{name: database.UsersDatabase + "-shm"},
		{name: database.UsersDatabase + "-journal"},
		{name: "remote-cluster-data.db-wal"},
		{name: "remote-cluster-data.db-shm"},
		{name: "remote-cluster-data.db-journal"},
	}
	backups := make(map[string]string, len(files))
	installed := make([]string, 0, len(files))
	rollback := func() error {
		var rollbackErr error
		for index := len(installed) - 1; index >= 0; index-- {
			target := installed[index]
			if backup, exists := backups[target]; exists {
				restore := target + "." + filepath.Base(staged.root) + ".restore"
				if err := copyClusterFile(backup, restore, 0o600); err != nil {
					rollbackErr = errors.Join(rollbackErr, err)
					continue
				}
				if err := os.Rename(restore, target); err != nil {
					rollbackErr = errors.Join(rollbackErr, err)
				}
			} else if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
				rollbackErr = errors.Join(rollbackErr, err)
			}
		}
		return rollbackErr
	}
	for _, file := range files {
		target := filepath.Join(destination, file.name)
		exists := false
		if info, err := os.Lstat(target); err == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				_ = rollback()
				return nil, fmt.Errorf("local database file %q is unsafe", file.name)
			}
			backup := filepath.Join(staged.root, file.name+".previous")
			if err := copyClusterFile(target, backup, 0o600); err != nil {
				_ = rollback()
				return nil, fmt.Errorf("preserve existing local database %q: %w", file.name, err)
			}
			backups[target] = backup
			exists = true
		} else if !os.IsNotExist(err) {
			_ = rollback()
			return nil, err
		}
		if file.source == "" {
			if exists {
				if err := os.Remove(target); err != nil {
					_ = rollback()
					return nil, fmt.Errorf("remove old local database sidecar %q: %w", file.name, err)
				}
				installed = append(installed, target)
			}
			continue
		}
		temporary := filepath.Join(destination, "."+file.name+"."+filepath.Base(staged.root)+".cluster-leave")
		if err := copyClusterFile(file.source, temporary, 0o600); err != nil {
			_ = rollback()
			return nil, fmt.Errorf("prepare local database %q: %w", file.name, err)
		}
		if err := os.Rename(temporary, target); err != nil {
			_ = os.Remove(temporary)
			_ = rollback()
			return nil, fmt.Errorf("install local database %q: %w", file.name, err)
		}
		installed = append(installed, target)
	}
	return rollback, nil
}

func copyClusterFile(source, target string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() {
		if err := input.Close(); err != nil {
			slog.Warn("close cluster leave source file", "path", source, "error", err)
		}
	}()
	info, err := input.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("source is not a regular file")
	}
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	copyErr := func() error {
		if _, err := io.Copy(output, input); err != nil {
			return err
		}
		if err := output.Sync(); err != nil {
			return err
		}
		return output.Close()
	}()
	if copyErr != nil {
		_ = output.Close()
		_ = os.Remove(target)
		return copyErr
	}
	return nil
}
