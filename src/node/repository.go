package node

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

// hashJoinToken returns the SHA-256 hex digest of a node join token. Join
// tokens are already high-entropy random values, so a single unsalted SHA-256
// round is the correct storage form (AI.md PART 11 - never store plaintext).
func hashJoinToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func resolveQuery(databaseType, query string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(databaseType, query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(databaseType, resolved), nil
}

// Repository handles node data persistence
type Repository struct {
	db *database.Database
}

// NewRepository creates a new node repository
func NewRepository(db *database.Database) *Repository {
	return &Repository{db: db}
}

type nodeScanner interface {
	Scan(...any) error
}

var ErrNodeNotFound = errors.New("node not found")

const nodeDrainStateKey = "cluster.node.draining"

var ErrSharedRemoteDatabaseRequired = fmt.Errorf("cluster node state requires a shared remote database")

const nodeColumns = `id, hostname, ip_address, public_url, version, commit_hash,
	status, last_heartbeat, joined_at, uptime_seconds, system_info,
	installation_secret_version, server_security_encryption_key_version,
	cookie_signing_key_version, csrf_token_secret_version, learned_origins_version`

func (r *Repository) remoteDatabase() bool {
	switch strings.ToLower(r.db.Dialect()) {
	case "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

func (r *Repository) requireRemote() error {
	if !r.remoteDatabase() {
		return ErrSharedRemoteDatabaseRequired
	}
	return nil
}

func scanNode(scanner nodeScanner) (*Node, error) {
	var node Node
	var lastHeartbeat, learnedOrigins sql.NullTime
	var systemInfo []byte
	var installationVersion, encryptionVersion, cookieVersion, csrfVersion sql.NullInt64
	if err := scanner.Scan(
		&node.ID, &node.Hostname, &node.IPAddress, &node.PublicURL, &node.Version, &node.CommitHash,
		&node.Status, &lastHeartbeat, &node.JoinedAt, &node.UptimeSeconds, &systemInfo,
		&installationVersion, &encryptionVersion, &cookieVersion, &csrfVersion, &learnedOrigins,
	); err != nil {
		return nil, err
	}
	if lastHeartbeat.Valid {
		node.LastHeartbeat = lastHeartbeat.Time
	}
	if learnedOrigins.Valid {
		node.LearnedOriginsVersion = learnedOrigins.Time
	}
	if installationVersion.Valid {
		node.InstallationSecretVersion = int(installationVersion.Int64)
	}
	if encryptionVersion.Valid {
		node.ServerSecurityEncryptionKeyVersion = int(encryptionVersion.Int64)
	}
	if cookieVersion.Valid {
		node.CookieSigningKeyVersion = int(cookieVersion.Int64)
	}
	if csrfVersion.Valid {
		node.CSRFTokenSecretVersion = int(csrfVersion.Int64)
	}
	if len(systemInfo) > 0 {
		if err := json.Unmarshal(systemInfo, &node.SystemInfo); err != nil {
			return nil, fmt.Errorf("decode node system info: %w", err)
		}
	}
	return &node, nil
}

func (r *Repository) Create(ctx context.Context, node *Node) error {
	if err := r.requireRemote(); err != nil {
		return err
	}
	if !validNodeIdentityID(node.ID) || node.Hostname == "" || node.PublicURL == "" {
		return fmt.Errorf("node identity is incomplete")
	}
	if node.Status == "" {
		node.Status = "healthy"
	}
	if node.JoinedAt.IsZero() {
		node.JoinedAt = time.Now().UTC()
	}
	if node.LastHeartbeat.IsZero() {
		node.LastHeartbeat = node.JoinedAt
	}
	systemInfo, err := json.Marshal(node.SystemInfo)
	if err != nil {
		return fmt.Errorf("encode node system info: %w", err)
	}
	query := `INSERT INTO nodes (id, hostname, ip_address, public_url, version, commit_hash,
		status, last_heartbeat, joined_at, uptime_seconds, system_info, installation_secret_version,
		server_security_encryption_key_version, cookie_signing_key_version,
		csrf_token_secret_version, learned_origins_version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	query, err = resolveQuery(r.db.Dialect(), query)
	if err != nil {
		return fmt.Errorf("resolve node creation query: %w", err)
	}
	if err := r.db.WriteForTable(ctx, "nodes", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, node.ID, node.Hostname, node.IPAddress, node.PublicURL,
			node.Version, node.CommitHash, node.Status, node.LastHeartbeat, node.JoinedAt, node.UptimeSeconds, systemInfo,
			node.InstallationSecretVersion, node.ServerSecurityEncryptionKeyVersion,
			node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, nullableNodeTime(node.LearnedOriginsVersion))
		return err
	}); err != nil {
		return fmt.Errorf("create node record: %w", err)
	}
	return nil
}

func nullableNodeTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value
}

func (r *Repository) GetByID(ctx context.Context, id string) (*Node, error) {
	if err := r.requireRemote(); err != nil {
		return nil, err
	}
	query, err := resolveQuery(r.db.Dialect(), "SELECT "+nodeColumns+" FROM nodes WHERE id = ?")
	if err != nil {
		return nil, fmt.Errorf("resolve node lookup query: %w", err)
	}
	var node *Node
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		var readErr error
		node, readErr = scanNode(read.QueryRow(query, id))
		return readErr
	})
	if err == sql.ErrNoRows {
		return nil, ErrNodeNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get node: %w", err)
	}
	if err := r.loadDrainState(ctx, node); err != nil {
		return nil, err
	}
	return node, nil
}

func (r *Repository) GetByHostname(ctx context.Context, hostname string) (*Node, error) {
	if err := r.requireRemote(); err != nil {
		return nil, err
	}
	query, err := resolveQuery(r.db.Dialect(), "SELECT "+nodeColumns+" FROM nodes WHERE hostname = ?")
	if err != nil {
		return nil, fmt.Errorf("resolve node hostname lookup query: %w", err)
	}
	var node *Node
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		var readErr error
		node, readErr = scanNode(read.QueryRow(query, hostname))
		return readErr
	})
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("node not found")
	}
	if err != nil {
		return nil, fmt.Errorf("get node by hostname: %w", err)
	}
	return node, nil
}

func (r *Repository) List(ctx context.Context) ([]*Node, error) {
	if err := r.requireRemote(); err != nil {
		return nil, err
	}
	nodes, err := r.list(ctx, "SELECT "+nodeColumns+" FROM nodes ORDER BY joined_at DESC", nil)
	if err != nil {
		return nil, err
	}
	if err := r.loadDrainStates(ctx, nodes); err != nil {
		return nil, err
	}
	return nodes, nil
}

func (r *Repository) ListByStatus(ctx context.Context, status string) ([]*Node, error) {
	if err := r.requireRemote(); err != nil {
		return nil, err
	}
	nodes, err := r.list(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE status = ? ORDER BY joined_at DESC", []any{status})
	if err != nil {
		return nil, err
	}
	if err := r.loadDrainStates(ctx, nodes); err != nil {
		return nil, err
	}
	return nodes, nil
}

func (r *Repository) loadDrainStates(ctx context.Context, nodes []*Node) error {
	for _, node := range nodes {
		if err := r.loadDrainState(ctx, node); err != nil {
			return err
		}
	}
	return nil
}

func (r *Repository) list(ctx context.Context, query string, args []any) ([]*Node, error) {
	query, err := resolveQuery(r.db.Dialect(), query)
	if err != nil {
		return nil, fmt.Errorf("resolve node list query: %w", err)
	}
	nodes := make([]*Node, 0)
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		rows, err := read.Query(query, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			node, err := scanNode(rows)
			if err != nil {
				return fmt.Errorf("scan node: %w", err)
			}
			nodes = append(nodes, node)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate nodes: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	return nodes, nil
}

func (r *Repository) Update(ctx context.Context, node *Node) error {
	if err := r.requireRemote(); err != nil {
		return err
	}
	systemInfo, err := json.Marshal(node.SystemInfo)
	if err != nil {
		return fmt.Errorf("encode node system info: %w", err)
	}
	query, err := resolveQuery(r.db.Dialect(), `UPDATE nodes SET hostname = ?, ip_address = ?, public_url = ?,
		version = ?, commit_hash = ?, status = ?, system_info = ? WHERE id = ?`)
	if err != nil {
		return fmt.Errorf("resolve node update query: %w", err)
	}
	if err = r.db.WriteForTable(ctx, "nodes", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, node.Hostname, node.IPAddress, node.PublicURL, node.Version, node.CommitHash,
			node.Status, systemInfo, node.ID)
		return err
	}); err != nil {
		return fmt.Errorf("update node: %w", err)
	}
	return nil
}

func (r *Repository) UpdateHeartbeat(ctx context.Context, id string) error {
	if err := r.requireRemote(); err != nil {
		return err
	}
	query, err := resolveQuery(r.db.Dialect(), `UPDATE nodes SET last_heartbeat = ?, status = 'healthy' WHERE id = ?`)
	if err != nil {
		return fmt.Errorf("resolve node heartbeat query: %w", err)
	}
	if err := r.db.WriteForTable(ctx, "nodes", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, time.Now().UTC(), id)
		return err
	}); err != nil {
		return fmt.Errorf("update node heartbeat: %w", err)
	}
	return nil
}

func (r *Repository) UpdateClusterHeartbeat(ctx context.Context, node *Node) (bool, error) {
	if err := r.requireRemote(); err != nil {
		return false, err
	}
	if node == nil || !validNodeIdentityID(node.ID) {
		return false, fmt.Errorf("invalid cluster node heartbeat identity")
	}
	systemInfo, err := json.Marshal(node.SystemInfo)
	if err != nil {
		return false, fmt.Errorf("encode node system info: %w", err)
	}
	query, err := resolveQuery(r.db.Dialect(), `UPDATE nodes SET version = ?, commit_hash = ?, status = 'healthy',
		last_heartbeat = CURRENT_TIMESTAMP, uptime_seconds = ?, system_info = ?, installation_secret_version = ?,
		server_security_encryption_key_version = ?, cookie_signing_key_version = ?,
		csrf_token_secret_version = ?, learned_origins_version = ? WHERE id = ?`)
	if err != nil {
		return false, fmt.Errorf("resolve cluster node heartbeat query: %w", err)
	}
	var affected int64
	err = r.db.WriteForTable(ctx, "nodes", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, node.Version, node.CommitHash, node.UptimeSeconds, systemInfo,
			node.InstallationSecretVersion, node.ServerSecurityEncryptionKeyVersion,
			node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion,
			nullableNodeTime(node.LearnedOriginsVersion), node.ID)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return false, fmt.Errorf("update cluster node heartbeat: %w", err)
	}
	return affected != 0, nil
}

func (r *Repository) UpdateStatus(ctx context.Context, id string, status string) error {
	if err := r.requireRemote(); err != nil {
		return err
	}
	if status != "healthy" && status != "degraded" && status != "offline" {
		return fmt.Errorf("invalid node status %q", status)
	}
	query, err := resolveQuery(r.db.Dialect(), `UPDATE nodes SET status = ? WHERE id = ?`)
	if err != nil {
		return fmt.Errorf("resolve node status query: %w", err)
	}
	if err := r.db.WriteForTable(ctx, "nodes", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, status, id)
		return err
	}); err != nil {
		return fmt.Errorf("update node status: %w", err)
	}
	return nil
}

func (r *Repository) Drain(ctx context.Context, id string) error {
	if err := r.requireRemote(); err != nil {
		return err
	}
	if _, err := r.GetByID(ctx, id); err != nil {
		return err
	}
	if err := r.db.SetClusterStateForNode(ctx, nodeDrainStateKey, id, "true"); err != nil {
		return fmt.Errorf("mark node as draining: %w", err)
	}
	return nil
}

func (r *Repository) loadDrainState(ctx context.Context, node *Node) error {
	value, found, err := r.db.GetClusterStateForNode(ctx, nodeDrainStateKey, node.ID)
	if err != nil {
		return fmt.Errorf("read node drain state: %w", err)
	}
	node.Draining = found && value == "true"
	return nil
}

func (r *Repository) Delete(ctx context.Context, id string) error {
	if err := r.requireRemote(); err != nil {
		return err
	}
	deleteNode, err := resolveQuery(r.db.Dialect(), `DELETE FROM nodes WHERE id = ?`)
	if err != nil {
		return fmt.Errorf("resolve node deletion query: %w", err)
	}
	deleteDrainState, err := resolveQuery(r.db.Dialect(), `DELETE FROM cluster_state WHERE key = ? AND node_id = ?`)
	if err != nil {
		return fmt.Errorf("resolve node drain-state deletion query: %w", err)
	}
	if err := r.db.WriteForTable(ctx, "nodes", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, deleteNode, id); err != nil {
			return fmt.Errorf("delete node: %w", err)
		}
		if _, err := tx.ExecContext(ctx, deleteDrainState, nodeDrainStateKey, id); err != nil {
			return fmt.Errorf("delete node drain state: %w", err)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("delete node transaction: %w", err)
	}
	return nil
}

// CreateToken creates a new node join token. Only the SHA-256 hash is
// persisted; the raw token stays on the in-memory struct so the caller can
// return it to the operator exactly once.
func (r *Repository) CreateToken(ctx context.Context, token *NodeToken) error {
	if err := r.requireRemote(); err != nil {
		return err
	}
	if dialect := strings.ToLower(r.db.Dialect()); dialect == "mysql" || dialect == "mariadb" {
		return r.createTokenMySQL(ctx, token)
	}
	query, err := resolveQuery(r.db.Dialect(), `
		INSERT INTO cluster_join_tokens (id, token_hash, hostname, label, created_by, created_on,
			created_at, expires_at, used_at, used_by, lockout_until)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
	`)
	if err != nil {
		return fmt.Errorf("resolve cluster join token table: %w", err)
	}
	if err := r.db.WriteForTable(ctx, "cluster_join_tokens", func(tx *sql.Tx) error {
		unlock, err := lockTokenGeneration(ctx, tx, r.db.Dialect())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, query, token.ID, hashJoinToken(token.Token), token.Hostname,
			token.Label, token.CreatedBy, token.CreatedOn, token.CreatedAt, token.ExpiresAt); err != nil {
			return fmt.Errorf("failed to create token: %w", err)
		}
		return unlock()
	}); err != nil {
		return fmt.Errorf("create node-token transaction: %w", err)
	}
	return nil
}

func (r *Repository) createTokenMySQL(ctx context.Context, token *NodeToken) error {
	return r.db.WithPrimarySession(ctx, func(sessionCtx context.Context, conn *sql.Conn) error {
		const lockName = "tachyonci:cluster-join-token-generation"
		var acquired sql.NullInt64
		if err := conn.QueryRowContext(sessionCtx, "SELECT GET_LOCK(?, 30)", lockName).Scan(&acquired); err != nil {
			return fmt.Errorf("acquire MySQL join-token lock: %w", err)
		}
		if !acquired.Valid || acquired.Int64 != 1 {
			return fmt.Errorf("acquire MySQL join-token lock: timed out")
		}
		locked := true
		unlock := func() error {
			if !locked {
				return nil
			}
			locked = false
			var released sql.NullInt64
			if err := conn.QueryRowContext(sessionCtx, "SELECT RELEASE_LOCK(?)", lockName).Scan(&released); err != nil {
				return fmt.Errorf("release MySQL join-token lock: %w", err)
			}
			if !released.Valid || released.Int64 != 1 {
				return fmt.Errorf("release MySQL join-token lock: lock was not held")
			}
			return nil
		}
		operationErr := func() error {
			query, err := resolveQuery(r.db.Dialect(), `INSERT INTO cluster_join_tokens
				(id, token_hash, hostname, label, created_by, created_on, created_at, expires_at,
				used_at, used_by, lockout_until) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)`)
			if err != nil {
				return fmt.Errorf("resolve cluster join-token table: %w", err)
			}
			return r.db.WriteForTable(sessionCtx, "cluster_join_tokens", func(tx *sql.Tx) error {
				if _, err := tx.ExecContext(sessionCtx, query, token.ID, hashJoinToken(token.Token), token.Hostname,
					token.Label, token.CreatedBy, token.CreatedOn, token.CreatedAt, token.ExpiresAt); err != nil {
					return fmt.Errorf("create MySQL node join token: %w", err)
				}
				return nil
			})
		}()
		unlockErr := unlock()
		if operationErr != nil {
			if unlockErr != nil {
				return fmt.Errorf("%w; release MySQL join-token lock: %v", operationErr, unlockErr)
			}
			return operationErr
		}
		return unlockErr
	})
}

func lockTokenGeneration(ctx context.Context, tx *sql.Tx, databaseType string) (func() error, error) {
	const lockName = "tachyonci:cluster-join-token-generation"
	switch strings.ToLower(databaseType) {
	case "postgres", "postgresql":
		query, err := resolveQuery(databaseType, "SELECT pg_advisory_xact_lock(hashtext(?))")
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, query, lockName); err != nil {
			return nil, fmt.Errorf("acquire PostgreSQL join-token lock: %w", err)
		}
		return func() error { return nil }, nil
	case "mssql", "sqlserver":
		query, err := resolveQuery(databaseType, `DECLARE @result int;
EXEC @result = sys.sp_getapplock @Resource = ?, @LockMode = N'Exclusive',
	@LockOwner = N'Transaction', @LockTimeout = ?;
SELECT @result;`)
		if err != nil {
			return nil, err
		}
		var result int
		if err := tx.QueryRowContext(ctx, query, lockName, 30000).Scan(&result); err != nil || result < 0 {
			if err != nil {
				return nil, fmt.Errorf("acquire SQL Server join-token lock: %w", err)
			}
			return nil, fmt.Errorf("acquire SQL Server join-token lock: sp_getapplock returned %d", result)
		}
		return func() error { return nil }, nil
	default:
		return nil, fmt.Errorf("cluster join-token generation requires a shared remote database")
	}
}

func (r *Repository) ConsumeJoinToken(ctx context.Context, tokenValue, hostname string) (*NodeToken, error) {
	if err := r.requireRemote(); err != nil {
		return nil, ErrInvalidJoinToken
	}
	now := time.Now().UTC()
	var token *NodeToken
	err := r.db.WriteForTable(ctx, "cluster_join_tokens", func(tx *sql.Tx) error {
		query, err := resolveQuery(r.db.Dialect(), `UPDATE cluster_join_tokens
			SET used_at = ?, lockout_until = ?
			WHERE token_hash = ? AND LOWER(hostname) = LOWER(?) AND used_at IS NULL
			AND expires_at > ? AND (lockout_until IS NULL OR lockout_until <= ?)`)
		if err != nil {
			return fmt.Errorf("resolve cluster join-token table: %w", err)
		}
		result, err := tx.ExecContext(ctx, query, now, now.Add(90*24*time.Hour), hashJoinToken(tokenValue), hostname, now, now)
		if err != nil {
			return fmt.Errorf("consume node join token: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check node join token: %w", err)
		}
		if affected != 1 {
			return ErrInvalidJoinToken
		}
		query, err = resolveQuery(r.db.Dialect(), `SELECT id, hostname, label, created_by, created_on,
			created_at, expires_at, used_at, used_by, lockout_until
			FROM cluster_join_tokens WHERE token_hash = ?`)
		if err != nil {
			return fmt.Errorf("resolve cluster join-token table: %w", err)
		}
		token, err = scanJoinToken(tx.QueryRowContext(ctx, query, hashJoinToken(tokenValue)))
		if err != nil {
			return ErrInvalidJoinToken
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return token, nil
}

func (r *Repository) CompleteJoin(ctx context.Context, tokenID string, node *Node) error {
	if err := r.requireRemote(); err != nil {
		return err
	}
	if node == nil || !validNodeIdentityID(node.ID) || node.Hostname == "" || node.PublicURL == "" {
		return fmt.Errorf("node identity is incomplete")
	}
	return r.db.WriteForTable(ctx, "cluster_join_tokens", func(tx *sql.Tx) error {
		now := time.Now().UTC()
		query, err := resolveQuery(r.db.Dialect(), `SELECT hostname, used_at, used_by
			FROM cluster_join_tokens WHERE id = ?`)
		if err != nil {
			return fmt.Errorf("resolve cluster join-token table: %w", err)
		}
		var boundHostname string
		var usedAt sql.NullTime
		var usedBy sql.NullString
		if err := tx.QueryRowContext(ctx, query, tokenID).Scan(&boundHostname, &usedAt, &usedBy); err != nil ||
			!usedAt.Valid || usedBy.Valid || !strings.EqualFold(boundHostname, node.Hostname) {
			return ErrInvalidJoinToken
		}
		if node.JoinedAt.IsZero() {
			node.JoinedAt = now
		}
		if node.LastHeartbeat.IsZero() {
			node.LastHeartbeat = now
		}
		if node.Status == "" {
			node.Status = "healthy"
		}
		systemInfo, err := json.Marshal(node.SystemInfo)
		if err != nil {
			return fmt.Errorf("encode node system info: %w", err)
		}
		query, err = resolveQuery(r.db.Dialect(), `INSERT INTO nodes (id, hostname, ip_address, public_url,
			version, commit_hash, status, last_heartbeat, joined_at, uptime_seconds, system_info,
			installation_secret_version, server_security_encryption_key_version,
			cookie_signing_key_version, csrf_token_secret_version, learned_origins_version)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("resolve node table: %w", err)
		}
		if _, err := tx.ExecContext(ctx, query, node.ID, node.Hostname, node.IPAddress, node.PublicURL,
			node.Version, node.CommitHash, node.Status, node.LastHeartbeat, node.JoinedAt, node.UptimeSeconds, systemInfo,
			node.InstallationSecretVersion, node.ServerSecurityEncryptionKeyVersion,
			node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, nullableNodeTime(node.LearnedOriginsVersion)); err != nil {
			return fmt.Errorf("register joining node: %w", err)
		}
		query, err = resolveQuery(r.db.Dialect(), `UPDATE cluster_join_tokens SET used_by = ?
			WHERE id = ? AND used_at IS NOT NULL AND used_by IS NULL`)
		if err != nil {
			return fmt.Errorf("resolve cluster join-token table: %w", err)
		}
		result, err := tx.ExecContext(ctx, query, node.ID, tokenID)
		if err != nil {
			return fmt.Errorf("associate joining node with token: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check join-token association: %w", err)
		}
		if affected != 1 {
			return ErrInvalidJoinToken
		}
		return nil
	})
}

func (r *Repository) GetToken(ctx context.Context, tokenStr string, hostname ...string) (*NodeToken, error) {
	if err := r.requireRemote(); err != nil {
		return nil, ErrInvalidJoinToken
	}
	query := `SELECT id, hostname, label, created_by, created_on, created_at, expires_at,
		used_at, used_by, lockout_until FROM cluster_join_tokens WHERE token_hash = ?`
	args := []any{hashJoinToken(tokenStr)}
	if len(hostname) > 0 && hostname[0] != "" {
		query += " AND LOWER(hostname) = LOWER(?)"
		args = append(args, hostname[0])
	}
	query, err := resolveQuery(r.db.Dialect(), query)
	if err != nil {
		return nil, fmt.Errorf("resolve cluster join-token table: %w", err)
	}
	var token *NodeToken
	err = r.db.Read(ctx, func(read database.ReadQuerier) error {
		var err error
		token, err = scanJoinToken(read.QueryRow(query, args...))
		return err
	})
	return token, err
}

func scanJoinToken(scanner nodeScanner) (*NodeToken, error) {
	var token NodeToken
	var usedAt, lockoutUntil sql.NullTime
	var usedBy sql.NullString
	if err := scanner.Scan(&token.ID, &token.Hostname, &token.Label, &token.CreatedBy, &token.CreatedOn,
		&token.CreatedAt, &token.ExpiresAt, &usedAt, &usedBy, &lockoutUntil); err != nil {
		return nil, err
	}
	if usedAt.Valid {
		token.UsedAt = &usedAt.Time
	}
	if usedBy.Valid {
		token.UsedBy = usedBy.String
	}
	if lockoutUntil.Valid {
		token.LockoutUntil = &lockoutUntil.Time
	}
	return &token, nil
}
