package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

const ClusterAPIKeyStateKey = "cluster.api_key_hash"

// InitializeClusterState atomically seeds the first cluster identity. Only
// the transaction that inserts cluster.id may write the remaining bootstrap
// rows; later nodes leave the shared state untouched.
func (d *Database) InitializeClusterState(ctx context.Context, clusterID, clusterName, primaryNodeID, apiKeyHash string) (bool, error) {
	dialect := ""
	if d != nil {
		dialect = d.Dialect()
	}
	if d == nil || (dialect != "postgres" && dialect != "postgresql" && dialect != "mysql" && dialect != "mariadb" && dialect != "mssql" && dialect != "sqlserver") || len(clusterID) != 20 || !strings.HasPrefix(clusterID, "cluster_") || clusterName == "" || primaryNodeID == "" {
		return false, fmt.Errorf("invalid cluster initialization")
	}
	table, err := clusterStateTable(d.Dialect())
	if err != nil {
		return false, err
	}
	insert := func(tx *sql.Tx, key, value string) (int64, error) {
		statement := "INSERT INTO " + table + " (" + clusterStateColumn(dialect, "key") + ", node_id, " + clusterStateColumn(dialect, "value") + ") VALUES (?, '', ?)"
		switch dialect {
		case "postgres", "postgresql":
			statement += " ON CONFLICT (" + clusterStateColumn(dialect, "key") + ", node_id) DO NOTHING"
		case "mysql", "mariadb":
			statement = strings.Replace(statement, "INSERT INTO", "INSERT IGNORE INTO", 1)
		case "mssql", "sqlserver":
			statement = "MERGE " + table + " WITH (HOLDLOCK) AS target USING (SELECT ? AS [key], N'' AS node_id, ? AS [value]) AS source ON target.[key] = source.[key] AND target.node_id = source.node_id WHEN NOT MATCHED THEN INSERT ([key], node_id, [value]) VALUES (source.[key], source.node_id, source.[value]);"
		}
		statement = BindSQLPlaceholders(dialect, statement)
		result, err := tx.ExecContext(ctx, statement, key, value)
		if err != nil {
			return 0, err
		}
		return result.RowsAffected()
	}
	initialized := false
	err = d.Write(ctx, func(tx *sql.Tx) error {
		count, err := insert(tx, "cluster.id", clusterID)
		if err != nil {
			return err
		}
		if count == 0 {
			return nil
		}
		initialized = true
		primary, err := json.Marshal(struct {
			NodeID string `json:"node_id"`
			Epoch  uint64 `json:"epoch"`
		}{NodeID: primaryNodeID, Epoch: 1})
		if err != nil {
			return err
		}
		for key, value := range map[string]string{"cluster.name": clusterName, "cluster.primary": string(primary)} {
			if _, err := insert(tx, key, value); err != nil {
				return err
			}
		}
		if apiKeyHash != "" {
			if _, err := insert(tx, ClusterAPIKeyStateKey, apiKeyHash); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("initialize shared cluster state: %w", err)
	}
	return initialized, nil
}

func (d *Database) GetClusterState(ctx context.Context, key string) (string, bool, error) {
	return d.GetClusterStateForNode(ctx, key, "")
}

func (d *Database) GetClusterStateForNode(ctx context.Context, key, nodeID string) (string, bool, error) {
	if d == nil || strings.TrimSpace(key) == "" || len(key) > 255 || len(nodeID) > 255 {
		return "", false, fmt.Errorf("invalid cluster state key")
	}
	dialect := d.Dialect()
	table, err := clusterStateTable(dialect)
	if err != nil {
		return "", false, err
	}
	query := "SELECT " + clusterStateColumn(dialect, "value") + " FROM " + table + " WHERE " + clusterStateColumn(dialect, "key") + " = ? AND node_id = ?"
	query = BindSQLPlaceholders(dialect, query)
	var value string
	err = d.QueryRow(ctx, query, key, nodeID).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read cluster state %q for node %q: %w", key, nodeID, err)
	}
	return value, true, nil
}

func (d *Database) SetClusterState(ctx context.Context, key, value string) error {
	return d.SetClusterStateForNode(ctx, key, "", value)
}

// CompareAndSetClusterState changes a global cluster value only if it still
// matches the value previously read by the caller.
func (d *Database) CompareAndSetClusterState(ctx context.Context, key, oldValue, newValue string) (bool, error) {
	if d == nil || strings.TrimSpace(key) == "" || len(key) > 255 || len(newValue) > 65536 {
		return false, fmt.Errorf("invalid cluster state value")
	}
	table, err := clusterStateTable(d.Dialect())
	if err != nil {
		return false, err
	}
	query := "UPDATE " + table + " SET " + clusterStateColumn(d.Dialect(), "value") + " = ?, updated_at = CURRENT_TIMESTAMP WHERE " + clusterStateColumn(d.Dialect(), "key") + " = ? AND node_id = '' AND " + clusterStateColumn(d.Dialect(), "value") + " = ?"
	query = BindSQLPlaceholders(d.Dialect(), query)
	changed := false
	err = d.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, newValue, key, oldValue)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		changed = count == 1
		return err
	})
	if err != nil {
		return false, fmt.Errorf("compare cluster state %q: %w", key, err)
	}
	return changed, nil
}

func (d *Database) DeleteClusterStateIfValue(ctx context.Context, key, expected string) (bool, error) {
	if d == nil || strings.TrimSpace(key) == "" || len(key) > 255 || len(expected) > 65536 {
		return false, fmt.Errorf("invalid cluster state value")
	}
	table, err := clusterStateTable(d.Dialect())
	if err != nil {
		return false, err
	}
	query := "DELETE FROM " + table + " WHERE " + clusterStateColumn(d.Dialect(), "key") + " = ? AND node_id = '' AND " + clusterStateColumn(d.Dialect(), "value") + " = ?"
	query = BindSQLPlaceholders(d.Dialect(), query)
	deleted := false
	err = d.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, key, expected)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		deleted = count == 1
		return err
	})
	if err != nil {
		return false, fmt.Errorf("compare-and-delete cluster state %q: %w", key, err)
	}
	return deleted, nil
}

func (d *Database) SetClusterStateForNode(ctx context.Context, key, nodeID, value string) error {
	if d == nil || strings.TrimSpace(key) == "" || len(key) > 255 || len(nodeID) > 255 || len(value) > 65536 {
		return fmt.Errorf("invalid cluster state value")
	}
	dialect := d.Dialect()
	table, err := clusterStateTable(dialect)
	if err != nil {
		return err
	}
	keyColumn := clusterStateColumn(dialect, "key")
	valueColumn := clusterStateColumn(dialect, "value")
	statement := "INSERT INTO " + table + " (" + keyColumn + ", node_id, " + valueColumn + ") VALUES (?, ?, ?) ON CONFLICT (" + keyColumn + ", node_id) DO UPDATE SET " + valueColumn + " = excluded." + valueColumn + ", updated_at = CURRENT_TIMESTAMP"
	switch dialect {
	case "sqlite", "postgres", "postgresql":
	case "mysql", "mariadb":
		statement = "INSERT INTO " + table + " (" + keyColumn + ", node_id, " + valueColumn + ") VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE " + valueColumn + " = VALUES(" + valueColumn + "), updated_at = CURRENT_TIMESTAMP"
	case "mssql", "sqlserver":
		statement = `MERGE dbo.srv_cluster_state WITH (HOLDLOCK) AS target
			USING (SELECT @p1 AS [key], @p2 AS node_id, @p3 AS [value]) AS source
			ON target.[key] = source.[key] AND target.node_id = source.node_id
			WHEN MATCHED THEN UPDATE SET [value] = source.[value], updated_at = DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())
			WHEN NOT MATCHED THEN INSERT ([key], node_id, [value], updated_at)
			VALUES (source.[key], source.node_id, source.[value], DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME()));`
	default:
		return fmt.Errorf("unsupported cluster state dialect %q", dialect)
	}
	statement = BindSQLPlaceholders(dialect, statement)
	if err := d.WriteForTable(ctx, "cluster_state", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, statement, key, nodeID, value)
		return err
	}); err != nil {
		return fmt.Errorf("write cluster state %q for node %q: %w", key, nodeID, err)
	}
	return nil
}

func (d *Database) DeleteClusterState(ctx context.Context, key string) error {
	return d.DeleteClusterStateForNode(ctx, key, "")
}

func (d *Database) DeleteClusterStateForNode(ctx context.Context, key, nodeID string) error {
	if d == nil || strings.TrimSpace(key) == "" || len(key) > 255 || len(nodeID) > 255 {
		return fmt.Errorf("invalid cluster state key")
	}
	dialect := d.Dialect()
	table, err := clusterStateTable(dialect)
	if err != nil {
		return err
	}
	query := "DELETE FROM " + table + " WHERE " + clusterStateColumn(dialect, "key") + " = ? AND node_id = ?"
	query = BindSQLPlaceholders(dialect, query)
	if err := d.WriteForTable(ctx, "cluster_state", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, key, nodeID)
		return err
	}); err != nil {
		return fmt.Errorf("delete cluster state %q for node %q: %w", key, nodeID, err)
	}
	return nil
}

func clusterStateTable(dialect string) (string, error) {
	return ResolveTableName(dialect, "cluster_state")
}

func clusterStateColumn(dialect, column string) string {
	if column != "key" && column != "value" {
		return column
	}
	switch dialect {
	case "mysql", "mariadb":
		return "`" + column + "`"
	case "mssql", "sqlserver":
		return "[" + column + "]"
	default:
		return `"` + column + `"`
	}
}
