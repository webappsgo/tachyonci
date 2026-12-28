package database

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
)

var mssqlCreateTablePattern = regexp.MustCompile(`(?is)^CREATE TABLE IF NOT EXISTS\s+([a-zA-Z0-9_]+)\s*\((.*)\)(?:\s+ENGINE=.*)?$`)
var mssqlCreateIndexPattern = regexp.MustCompile(`(?is)^CREATE (UNIQUE )?INDEX(?: IF NOT EXISTS)?\s+([a-zA-Z0-9_]+)\s+ON\s+([a-zA-Z0-9_]+)\s*\((.*)\)$`)
var mssqlIndexFieldPattern = regexp.MustCompile(`^([a-zA-Z0-9_]+)(?:\(\d+\))?(?:\s+(ASC|DESC))?$`)
var mssqlMySQLStringTypePattern = regexp.MustCompile(`(?i)\b(VARCHAR|CHAR)\s*\(\s*\d+\s*\)|\b(MEDIUMTEXT|LONGTEXT|TEXT)\b`)
var mssqlJSONTypePattern = regexp.MustCompile(`(?i)\bJSON\b`)
var mssqlUUIDTypePattern = regexp.MustCompile(`(?i)\b(VARCHAR|CHAR)\s*\(\s*36\s*\)`)
var mssqlUnixTimestampColumnPattern = regexp.MustCompile(`(?i)\bUNIX_TIMESTAMP\(\s*((?:[A-Za-z_][A-Za-z0-9_]*\.)?\[?[A-Za-z_][A-Za-z0-9_]*\]?)\s*\)`)

func resolveMSSQLTableName(table string) (string, error) {
	if strings.HasPrefix(table, "srv_") || strings.HasPrefix(table, "usr_") {
		return "dbo." + table, nil
	}
	return ResolveTableName("mssql", table)
}

type mssqlIndexDefinition struct {
	name   string
	table  string
	unique bool
	fields string
}

type schemaDB interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

func (MSSQLConnector) GetType() string { return "mssql" }

func (MSSQLConnector) Migrate(ctx context.Context, db *sql.DB) error {
	return withMSSQLInitializationLock(ctx, db, func(ctx context.Context, conn *sql.Conn) error {
		statements, err := buildMSSQLSchema(mysqlMigrationStatements())
		if err != nil {
			return err
		}
		for _, statement := range statements {
			if _, err := conn.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("SQL Server schema migration failed: %w\nSQL: %s", err, statement)
			}
		}
		if err := migrateLegacyAllowlist(ctx, conn, "mssql"); err != nil {
			return fmt.Errorf("migrate SQL Server legacy allowlist: %w", err)
		}
		if err := migrateAccountLockoutSchema(ctx, conn, "mssql"); err != nil {
			return fmt.Errorf("migrate SQL Server account lockout history: %w", err)
		}
		if err := ensureMSSQLUserActivityTimestamp(ctx, conn); err != nil {
			return fmt.Errorf("ensure SQL Server user activity timestamp: %w", err)
		}
		if err := ensureRoleCatalogueSchema(ctx, conn, "mssql"); err != nil {
			return fmt.Errorf("ensure regular-user role catalogue: %w", err)
		}
		if err := ensureSessionSchema(ctx, conn, "mssql"); err != nil {
			return fmt.Errorf("ensure session token storage: %w", err)
		}
		if err := ensureMFASchema(ctx, conn, "mssql"); err != nil {
			return err
		}
		if err := ensureRemoteAppSecretSchema(ctx, conn, "mssql"); err != nil {
			return err
		}
		if err := migrateClusterStateSchema(ctx, conn, "mssql"); err != nil {
			return fmt.Errorf("migrate SQL Server cluster state schema: %w", err)
		}
		if err := ensureMSSQLPostMigrationColumns(ctx, conn); err != nil {
			return err
		}
		if err := ensureExternalIdentityColumns(ctx, conn, "mssql"); err != nil {
			return fmt.Errorf("ensure SQL Server external identity columns: %w", err)
		}
		if err := migrateLegacyNodeTokens(ctx, conn, "mssql"); err != nil {
			return fmt.Errorf("migrate legacy cluster join tokens: %w", err)
		}
		if err := migrateUserSettingsDialect(ctx, conn, "mssql"); err != nil {
			return fmt.Errorf("migrate SQL Server user settings: %w", err)
		}
		if err := ensureMSSQLAuditColumns(ctx, conn); err != nil {
			return fmt.Errorf("ensure SQL Server audit columns: %w", err)
		}
		managedAgentsTable, err := ResolveTableName("mssql", "managed_agents")
		if err != nil {
			return fmt.Errorf("resolve SQL Server managed agent table: %w", err)
		}
		if err := ensureManagedAgentNameIndex(ctx, conn, "mssql",
			"UPDATE managed_agents SET name = @p1 WHERE id = @p2",
			fmt.Sprintf("SELECT COUNT(*) FROM sys.indexes WHERE name = @p1 AND object_id = OBJECT_ID(N'%s')", managedAgentsTable),
			fmt.Sprintf("CREATE UNIQUE INDEX [idx_managed_agents_owner_name] ON %s(owner_type, owner_id, name)", managedAgentsTable)); err != nil {
			return fmt.Errorf("ensure SQL Server managed agent name uniqueness: %w", err)
		}
		return nil
	})
}

func ensureMSSQLUserActivityTimestamp(ctx context.Context, conn *sql.Conn) error {
	table, err := ResolveTableName("mssql", "user_activity")
	if err != nil {
		return err
	}
	var hasCreatedAt, hasOccurredAt int
	query := `SELECT SUM(CASE WHEN name = 'created_at' THEN 1 ELSE 0 END), SUM(CASE WHEN name = 'occurred_at' THEN 1 ELSE 0 END) FROM sys.columns WHERE object_id = OBJECT_ID(@p1)`
	if err := conn.QueryRowContext(ctx, query, table).Scan(&hasCreatedAt, &hasOccurredAt); err != nil {
		return err
	}
	if hasCreatedAt == 0 {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE `+table+` ADD created_at BIGINT NOT NULL CONSTRAINT df_user_activity_created_at DEFAULT 0`); err != nil {
			return err
		}
	}
	if hasOccurredAt > 0 {
		if _, err := conn.ExecContext(ctx, `UPDATE `+table+` SET created_at = occurred_at WHERE created_at = 0`); err != nil {
			return err
		}
	}
	var hasIndex int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM sys.indexes WHERE name = @p1 AND object_id = OBJECT_ID(@p2)`, "idx_user_activity_user", table).Scan(&hasIndex); err != nil {
		return err
	}
	if hasIndex == 0 {
		if _, err := conn.ExecContext(ctx, `CREATE INDEX [idx_user_activity_user] ON `+table+` (user_id, event_type, created_at DESC)`); err != nil {
			return err
		}
	}
	return nil
}

func buildMSSQLSchema(source []string) ([]string, error) {
	indexed := make(map[string]map[string]bool)
	indexed["managed_agents"] = map[string]bool{"name": true}
	indexed["users"] = map[string]bool{"source": true, "external_id": true}
	indexed["admins"] = map[string]bool{"source": true, "external_id": true}
	var indexes []mssqlIndexDefinition
	for _, statement := range source {
		if match := mssqlCreateTablePattern.FindStringSubmatch(strings.TrimSpace(statement)); match != nil {
			for _, definition := range splitSQLDefinitions(match[2]) {
				markMSSQLIndexedColumns(match[1], definition, indexed)
				if index, ok := parseMySQLInlineIndex(match[1], definition); ok {
					indexes = append(indexes, index)
					if indexed[index.table] == nil {
						indexed[index.table] = make(map[string]bool)
					}
					for _, field := range splitSQLDefinitions(index.fields) {
						parts := strings.Fields(strings.TrimSpace(field))
						if len(parts) != 0 {
							indexed[index.table][normalizeMSSQLIndexField(parts[0])] = true
						}
					}
				}
			}
			continue
		}
		if match := mssqlCreateIndexPattern.FindStringSubmatch(strings.TrimSpace(statement)); match != nil {
			indexes = append(indexes, mssqlIndexDefinition{name: match[2], table: match[3], unique: match[1] != "", fields: match[4]})
			if indexed[match[3]] == nil {
				indexed[match[3]] = make(map[string]bool)
			}
			for _, field := range splitSQLDefinitions(match[4]) {
				parts := strings.Fields(strings.TrimSpace(field))
				if len(parts) != 0 {
					indexed[match[3]][normalizeMSSQLIndexField(parts[0])] = true
				}
			}
		}
	}

	var tables, additions, indexesSQL, other []string
	for _, statement := range source {
		statement = strings.TrimSpace(statement)
		if match := mssqlCreateTablePattern.FindStringSubmatch(statement); match != nil {
			tableName, err := resolveMSSQLTableName(match[1])
			if err != nil {
				return nil, fmt.Errorf("resolve SQL Server table %q: %w", match[1], err)
			}
			definitions, err := resolveRemoteTableReferences("mssql", match[2])
			if err != nil {
				return nil, err
			}
			columns := make([]string, 0)
			for _, definition := range splitSQLDefinitions(definitions) {
				if _, ok := parseMySQLInlineIndex(match[1], definition); ok {
					continue
				}
				converted, err := convertMSSQLDefinition(match[1], definition, indexed)
				if err != nil {
					return nil, err
				}
				columns = append(columns, converted)
			}
			tables = append(tables, fmt.Sprintf("IF OBJECT_ID(N'%s', N'U') IS NULL CREATE TABLE %s (%s)", tableName, tableName, strings.Join(columns, ", ")))
			for _, definition := range splitSQLDefinitions(match[2]) {
				if _, ok := parseMySQLInlineIndex(match[1], definition); ok {
					continue
				}
				addition, ok, err := convertMSSQLGuardedColumn(match[1], definition, indexed)
				if err != nil {
					return nil, err
				}
				if ok {
					additions = append(additions, addition)
				}
			}
			continue
		}
		if mssqlCreateIndexPattern.MatchString(statement) {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(statement)), "INSERT IGNORE INTO ADMINS") {
			converted, err := convertMSSQLStatement(statement)
			if err != nil {
				return nil, err
			}
			if converted != "" {
				other = append(other, converted)
			}
			continue
		}
		statement, err := resolveRemoteTableReferences("mssql", statement)
		if err != nil {
			return nil, err
		}
		converted, err := convertMSSQLStatement(statement)
		if err != nil {
			return nil, err
		}
		if converted != "" {
			other = append(other, converted)
		}
	}
	for _, index := range indexes {
		tableName, err := resolveMSSQLTableName(index.table)
		if err != nil {
			return nil, fmt.Errorf("resolve SQL Server index table %q: %w", index.table, err)
		}
		kind := ""
		if index.unique {
			kind = "UNIQUE "
		}
		indexesSQL = append(indexesSQL, fmt.Sprintf("IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'%s' AND object_id = OBJECT_ID(N'%s')) CREATE %sINDEX [%s] ON %s (%s)", index.name, tableName, kind, index.name, tableName, convertMSSQLIdentifiers(index.fields)))
	}
	output := make([]string, 0, len(tables)+len(additions)+len(indexesSQL)+len(other))
	output = append(output, tables...)
	output = append(output, additions...)
	output = append(output, indexesSQL...)
	output = append(output, other...)
	return output, nil
}

func convertMSSQLGuardedColumn(table, definition string, indexed map[string]map[string]bool) (string, bool, error) {
	upper := strings.ToUpper(strings.TrimSpace(definition))
	if strings.HasPrefix(upper, "CONSTRAINT ") || strings.HasPrefix(upper, "PRIMARY KEY") || strings.HasPrefix(upper, "FOREIGN KEY") || strings.HasPrefix(upper, "UNIQUE (") || strings.HasPrefix(upper, "CHECK (") {
		return "", false, nil
	}
	if strings.Contains(upper, "AUTO_INCREMENT") || strings.Contains(upper, " PRIMARY KEY") {
		return "", false, nil
	}
	nullable := strings.Contains(upper, " NULL") && !strings.Contains(upper, " NOT NULL")
	if !strings.Contains(upper, " DEFAULT ") && !nullable {
		return "", false, nil
	}
	fields := strings.Fields(definition)
	if len(fields) < 2 {
		return "", false, fmt.Errorf("unsupported SQL Server column definition %q", definition)
	}
	column := strings.Trim(fields[0], "`[]")
	if !validSQLIdentifier(column) {
		return "", false, fmt.Errorf("invalid SQL Server column identifier %q", column)
	}
	columnDefinition := "[" + column + "] " + strings.Join(fields[1:], " ")
	columnDefinition = convertMSSQLTypes(columnDefinition, indexed[table][column])
	tableName, err := resolveMSSQLTableName(table)
	if err != nil {
		return "", false, err
	}
	return fmt.Sprintf("IF OBJECT_ID(N'%s', N'U') IS NOT NULL AND COL_LENGTH(N'%s', N'%s') IS NULL ALTER TABLE %s ADD %s", tableName, tableName, column, tableName, columnDefinition), true, nil
}

func markMSSQLIndexedColumns(table, definition string, indexed map[string]map[string]bool) {
	upper := strings.ToUpper(definition)
	fields := strings.Fields(definition)
	if len(fields) < 2 {
		return
	}
	var columns []string
	if strings.Contains(upper, "PRIMARY KEY") || strings.Contains(upper, "FOREIGN KEY") || strings.HasPrefix(upper, "UNIQUE ") {
		if strings.HasPrefix(upper, "CONSTRAINT ") || strings.HasPrefix(upper, "PRIMARY KEY") || strings.HasPrefix(upper, "FOREIGN KEY") || strings.HasPrefix(upper, "UNIQUE ") {
			open := strings.IndexByte(definition, '(')
			close := strings.LastIndexByte(definition, ')')
			if open >= 0 && close > open {
				for _, field := range splitSQLDefinitions(definition[open+1 : close]) {
					parts := strings.Fields(strings.TrimSpace(field))
					if len(parts) != 0 {
						columns = append(columns, normalizeMSSQLIndexField(parts[0]))
					}
				}
			}
		} else {
			columns = append(columns, strings.Trim(fields[0], "`[]"))
		}
	} else if strings.Contains(upper, " UNIQUE") || strings.Contains(upper, " PRIMARY KEY") {
		columns = append(columns, strings.Trim(fields[0], "`[]"))
	}
	if len(columns) == 0 {
		return
	}
	if indexed[table] == nil {
		indexed[table] = make(map[string]bool)
	}
	for _, column := range columns {
		indexed[table][column] = true
	}
}

func normalizeMSSQLIndexField(value string) string {
	if match := mssqlIndexFieldPattern.FindStringSubmatch(strings.Trim(value, "`[]")); match != nil {
		return match[1]
	}
	return strings.Trim(value, "`[]")
}

func splitSQLDefinitions(value string) []string {
	var result []string
	depth := 0
	quote := byte(0)
	start := 0
	for i := 0; i < len(value); i++ {
		c := value[i]
		if quote != 0 {
			if c == quote {
				if i+1 < len(value) && value[i+1] == quote {
					i++
				} else {
					quote = 0
				}
			}
			continue
		}
		if c == '\'' || c == '`' {
			quote = c
		} else if c == '(' {
			depth++
		} else if c == ')' {
			depth--
		} else if c == ',' && depth == 0 {
			result = append(result, strings.TrimSpace(value[start:i]))
			start = i + 1
		}
	}
	if tail := strings.TrimSpace(value[start:]); tail != "" {
		result = append(result, tail)
	}
	return result
}

func parseMySQLInlineIndex(table, definition string) (mssqlIndexDefinition, bool) {
	fields := strings.Fields(definition)
	if len(fields) < 2 {
		return mssqlIndexDefinition{}, false
	}
	var unique bool
	prefixLength := 1
	switch strings.ToUpper(fields[0]) {
	case "KEY", "INDEX":
	case "UNIQUE":
		if strings.ToUpper(fields[1]) != "KEY" && strings.ToUpper(fields[1]) != "INDEX" {
			return mssqlIndexDefinition{}, false
		}
		unique = true
		prefixLength = 2
	default:
		return mssqlIndexDefinition{}, false
	}
	open := strings.IndexByte(definition, '(')
	close := strings.LastIndexByte(definition, ')')
	if open < 0 || close <= open {
		return mssqlIndexDefinition{}, false
	}
	indexPrefix := strings.Fields(strings.TrimSpace(definition[:open]))
	if len(indexPrefix) != prefixLength+1 {
		return mssqlIndexDefinition{}, false
	}
	name := strings.Trim(indexPrefix[prefixLength], "`[]")
	fieldList := strings.TrimSpace(definition[open+1 : close])
	return mssqlIndexDefinition{name: name, table: table, unique: unique, fields: fieldList}, true
}

func convertMSSQLDefinition(table, definition string, indexed map[string]map[string]bool) (string, error) {
	definition = strings.TrimSpace(definition)
	upper := strings.ToUpper(definition)
	if strings.HasPrefix(upper, "CONSTRAINT ") || strings.HasPrefix(upper, "PRIMARY KEY") || strings.HasPrefix(upper, "FOREIGN KEY") || strings.HasPrefix(upper, "UNIQUE (") || strings.HasPrefix(upper, "CHECK (") {
		return convertMSSQLTypes(definition, false), nil
	}
	fields := strings.Fields(definition)
	if len(fields) < 2 {
		return "", fmt.Errorf("unsupported SQL Server table definition %q", definition)
	}
	column := strings.Trim(fields[0], "`[]")
	if !validSQLIdentifier(column) {
		return "", fmt.Errorf("invalid SQL Server column identifier %q", column)
	}
	columnDefinition := "[" + column + "] " + strings.Join(fields[1:], " ")
	columnDefinition = mssqlUUIDTypePattern.ReplaceAllString(columnDefinition, "UNIQUEIDENTIFIER")
	columnDefinition = convertMSSQLTypes(columnDefinition, indexed[table][column])
	if strings.EqualFold(fields[1], "JSON") {
		columnDefinition += " CHECK (ISJSON([" + column + "]) = 1)"
	}
	return columnDefinition, nil
}

func convertMSSQLStatement(statement string) (string, error) {
	if strings.HasPrefix(strings.ToUpper(statement), "ALTER TABLE SRV_CLUSTER_STATE MODIFY COLUMN") {
		return "", nil
	}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(statement)), "INSERT IGNORE INTO ADMINS") {
		return convertMSSQLLegacyAdminInsert(statement)
	}
	if strings.Contains(strings.ToUpper(statement), "ADD COLUMN IF NOT EXISTS") {
		return convertMSSQLAddColumn(statement)
	}
	return convertMSSQLTypes(statement, false), nil
}

func convertMSSQLLegacyAdminInsert(statement string) (string, error) {
	normalized := strings.Join(strings.Fields(statement), " ")
	expected := "INSERT IGNORE INTO admins (username, password, email, role, enabled, created_at, updated_at, source) SELECT username, password_hash, email, 'admin', TRUE, UNIX_TIMESTAMP(created_at), UNIX_TIMESTAMP(created_at), 'local' FROM users WHERE is_admin = TRUE ORDER BY id"
	if !strings.EqualFold(normalized, expected) {
		return "", fmt.Errorf("unsupported SQL Server legacy administrator migration statement")
	}
	adminTable, err := ResolveTableName("mssql", "admins")
	if err != nil {
		return "", err
	}
	usersTable, err := ResolveTableName("mssql", "users")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`INSERT INTO %s ([username], [password], [email], [role], [enabled], [created_at], [updated_at], [source])
SELECT source.[username], source.[password_hash], source.[email], N'admin', 1,
	DATEDIFF_BIG(SECOND, '1970-01-01', source.[created_at]),
	DATEDIFF_BIG(SECOND, '1970-01-01', source.[created_at]), N'local'
FROM %s AS source
WHERE source.[is_admin] = 1
	AND NOT EXISTS (SELECT 1 FROM %s AS existing WHERE existing.[username] = source.[username]);`, adminTable, usersTable, adminTable), nil
}

func convertMSSQLAddColumn(statement string) (string, error) {
	fields := strings.Fields(statement)
	if len(fields) < 10 {
		return "", fmt.Errorf("unsupported SQL Server add-column statement %q", statement)
	}
	table := strings.Trim(fields[2], "`[]")
	column := strings.Trim(fields[8], "`[]")
	definition := strings.Join(fields[9:], " ")
	if !validSQLIdentifier(table) || !validSQLIdentifier(column) {
		return "", fmt.Errorf("invalid SQL Server add-column target in %q", statement)
	}
	tableName, err := ResolveTableName("mssql", table)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("IF COL_LENGTH(N'%s', N'%s') IS NULL ALTER TABLE %s ADD [%s] %s", tableName, column, tableName, column, convertMSSQLTypes(definition, false)), nil
}

func convertMSSQLTypes(statement string, indexed bool) string {
	statement = replaceMySQLQuotedIdentifiers(statement)
	statement = mssqlUUIDTypePattern.ReplaceAllString(statement, "UNIQUEIDENTIFIER")
	statement = strings.ReplaceAll(statement, " CHARACTER SET ascii", "")
	statement = strings.ReplaceAll(statement, "AUTO_INCREMENT", "IDENTITY(1,1)")
	statement = strings.ReplaceAll(statement, "LONGBLOB", "VARBINARY(MAX)")
	statement = strings.ReplaceAll(statement, "MEDIUMBLOB", "VARBINARY(MAX)")
	statement = strings.ReplaceAll(statement, "BLOB", "VARBINARY(MAX)")
	statement = strings.ReplaceAll(statement, "TINYINT(1)", "BIT")
	statement = strings.ReplaceAll(statement, "BOOLEAN", "BIT")
	statement = mssqlUnixTimestampColumnPattern.ReplaceAllString(statement, "DATEDIFF_BIG(SECOND, '1970-01-01', $1)")
	statement = strings.ReplaceAll(statement, "CURRENT_TIMESTAMP", "SYSUTCDATETIME()")
	statement = strings.ReplaceAll(statement, "(UNIX_TIMESTAMP())", "(DATEDIFF_BIG(SECOND, '19700101', SYSUTCDATETIME()))")
	statement = strings.ReplaceAll(statement, "UNIX_TIMESTAMP()", "DATEDIFF_BIG(SECOND, '19700101', SYSUTCDATETIME())")
	statement = strings.ReplaceAll(statement, "TIMESTAMP", "DATETIME2")
	statement = strings.ReplaceAll(statement, " ON UPDATE SYSUTCDATETIME()", "")
	statement = strings.ReplaceAll(statement, "MEDIUMINT", "INT")
	stringType := "NVARCHAR(MAX)"
	if indexed {
		stringType = "NVARCHAR(255)"
	}
	statement = mssqlMySQLStringTypePattern.ReplaceAllString(statement, stringType)
	statement = mssqlJSONTypePattern.ReplaceAllString(statement, "NVARCHAR(MAX)")
	statement = strings.ReplaceAll(statement, "DEFAULT TRUE", "DEFAULT 1")
	statement = strings.ReplaceAll(statement, "DEFAULT FALSE", "DEFAULT 0")
	statement = strings.ReplaceAll(statement, "= TRUE", "= 1")
	statement = strings.ReplaceAll(statement, "= FALSE", "= 0")
	statement = strings.ReplaceAll(statement, "ON DELETE CASCADE", "ON DELETE NO ACTION")
	return statement
}

func replaceMySQLQuotedIdentifiers(statement string) string {
	var output strings.Builder
	for i := 0; i < len(statement); {
		if statement[i] != '`' {
			output.WriteByte(statement[i])
			i++
			continue
		}
		end := strings.IndexByte(statement[i+1:], '`')
		if end < 0 {
			output.WriteByte(statement[i])
			i++
			continue
		}
		end += i + 1
		identifier := statement[i+1 : end]
		if validSQLIdentifier(identifier) {
			output.WriteByte('[')
			output.WriteString(identifier)
			output.WriteByte(']')
		} else {
			output.WriteString(statement[i : end+1])
		}
		i = end + 1
	}
	return output.String()
}

func convertMSSQLIdentifiers(value string) string {
	fields := strings.Split(value, ",")
	for i, field := range fields {
		field = strings.TrimSpace(field)
		parts := strings.Fields(field)
		if len(parts) == 0 {
			continue
		}
		name := strings.Trim(parts[0], "`[]")
		match := mssqlIndexFieldPattern.FindStringSubmatch(name)
		if match == nil {
			fields[i] = "[" + name + "]"
			continue
		}
		fields[i] = "[" + match[1] + "]"
		if match[2] != "" {
			fields[i] += " " + strings.ToUpper(match[2])
		}
	}
	return strings.Join(fields, ", ")
}

func ensureMSSQLPostMigrationColumns(ctx context.Context, db schemaDB) error {
	for _, item := range []struct{ table, column, definition string }{
		{"learned_origins", "scheme", "VARCHAR(8) NOT NULL DEFAULT 'https'"},
		{"builds", "failure_reason", "NVARCHAR(64) NOT NULL DEFAULT N''"},
		{"projects", "storage_connection_id", "NVARCHAR(64) NOT NULL DEFAULT N''"},
		{"artifacts", "storage_connection_id", "NVARCHAR(64) NOT NULL DEFAULT N''"},
		{"artifacts", "storage_state", "NVARCHAR(16) NOT NULL DEFAULT N'ready'"},
		{"security_thanks", "handle", "NVARCHAR(120) NULL"},
		{"security_thanks", "visible", "BIT NOT NULL DEFAULT 1"},
		{"security_reports", "researcher_language", "NVARCHAR(255) NOT NULL DEFAULT N'en'"},
		{"users", "password_changed_at", "BIGINT NOT NULL DEFAULT 0"},
		{"users", "role", "NVARCHAR(32) NOT NULL DEFAULT N'user'"},
		{"users", "must_change_password", "BIT NOT NULL DEFAULT 0"},
		{"users", "last_login", "BIGINT NULL"},
		{"users", "failed_attempts", "INT NOT NULL DEFAULT 0"},
		{"users", "locked_until", "BIGINT NULL"},
		{"users", "account_status", "NVARCHAR(16) NOT NULL DEFAULT N'active'"},
		{"users", "verified", "BIT NOT NULL DEFAULT 0"},
		{"users", "deleted_at", "BIGINT NULL"},
		{"users", "purge_after", "BIGINT NULL"},
		{"users", "display_name", "NVARCHAR(MAX) NULL"},
		{"users", "bio", "NVARCHAR(MAX) NULL"},
		{"users", "location", "NVARCHAR(MAX) NULL"},
		{"users", "website", "NVARCHAR(MAX) NULL"},
		{"users", "timezone", "NVARCHAR(MAX) NULL"},
		{"users", "visibility", "NVARCHAR(16) NOT NULL DEFAULT N'public'"},
		{"users", "org_visibility", "BIT NOT NULL DEFAULT 1"},
		{"users", "profile_updated_at", "BIGINT NOT NULL DEFAULT 0"},
		{"admins", "password_changed_at", "BIGINT NOT NULL DEFAULT 0"},
		{"admins", "must_change_password", "BIT NOT NULL DEFAULT 0"},
		{"managed_agents", "ip_address", "NVARCHAR(45) NOT NULL DEFAULT N''"},
		{"managed_agents", "uptime_seconds", "BIGINT NOT NULL DEFAULT 0"},
		{"managed_agents", "interval_seconds", "BIGINT NOT NULL DEFAULT 30"},
		{"managed_agents", "connected_at", "BIGINT NULL"},
		{"managed_agent_metrics", "custom_metrics", "NVARCHAR(MAX) NULL"},
		{"managed_agent_metrics", "recorded_at", "NVARCHAR(MAX) NULL"},
		{"nodes", "public_url", "NVARCHAR(2048) NOT NULL DEFAULT N''"},
		{"nodes", "version", "NVARCHAR(64) NOT NULL DEFAULT N''"},
		{"nodes", "commit_hash", "NVARCHAR(64) NOT NULL DEFAULT N''"},
		{"nodes", "joined_at", "DATETIME2 NULL"},
		{"nodes", "system_info", "NVARCHAR(MAX) NULL"},
		{"nodes", "uptime_seconds", "BIGINT NOT NULL DEFAULT 0"},
		{"nodes", "installation_secret_version", "BIGINT NOT NULL DEFAULT 0"},
		{"nodes", "server_security_encryption_key_version", "BIGINT NOT NULL DEFAULT 0"},
		{"nodes", "cookie_signing_key_version", "BIGINT NOT NULL DEFAULT 0"},
		{"nodes", "csrf_token_secret_version", "BIGINT NOT NULL DEFAULT 0"},
		{"nodes", "learned_origins_version", "DATETIME2 NULL"},
		{"cluster_join_tokens", "hostname", "NVARCHAR(253) NOT NULL DEFAULT N''"},
		{"cluster_join_tokens", "label", "NVARCHAR(80) NOT NULL DEFAULT N''"},
		{"cluster_join_tokens", "created_by", "NVARCHAR(128) NOT NULL DEFAULT N''"},
		{"cluster_join_tokens", "created_on", "NVARCHAR(63) NOT NULL DEFAULT N''"},
		{"cluster_join_tokens", "used_by", "NVARCHAR(63) NULL"},
		{"cluster_join_tokens", "lockout_until", "DATETIME2 NULL"},
	} {
		if !validSQLIdentifier(item.table) || !validSQLIdentifier(item.column) {
			return fmt.Errorf("invalid SQL Server migration identifier %q.%q", item.table, item.column)
		}
		tableName, err := ResolveTableName("mssql", item.table)
		if err != nil {
			return fmt.Errorf("resolve SQL Server migration table %q: %w", item.table, err)
		}
		query := fmt.Sprintf("IF COL_LENGTH(N'%s', N'%s') IS NULL ALTER TABLE %s ADD [%s] %s", tableName, item.column, tableName, item.column, item.definition)
		if _, err := db.ExecContext(ctx, query); err != nil && !isMSSQLDuplicateColumnError(err) {
			return fmt.Errorf("ensure SQL Server column %s.%s: %w", item.table, item.column, err)
		}
	}
	return nil
}

func ensureMSSQLAuditColumns(ctx context.Context, db schemaDB) error {
	columns := make(map[string]bool)
	auditTable, err := ResolveTableName("mssql", "audit_log")
	if err != nil {
		return err
	}
	physicalAuditTable := strings.TrimPrefix(auditTable, "dbo.")
	rows, err := db.QueryContext(ctx, `SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = N'`+physicalAuditTable+`'`)
	if err != nil {
		return fmt.Errorf("inspect SQL Server audit columns: %w", err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan SQL Server audit column: %w", err)
		}
		columns[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read SQL Server audit columns: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close SQL Server audit columns: %w", err)
	}
	needsBackfill := !columns["category"] || !columns["severity"] || !columns["actor_type"] || !columns["actor_id"]
	for _, item := range []struct{ name, definition string }{
		{"category", "VARCHAR(64) NOT NULL DEFAULT 'other'"},
		{"severity", "VARCHAR(16) NOT NULL DEFAULT 'info'"},
		{"actor_type", "VARCHAR(32) NOT NULL DEFAULT 'system'"},
		{"actor_id", "NVARCHAR(255) NULL"},
	} {
		if columns[item.name] {
			continue
		}
		query := fmt.Sprintf("IF COL_LENGTH(N'%s', N'%s') IS NULL ALTER TABLE %s ADD [%s] %s", auditTable, item.name, auditTable, item.name, item.definition)
		if _, err := db.ExecContext(ctx, query); err != nil && !isMSSQLDuplicateColumnError(err) {
			return fmt.Errorf("add SQL Server audit column %s: %w", item.name, err)
		}
	}
	if !needsBackfill {
		return nil
	}
	_, err = db.ExecContext(ctx, `UPDATE `+auditTable+` SET
		category = CASE
			WHEN action LIKE '%login%' OR action LIKE '%logout%' OR action = 'user.register' THEN 'authentication'
			WHEN action LIKE 'settings.%' OR action LIKE 'admin.settings%' THEN 'configuration'
			WHEN action LIKE 'security.%' THEN 'security'
			WHEN action LIKE 'admin.%' THEN 'admin'
			WHEN action LIKE 'user.%' THEN 'user'
			WHEN action LIKE 'org.%' THEN 'org'
			WHEN action LIKE 'project.%' THEN 'project'
			WHEN action LIKE 'build.%' THEN 'build'
			WHEN action LIKE 'credential.%' THEN 'credential'
			WHEN action LIKE 'node.%' THEN 'node'
			ELSE 'other' END,
		severity = CASE WHEN success = 1 THEN 'info' ELSE 'warn' END,
		actor_type = CASE
			WHEN user_id > 0 THEN 'owner'
			WHEN username = 'anonymous' THEN 'anonymous'
			WHEN username IN ('system', 'scheduler', 'server') OR username = '' THEN 'system'
			ELSE 'operator' END,
		actor_id = CASE
			WHEN user_id > 0 THEN CAST(user_id AS NVARCHAR(255))
			WHEN username NOT IN ('system', 'scheduler', 'server', 'anonymous', '') THEN username
			ELSE NULL END
		WHERE category = 'other' OR severity = 'info' OR (actor_type = 'system' AND actor_id IS NULL)`)
	if err != nil {
		return fmt.Errorf("backfill SQL Server audit columns: %w", err)
	}
	return nil
}

func validSQLIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '_' {
			continue
		}
		return false
	}
	return true
}
