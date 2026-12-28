package database

import (
	"strings"
	"testing"
)

func TestRemoteMFASchemaUsesSingleAccountKindAwareTableSet(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql"} {
		schema := postgresMFASchema
		if dialect == "mysql" {
			schema = mysqlMFASchema
		}
		created := make(map[string]int)
		for _, statement := range schema {
			if isLegacyPrefixedMFADefinition(statement) {
				continue
			}
			resolved, err := resolveRemoteTableReferences(dialect, statement)
			if err != nil {
				t.Fatalf("resolve %s MFA schema: %v", dialect, err)
			}
			upper := strings.ToUpper(strings.TrimSpace(resolved))
			if !strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS ") {
				continue
			}
			fields := strings.Fields(resolved)
			table := strings.Trim(fields[5], "(`")
			created[table]++
			if strings.Contains(strings.ToLower(table), "totp_secrets") && !strings.Contains(resolved, "user_type") {
				t.Errorf("%s MFA schema omits account kind from %s", dialect, table)
			}
		}
		for _, table := range []string{"usr_totp_secrets", "usr_passkeys", "usr_webauthn_challenges", "usr_recovery_keys", "usr_recovery_acknowledgements", "usr_webauthn_users"} {
			if created[table] != 1 {
				t.Errorf("%s MFA schema creates %s %d times; want once", dialect, table, created[table])
			}
		}
		for _, logical := range []string{"totp_secrets", "passkeys", "webauthn_challenges", "recovery_keys", "recovery_acknowledgements", "webauthn_users"} {
			physical, err := ResolveTableName(dialect, logical)
			if err != nil {
				t.Fatalf("resolve %s MFA table %s: %v", dialect, logical, err)
			}
			if physical != "usr_"+logical {
				t.Errorf("%s MFA table %s resolves to %s; want canonical physical name usr_%s", dialect, logical, physical, logical)
			}
		}
		for _, table := range []string{"usr_passkeys", "usr_webauthn_challenges", "usr_recovery_keys", "usr_recovery_acknowledgements", "usr_webauthn_users"} {
			if statement := remoteMFACreateStatement(schema, dialect, table); statement != "" && !strings.Contains(statement, "user_type") {
				t.Errorf("%s MFA schema omits account kind from %s", dialect, table)
			}
		}
	}
}

func remoteMFACreateStatement(schema []string, dialect, physicalTable string) string {
	for _, statement := range schema {
		resolved, err := resolveRemoteTableReferences(dialect, statement)
		if err != nil {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(resolved))
		if strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS ") && strings.Contains(upper, "CREATE TABLE IF NOT EXISTS "+strings.ToUpper(physicalTable)+" ") {
			return resolved
		}
	}
	return ""
}

func TestMSSQLMFASchemaUsesCanonicalPrefixedTables(t *testing.T) {
	filtered := make([]string, 0, len(mysqlMFASchema))
	for _, statement := range mysqlMFASchema {
		if !isLegacyPrefixedMFADefinition(statement) {
			filtered = append(filtered, statement)
		}
	}
	statements, err := buildMSSQLSchema(filtered)
	if err != nil {
		t.Fatalf("build MSSQL MFA schema: %v", err)
	}
	for _, table := range []string{"usr_totp_secrets", "usr_passkeys", "usr_webauthn_challenges", "usr_recovery_keys", "usr_recovery_acknowledgements", "usr_webauthn_users"} {
		want := "CREATE TABLE dbo." + table
		found := false
		for _, statement := range statements {
			if strings.Contains(statement, want) {
				found = true
				if strings.Contains(statement, "user_id BIGINT NOT NULL UNIQUE") && table == "usr_totp_secrets" {
					t.Errorf("MSSQL %s retains the user-only unique constraint", table)
				}
				break
			}
		}
		if !found {
			t.Errorf("MSSQL MFA schema does not create %s", want)
		}
	}
}
