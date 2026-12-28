package security

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	dbdrivers "github.com/webappsgo/tachyonci/src/database"
)

func TestSQLRepositoryResolvesSecurityReportTablesForDatabaseMode(t *testing.T) {
	tests := []struct {
		name    string
		dialect string
		want    string
	}{
		{name: "SQLite", dialect: "sqlite", want: "SELECT * FROM build_security_reports JOIN builds JOIN projects"},
		{name: "PostgreSQL", dialect: "postgres", want: "SELECT * FROM usr_build_security_reports JOIN usr_builds JOIN usr_projects"},
		{name: "MSSQL", dialect: "mssql", want: "SELECT * FROM dbo.usr_build_security_reports JOIN dbo.usr_builds JOIN dbo.usr_projects"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &SQLRepository{dialect: test.dialect}
			got, err := repository.resolveQuery("SELECT * FROM build_security_reports JOIN builds JOIN projects ON projects.id = builds.project_id")
			if err != nil {
				t.Fatalf("resolveQuery() error = %v", err)
			}
			if got != test.want+" ON projects.id = builds.project_id" {
				t.Errorf("resolveQuery() = %q, want %q", got, test.want+" ON projects.id = builds.project_id")
			}
		})
	}
}

func TestSecurityReportsUseOwningUsersStore(t *testing.T) {
	ctx := context.Background()
	db, err := dbdrivers.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`INSERT INTO users (username,email,password_hash,role_id) VALUES ('security-owner','security@example.test','hash',3)`,
		`INSERT INTO projects (user_id,name,repository_url) VALUES (1,'security-project','https://example.test/repo.git')`,
		`INSERT INTO builds (project_id,build_number,status) VALUES (1,1,'completed')`,
	} {
		if _, err := db.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	repository := NewSQLRepositoryWithDatabase(db)
	report := &SecurityReport{BuildID: 1, ScanType: ScanTypeVulnerability, Tool: "trivy", TotalCount: 1, CriticalCount: 1, Details: map[string]interface{}{"finding": "test"}, CreatedAt: time.Now().UTC()}
	if err := repository.CreateReport(ctx, report); err != nil {
		t.Fatal(err)
	}
	if reports, err := repository.GetReportByBuildID(ctx, 1); err != nil || len(reports) != 1 || reports[0].ID != report.ID {
		t.Fatalf("owner store reports = (%+v, %v)", reports, err)
	}
	if reports, err := repository.ListReports(ctx, map[string]interface{}{"user_id": 1}); err != nil || len(reports) != 1 {
		t.Fatalf("owner filtered reports = (%+v, %v)", reports, err)
	}
	if err := repository.DeleteReportsByBuildID(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if reports, err := repository.GetReportByBuildID(ctx, 1); err != nil || len(reports) != 0 {
		t.Fatalf("reports after owner store delete = (%+v, %v)", reports, err)
	}
}

func TestSQLRepositoryScopesSecurityReportsToBuildOwner(t *testing.T) {
	ctx := context.Background()
	db, err := dbdrivers.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: filepath.Join(t.TempDir(), "security-owner.db"), MaxConns: 2, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("open SQLite test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate SQLite test database: %v", err)
	}
	for _, statement := range []string{
		`INSERT INTO users (id, username, email, password_hash, role_id) VALUES (11, 'security-owner-1', 'security1@example.test', 'hash', 3), (22, 'security-owner-2', 'security2@example.test', 'hash', 3)`,
		`INSERT INTO projects (id, user_id, name, repository_url) VALUES (1, 11, 'security-project-1', 'https://example.test/one.git'), (2, 22, 'security-project-2', 'https://example.test/two.git')`,
		`INSERT INTO builds (id, project_id, build_number, status) VALUES (101, 1, 1, 'completed'), (202, 2, 1, 'completed')`,
		`INSERT INTO build_security_reports (id, build_id, scan_type, tool, details) VALUES (1, 101, 'vulnerability', 'scanner', '{}'), (2, 202, 'vulnerability', 'scanner', '{}')`,
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			t.Fatalf("initialize report ownership fixture: %v", err)
		}
	}

	repository := NewSQLRepositoryWithDatabase(db)
	for _, tc := range []struct {
		userID int
		build  int
	}{
		{userID: 11, build: 101},
		{userID: 22, build: 202},
	} {
		reports, err := repository.ListReports(ctx, map[string]interface{}{"user_id": tc.userID})
		if err != nil {
			t.Fatalf("list reports for user %d: %v", tc.userID, err)
		}
		if len(reports) != 1 || reports[0].BuildID != tc.build {
			t.Errorf("reports for user %d = %+v, want only build %d", tc.userID, reports, tc.build)
		}
	}
	for _, userID := range []int{0, -1} {
		reports, err := repository.ListReports(ctx, map[string]interface{}{"user_id": userID})
		if err != nil {
			t.Fatalf("list reports with invalid user %d: %v", userID, err)
		}
		if len(reports) != 0 {
			t.Errorf("reports for invalid user %d = %+v, want none", userID, reports)
		}
	}
}
