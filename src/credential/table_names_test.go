package credential

import "testing"

func TestRepositoryResolvesCredentialTablesForDatabaseMode(t *testing.T) {
	tests := []struct {
		name    string
		dialect string
		want    string
	}{
		{name: "SQLite", dialect: "sqlite", want: "SELECT * FROM project_credentials JOIN projects"},
		{name: "PostgreSQL", dialect: "postgres", want: "SELECT * FROM usr_project_credentials JOIN usr_projects"},
		{name: "MSSQL", dialect: "mssql", want: "SELECT * FROM dbo.usr_project_credentials JOIN dbo.usr_projects"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &Repository{dialect: test.dialect}
			got, err := repository.resolveQuery("SELECT * FROM project_credentials JOIN projects ON projects.id = project_credentials.project_id")
			if err != nil {
				t.Fatalf("resolveQuery() error = %v", err)
			}
			if got != test.want+" ON projects.id = project_credentials.project_id" {
				t.Errorf("resolveQuery() = %q, want %q", got, test.want+" ON projects.id = project_credentials.project_id")
			}
		})
	}
}
