package database

import (
	"strings"
	"testing"
)

func TestLibSQLPreservesDriverIdentityAndUsesSQLiteSyntax(t *testing.T) {
	db := &Database{dbType: "libsql"}
	if got := db.GetType(); got != "libsql" {
		t.Fatalf("GetType() = %q, want libsql driver name", got)
	}
	if got := db.Dialect(); got != "sqlite" {
		t.Fatalf("Dialect() = %q, want SQLite SQL syntax", got)
	}
	if got := db.DriverType(); got != "libsql" {
		t.Fatalf("DriverType() = %q, want libsql", got)
	}
}

func TestLibSQLConnectKeepsTokenOutsideURLAndRejectsForbiddenParameters(t *testing.T) {
	driver := &LibSQLDriver{Token: "private-token"}
	db, err := driver.Connect("libsql://database.example.test")
	if err != nil {
		t.Fatalf("Connect() with separate token: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	for _, queryKey := range []string{"authToken", "auth_token", "jwt", "tls"} {
		dsn := "libsql://database.example.test?" + queryKey + "=private-token"
		if _, err := driver.Connect(dsn); err == nil || strings.Contains(err.Error(), "private-token") {
			t.Errorf("Connect(%s) error = %v; want redacted rejection", queryKey, err)
		}
	}
	if _, err := driver.Connect("libsql://user:private-token@database.example.test"); err == nil || strings.Contains(err.Error(), "private-token") {
		t.Errorf("Connect() with URL credentials error = %v; want redacted rejection", err)
	}
	if _, err := driver.Connect("file:///tmp/database.db"); err == nil {
		t.Fatal("Connect() accepted a local file URL for the remote-only driver")
	}
}

func TestLibSQLPlainHTTPRequiresPrivateHost(t *testing.T) {
	driver := &LibSQLDriver{}
	for _, test := range []struct {
		url string
		ok  bool
	}{
		{url: "http://192.168.1.10:8080", ok: true},
		{url: "http://127.0.0.1:8080", ok: true},
		{url: "http://192.0.2.10:8080", ok: false},
	} {
		db, err := driver.Connect(test.url)
		if test.ok {
			if err != nil {
				t.Errorf("Connect(%q): %v", test.url, err)
				continue
			}
			if err := db.Close(); err != nil {
				t.Errorf("Close(): %v", err)
			}
		} else if err == nil {
			_ = db.Close()
			t.Errorf("Connect(%q) accepted a non-private HTTP host", test.url)
		}
	}
}
