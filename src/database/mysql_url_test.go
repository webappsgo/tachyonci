package database

import (
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestMySQLURLToDSNInitializesConnectionParameters(t *testing.T) {
	for _, test := range []struct {
		name string
		url  string
	}{
		{name: "mysql", url: "mysql://build-user@127.0.0.1:3306/tachyonci_test"},
		{name: "mariadb", url: "mariadb://build-user@127.0.0.1:3306/tachyonci_test?charset=utf8mb4"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dsn, err := mysqlURLToDSN(test.url)
			if err != nil {
				t.Fatalf("mysqlURLToDSN() error = %v", err)
			}
			cfg, err := mysql.ParseDSN(dsn)
			if err != nil {
				t.Fatalf("parse converted DSN: %v", err)
			}
			if cfg.User != "build-user" || cfg.DBName != "tachyonci_test" || !cfg.ParseTime || !strings.Contains(dsn, "charset=utf8mb4") {
				t.Errorf("converted DSN config = user %q, db %q, parseTime %t, charset %q", cfg.User, cfg.DBName, cfg.ParseTime, cfg.Params["charset"])
			}
		})
	}
}

func TestMySQLURLToDSNRejectsMissingHost(t *testing.T) {
	if _, err := mysqlURLToDSN("mysql:///tachyonci_test"); err == nil {
		t.Fatal("mysqlURLToDSN() accepted a URL without a host")
	}
}
