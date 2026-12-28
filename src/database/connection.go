package database

import (
	"context"
	"crypto/x509"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

// CheckConnection verifies one submitted database connection without running
// migrations or creating a local SQLite database.
func CheckConnection(ctx context.Context, cfg config.DatabaseConfig) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	driverName := strings.ToLower(strings.TrimSpace(cfg.Type))
	if driverName == "" {
		driverName = strings.ToLower(strings.TrimSpace(cfg.Driver))
	}
	if driverName == "sqlite" {
		return testSQLiteConnection(ctx, cfg.DSN)
	}
	var driver Driver
	var err error
	var databaseCAPool *x509.CertPool
	if dbCAConfigured(cfg) {
		if _, err = caMode(cfg); err != nil {
			return err
		}
		databaseCAPool, err = loadDatabaseCA(cfg.SSLCa)
		if err != nil {
			return err
		}
	}
	clientCertificate, err := loadDatabaseClientCertificate(cfg.SSLCert, cfg.SSLKey)
	if err != nil {
		return err
	}
	sslMode := configuredSSLMode(cfg)
	if dbCAConfigured(cfg) && sslMode == "" {
		sslMode = "verify-full"
	} else if clientCertificate != nil && sslMode == "" {
		sslMode = "require"
	}
	switch driverName {
	case "libsql", "turso":
		driver = &LibSQLDriver{Token: cfg.Token}
	case "postgres", "postgresql":
		driver = &PostgresDriver{CAPool: databaseCAPool, ClientCertificate: clientCertificate, SSLMode: sslMode}
	case "mysql", "mariadb":
		driver = &MySQLDriver{CAPool: databaseCAPool, ClientCertificate: clientCertificate, SSLMode: sslMode}
	case "mssql", "sqlserver":
		driver = MSSQLConnector{CAPool: databaseCAPool, ClientCertificate: clientCertificate, SSLMode: sslMode}
	default:
		return fmt.Errorf("unsupported database type")
	}
	dsn := cfg.DSN
	if cfg.URL != "" {
		dsn, err = mergeSubmittedDatabaseURL(cfg)
		if err != nil {
			return err
		}
	} else if dsn == "" {
		dsn, err = buildSubmittedDatabaseDSN(cfg)
		if err != nil {
			return err
		}
	}
	db, err := driver.Connect(dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	return db.PingContext(ctx)
}

func mergeSubmittedDatabaseURL(cfg config.DatabaseConfig) (string, error) {
	parsed, err := url.Parse(cfg.URL)
	if err != nil || parsed.Scheme == "" {
		return "", fmt.Errorf("database URL is invalid")
	}
	query := parsed.Query()
	if cfg.SSLMode != "" {
		query.Set("sslmode", cfg.SSLMode)
		parsed.RawQuery = query.Encode()
	}
	if parsed.Hostname() == "" {
		return "", fmt.Errorf("database host is required")
	}
	return parsed.String(), nil
}

func testSQLiteConnection(ctx context.Context, dsn string) error {
	if strings.TrimSpace(dsn) == "" {
		return fmt.Errorf("database path is required")
	}
	if dsn == ":memory:" {
		db, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		return db.PingContext(ctx)
	}
	path, err := filepath.Abs(dsn)
	if err != nil {
		return fmt.Errorf("invalid SQLite path")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("SQLite database file is unavailable")
	}
	readonlyURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(path)}).String() + "?mode=ro"
	db, err := sql.Open("sqlite", readonlyURL)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	return db.PingContext(ctx)
}

func buildSubmittedDatabaseDSN(cfg config.DatabaseConfig) (string, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return "", fmt.Errorf("database host is required")
	}
	port := strings.TrimSpace(cfg.Port)
	if port == "" {
		switch strings.ToLower(cfg.Type) {
		case "postgres", "postgresql":
			port = "5432"
		case "mysql", "mariadb":
			port = "3306"
		case "mssql", "sqlserver":
			port = "1433"
		}
	}
	query := url.Values{}
	if cfg.SSLMode != "" {
		query.Set("sslmode", cfg.SSLMode)
	}
	switch strings.ToLower(cfg.Type) {
	case "postgres", "postgresql":
		value := &url.URL{Scheme: "postgres", Host: net.JoinHostPort(host, port), Path: "/" + cfg.Name}
		if cfg.Username != "" {
			value.User = url.UserPassword(cfg.Username, cfg.Password)
		}
		value.RawQuery = query.Encode()
		return value.String(), nil
	case "mysql", "mariadb":
		value := &url.URL{Scheme: "mysql", Host: net.JoinHostPort(host, port), Path: "/" + cfg.Name}
		if cfg.Username != "" {
			value.User = url.UserPassword(cfg.Username, cfg.Password)
		}
		value.RawQuery = query.Encode()
		return value.String(), nil
	case "mssql", "sqlserver":
		value := &url.URL{Scheme: "sqlserver", Host: net.JoinHostPort(host, port)}
		if cfg.Username != "" {
			value.User = url.UserPassword(cfg.Username, cfg.Password)
		}
		query.Set("database", cfg.Name)
		value.RawQuery = query.Encode()
		return value.String(), nil
	default:
		return "", fmt.Errorf("database URL is required for this driver")
	}
}
