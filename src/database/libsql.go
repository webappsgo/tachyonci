package database

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"time"

	"github.com/tursodatabase/libsql-client-go/libsql"
)

// LibSQLDriver connects to a remote libSQL or Turso database.
type LibSQLDriver struct {
	Token string
}

// Connect opens a remote libSQL database without placing its token in the URL.
func (d *LibSQLDriver) Connect(dsn string) (*sql.DB, error) {
	parsed, err := url.Parse(dsn)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("invalid libSQL database URL")
	}
	if parsed.Scheme != "libsql" && parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, fmt.Errorf("unsupported libSQL database URL scheme")
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("libSQL database URL must not contain credentials")
	}
	if parsed.Scheme == "http" && !privateLibSQLHost(parsed.Hostname()) {
		return nil, fmt.Errorf("plain HTTP libSQL URLs require a loopback or private-network host")
	}
	query := parsed.Query()
	if query.Has("authToken") || query.Has("auth_token") || query.Has("jwt") || query.Has("tls") {
		return nil, fmt.Errorf("libSQL database URL must not contain token or tls query parameters")
	}
	options := make([]libsql.Option, 0, 1)
	if d.Token != "" {
		options = append(options, libsql.WithAuthToken(d.Token))
	}
	connector, err := libsql.NewConnector(dsn, options...)
	if err != nil {
		return nil, fmt.Errorf("create libSQL connector: %w", err)
	}
	return sql.OpenDB(connector), nil
}

func privateLibSQLHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.IsLoopback() || address.IsPrivate()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		parsed, ok := netip.AddrFromSlice(address.IP)
		if !ok || (!parsed.IsLoopback() && !parsed.IsPrivate()) {
			return false
		}
	}
	return true
}

// Migrate applies SQLite-compatible schema to the remote libSQL database.
func (d *LibSQLDriver) Migrate(ctx context.Context, db *sql.DB) error {
	return (&SQLiteDriver{}).Migrate(ctx, db)
}

// GetType returns the configured remote database driver name.
func (d *LibSQLDriver) GetType() string {
	return "libsql"
}
