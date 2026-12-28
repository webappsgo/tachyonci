package database

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
)

// MSSQLConnector opens SQL Server connections through the pure-Go driver.
type MSSQLConnector struct {
	CAPool            *x509.CertPool
	ClientCertificate *tls.Certificate
	SSLMode           string
}

// Connect opens a SQL Server connection using the driver's native formats.
func (c MSSQLConnector) Connect(dsn string) (*sql.DB, error) {
	if c.CAPool != nil || c.ClientCertificate != nil {
		params, err := configureMSSQLTLS(dsn, c.CAPool, c.SSLMode, c.ClientCertificate)
		if err != nil {
			return nil, err
		}
		return sql.OpenDB(mssqlPlaceholderConnector{config: params}), nil
	}
	db := sql.OpenDB(mssqlPlaceholderConnector{dsn: dsn})
	return db, nil
}

func configureMSSQLTLS(dsn string, pool *x509.CertPool, mode string, clientCertificate ...*tls.Certificate) (*msdsn.Config, error) {
	params, err := msdsn.Parse(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse SQL Server connection settings: %w", err)
	}
	if params.Encryption == msdsn.EncryptionDisabled || mode == "disable" {
		return nil, fmt.Errorf("db.ssl_ca cannot be used with db.sslmode=disable")
	}
	if mode == "" {
		mode = "verify-full"
	}
	tlsConfig := params.TLSConfig
	if tlsConfig == nil {
		tlsConfig = databaseTLSConfig(pool, params.Host)
	} else {
		tlsConfig = tlsConfig.Clone()
		tlsConfig.RootCAs = pool
		tlsConfig.ServerName = params.Host
	}
	if len(clientCertificate) > 0 && clientCertificate[0] != nil {
		tlsConfig.Certificates = []tls.Certificate{*clientCertificate[0]}
	}
	switch mode {
	case "require", "prefer", "allow", "skip-verify":
		tlsConfig.InsecureSkipVerify = true
	}
	params.TLSConfig = tlsConfig
	params.Encryption = msdsn.EncryptionRequired
	return &params, nil
}

type mssqlPlaceholderConnector struct {
	dsn    string
	config *msdsn.Config
}

func (c mssqlPlaceholderConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if c.config != nil {
		conn, err := mssql.NewConnectorConfig(*c.config).Connect(ctx)
		if err != nil {
			return nil, fmt.Errorf("open SQL Server driver connection: %w", err)
		}
		return mssqlPlaceholderConn{Conn: conn}, nil
	}
	conn, err := (&mssql.Driver{}).Open(c.dsn)
	if err != nil {
		return nil, fmt.Errorf("open SQL Server driver connection: %w", err)
	}
	return mssqlPlaceholderConn{Conn: conn}, nil
}

func (mssqlPlaceholderConnector) Driver() driver.Driver { return mssqlPlaceholderDriver{} }

type mssqlPlaceholderDriver struct{}

func (mssqlPlaceholderDriver) Open(dsn string) (driver.Conn, error) {
	conn, err := (&mssql.Driver{}).Open(dsn)
	if err != nil {
		return nil, err
	}
	return mssqlPlaceholderConn{Conn: conn}, nil
}

type mssqlPlaceholderConn struct{ driver.Conn }

func (c mssqlPlaceholderConn) Prepare(query string) (driver.Stmt, error) {
	return c.Conn.Prepare(BindSQLPlaceholders("mssql", query))
}

func (c mssqlPlaceholderConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	query = BindSQLPlaceholders("mssql", query)
	if conn, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return conn.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c mssqlPlaceholderConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	query = BindSQLPlaceholders("mssql", query)
	if conn, ok := c.Conn.(driver.ExecerContext); ok {
		return conn.ExecContext(ctx, query, args)
	}
	statement, err := c.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = statement.Close() }()
	statementExecutor, ok := statement.(driver.StmtExecContext)
	if !ok {
		return nil, fmt.Errorf("SQL Server statement does not implement context-aware execution")
	}
	return statementExecutor.ExecContext(ctx, args)
}

func (c mssqlPlaceholderConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	query = BindSQLPlaceholders("mssql", query)
	if conn, ok := c.Conn.(driver.QueryerContext); ok {
		return conn.QueryContext(ctx, query, args)
	}
	statement, err := c.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	statementQueryer, ok := statement.(driver.StmtQueryContext)
	if !ok {
		_ = statement.Close()
		return nil, fmt.Errorf("SQL Server statement does not implement context-aware queries")
	}
	rows, err := statementQueryer.QueryContext(ctx, args)
	if err != nil {
		_ = statement.Close()
		return nil, err
	}
	return mssqlClosingRows{Rows: rows, statement: statement}, nil
}

func (c mssqlPlaceholderConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	if conn, ok := c.Conn.(driver.ConnBeginTx); ok {
		return conn.BeginTx(ctx, options)
	}
	return nil, fmt.Errorf("SQL Server driver does not implement context-aware transactions (isolation %d, read-only %t)", options.Isolation, options.ReadOnly)
}

func (c mssqlPlaceholderConn) Ping(ctx context.Context) error {
	if conn, ok := c.Conn.(driver.Pinger); ok {
		return conn.Ping(ctx)
	}
	return nil
}

type mssqlClosingRows struct {
	driver.Rows
	statement driver.Stmt
}

func (r mssqlClosingRows) Close() error {
	rowsErr := r.Rows.Close()
	stmtErr := r.statement.Close()
	if rowsErr != nil {
		return rowsErr
	}
	return stmtErr
}

func isMSSQLDuplicateColumnError(err error) bool {
	var sqlError mssql.Error
	return errors.As(err, &sqlError) && sqlError.Number == 2705
}
