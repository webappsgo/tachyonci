package database

import (
	"context"
	"errors"
	"fmt"
)

func (d *Database) EnsureSecurityPGPKeyMetadata(ctx context.Context) error {
	if d == nil {
		return errors.New("security PGP metadata database is unavailable")
	}
	statement := `CREATE TABLE IF NOT EXISTS security_pgp_key_metadata (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		fingerprint VARCHAR(64) NOT NULL,
		created_at VARCHAR(40) NOT NULL,
		expires_at VARCHAR(40) NOT NULL,
		last_rotated_at VARCHAR(40),
		revoked BOOLEAN NOT NULL DEFAULT FALSE
	)`
	if d.Dialect() == "mssql" {
		statement = `IF OBJECT_ID(N'security_pgp_key_metadata', N'U') IS NULL CREATE TABLE security_pgp_key_metadata (
			id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
			fingerprint VARCHAR(64) NOT NULL,
			created_at VARCHAR(40) NOT NULL,
			expires_at VARCHAR(40) NOT NULL,
			last_rotated_at VARCHAR(40),
			revoked BIT NOT NULL DEFAULT 0
		)`
	}
	if _, err := d.Exec(ctx, statement); err != nil {
		return fmt.Errorf("ensure security PGP key metadata table: %w", err)
	}
	return nil
}
