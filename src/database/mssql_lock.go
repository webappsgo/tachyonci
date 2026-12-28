package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"time"
)

const mssqlInitializationLockResource = "tachyonci:database-initialization"
const mssqlInitializationUnlockTimeout = 5 * time.Second

// withMSSQLInitializationLock holds the SQL Server application lock on the
// same pinned session for the entire initialization callback.
func withMSSQLInitializationLock(ctx context.Context, db *sql.DB, initialize func(context.Context, *sql.Conn) error) (resultErr error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open SQL Server initialization session: %w", err)
	}
	defer func() { _ = conn.Close() }()

	var result int
	if err := conn.QueryRowContext(ctx, `DECLARE @result int;
EXEC @result = sys.sp_getapplock
	@Resource = @p1,
	@LockMode = N'Exclusive',
	@LockOwner = N'Session',
	@LockTimeout = @p2;
SELECT @result;`, mssqlInitializationLockResource, 60000).Scan(&result); err != nil {
		return fmt.Errorf("acquire SQL Server initialization lock: %w", err)
	}
	if result < 0 {
		return fmt.Errorf("acquire SQL Server initialization lock: sp_getapplock returned %d", result)
	}

	defer func() {
		var releaseResult int
		releaseCtx, cancel := context.WithTimeout(context.Background(), mssqlInitializationUnlockTimeout)
		defer cancel()
		releaseErr := conn.QueryRowContext(releaseCtx, `DECLARE @result int;
EXEC @result = sys.sp_releaseapplock
	@Resource = @p1,
	@LockOwner = N'Session';
SELECT @result;`, mssqlInitializationLockResource).Scan(&releaseResult)
		if releaseErr == nil && releaseResult < 0 {
			releaseErr = fmt.Errorf("sp_releaseapplock returned %d", releaseResult)
		}
		if releaseErr != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			if resultErr != nil {
				resultErr = fmt.Errorf("%w (also failed to release SQL Server initialization lock: %v)", resultErr, releaseErr)
			} else {
				resultErr = fmt.Errorf("release SQL Server initialization lock: %w", releaseErr)
			}
		}
	}()
	resultErr = initialize(ctx, conn)
	return resultErr
}
