package identity

import (
	"context"
	"database/sql"
	"errors"
)

// Migrate gives the database the tables of schema.sql when it has neither, and changes nothing when it has both. Run again, or twice at once, it does no harm.
func Migrate(ctx context.Context, db *sql.DB) error {
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_lock(hashtext('user identity schema'))`); err != nil {
		return err
	}
	defer func() {
		_, _ = c.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock(hashtext('user identity schema'))`)
	}()
	var questions, proofs bool
	if err := c.QueryRowContext(ctx, `SELECT to_regclass('user_identity_challenges') IS NOT NULL, to_regclass('user_identity_proofs') IS NOT NULL`).Scan(&questions, &proofs); err != nil {
		return err
	}
	if questions != proofs {
		return errors.New("one of the two tables of pkg/identity/schema.sql is there and the other is not: somebody has to look")
	}
	if questions {
		return nil
	}
	if _, err := c.ExecContext(ctx, Schema); err != nil {
		_, _ = c.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		return err
	}
	return nil
}
