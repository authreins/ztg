package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// migrationLock is an arbitrary number that makes replicas migrate one at a time.
const migrationLock = 0x7a7467

// Passwords are the login passwords of the two restricted roles.
type Passwords struct{ App, Relay string }

// Migrate brings the schema up to date, creates the coming months' audit partitions and
// sets the role passwords. It needs an admin connection, which nothing else may use.
// Running it on every start is safe, also from several replicas at once.
func Migrate(ctx context.Context, adminURL string, passwords Passwords, now time.Time) error {
	files, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return err
	}
	// The roles are shared by every database of the server, and the lock below covers only
	// one. Postgres does not queue two changes to one role, it fails the second.
	for try := 1; ; try++ {
		err := migrate(ctx, adminURL, files, passwords, now)
		if try == maxMigrateTries || !isRoleCollision(err) {
			return err
		}
		select {
		case <-time.After(time.Duration(try) * 50 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

const maxMigrateTries = 10

func isRoleCollision(err error) bool {
	e, ok := errors.AsType[*pgconn.PgError](err)
	return ok && (e.Code == "XX000" && e.Message == "tuple concurrently updated" || // ALTER ROLE
		e.Code == "23505" && e.ConstraintName == "pg_authid_rolname_index") // CREATE ROLE
}

func migrate(ctx context.Context, adminURL string, files fs.FS, passwords Passwords, now time.Time) error {
	if passwords.App == "" || passwords.Relay == "" {
		return errors.New("both database role passwords are required")
	}
	conn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return fmt.Errorf("connect to migrate: %w", err)
	}
	// Closing the connection also releases the lock.
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLock); err != nil {
		return fmt.Errorf("lock migrations: %w", err)
	}
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS public.schema_migrations (
		name text PRIMARY KEY, sha256 bytea NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	names, err := fs.Glob(files, "*.sql") // sorted by name
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := applyMigration(ctx, conn, files, name); err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
	}
	if _, err := conn.Exec(ctx, "SELECT public.create_audit_partitions($1, 12)", now); err != nil {
		return fmt.Errorf("create audit partitions: %w", err)
	}
	for role, password := range map[string]string{"ztg_app": passwords.App, "ztg_outbox_relay": passwords.Relay} {
		// ALTER ROLE takes no parameters, so Postgres does the quoting.
		var stmt string
		if err := conn.QueryRow(ctx, "SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', $1::text, $2::text)", role, password).Scan(&stmt); err != nil {
			return fmt.Errorf("set the password of %s: %w", role, err)
		}
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("set the password of %s: %w", role, err)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, conn *pgx.Conn, files fs.FS, name string) error {
	script, err := fs.ReadFile(files, name)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(script)
	var applied []byte
	err = conn.QueryRow(ctx, "SELECT sha256 FROM public.schema_migrations WHERE name = $1", name).Scan(&applied)
	if err == nil {
		if !bytes.Equal(applied, sum[:]) {
			return errors.New("changed after it was applied; add a new migration instead")
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		// PgConn runs a script with many statements, which Exec refuses.
		if _, err := tx.Conn().PgConn().Exec(ctx, string(script)).ReadAll(); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO public.schema_migrations (name, sha256) VALUES ($1, $2)", name, sum[:])
		return err
	})
}
