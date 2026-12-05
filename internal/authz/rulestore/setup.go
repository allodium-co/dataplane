// Package rulestore is the access-rule store in the data plane's Postgres:
// the access_rules database, its two roles and its tables, and the Store the
// gateway's verifier reads and writes customers' row filters and column
// masks through, each change recorded with who made it, when, and the rule
// before and after. A rule's body is opaque here: the store keeps it as
// jsonb and indexes only the table it applies to and, for a mask, the
// column.
package rulestore

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The store's database and roles. The owner owns the database, the schema
// and the tables and cannot log in, so no running process holds a
// credential that can alter the schema or the history. The verifier is the
// one role that logs in, to this database only.
const (
	Database     = "access_rules"
	OwnerRole    = "access_rules_owner"
	VerifierRole = "access_rules_verifier"
)

// waitTimeout bounds how long Setup waits for Postgres to accept
// connections. The setup Job can start alongside a Postgres pod that is
// still initialising its volume.
const (
	waitTimeout  = 5 * time.Minute
	waitInterval = 2 * time.Second
)

// Neither role can do anything cluster-wide; they differ only in whether
// they log in.
const (
	ownerAttributes    = "NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD NULL"
	verifierAttributes = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
)

//go:embed schema.sql
var schemaSQL string

// conn is the part of *pgx.Conn Setup uses.
type conn interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Setup creates or converges the store, as the bootstrap superuser admin
// names: the two roles and the verifier's password, access_rules owned by
// the owner, CONNECT taken from PUBLIC on every database and granted on
// access_rules to the verifier alone, access_rules' public schema locked,
// and then, as the owner, the schema, the tables, the trigger that writes
// history and the verifier's grants.
// It waits up to five minutes for Postgres. Running it again changes
// nothing but the password, which it sets every time so a rotated Secret
// takes effect on the next upgrade.
func Setup(ctx context.Context, admin *pgx.ConnConfig, verifierPassword string) error {
	if verifierPassword == "" {
		return errors.New("rulestore: setup: verifier password is empty")
	}
	admin = maintenanceDatabase(admin)
	if err := prepareCluster(ctx, admin, verifierPassword); err != nil {
		return err
	}
	return applySchema(ctx, admin)
}

// maintenanceDatabase points an admin config without a database at
// postgres. The setup Job leaves PGDATABASE unset, and Postgres would
// otherwise look for a database named after the user.
func maintenanceDatabase(admin *pgx.ConnConfig) *pgx.ConnConfig {
	if admin.Database != "" {
		return admin
	}
	c := admin.Copy()
	c.Database = "postgres"
	return c
}

// prepareCluster does what needs the admin's own session: roles, the
// database and database privileges.
func prepareCluster(ctx context.Context, admin *pgx.ConnConfig, verifierPassword string) error {
	c, err := connectWithin(ctx, admin, waitTimeout, waitInterval)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	return runSteps(
		func() error { return quietLogging(ctx, c) },
		func() error { return ensureRole(ctx, c, OwnerRole, "ALTER ROLE %I WITH "+ownerAttributes) },
		func() error {
			return ensureRole(ctx, c, VerifierRole, "ALTER ROLE %I WITH "+verifierAttributes+" PASSWORD %L", verifierPassword)
		},
		func() error { return ensureDatabase(ctx, c, Database, OwnerRole) },
		func() error { return revokePublicConnect(ctx, c) },
		func() error {
			if err := execFormat(ctx, c, "GRANT CONNECT ON DATABASE %I TO %I", Database, VerifierRole); err != nil {
				return fmt.Errorf("rulestore: setup: grant connect on %s: %w", Database, err)
			}
			return nil
		},
	)
}

// applySchema connects to access_rules as the admin, takes CREATE and
// USAGE on its public schema away from PUBLIC so no role can create objects
// beside the store, then becomes the owner, which cannot log in itself, so
// it owns what schema.sql creates.
func applySchema(ctx context.Context, admin *pgx.ConnConfig) error {
	cfg := admin.Copy()
	cfg.Database = Database
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return wrapConnect(err, cfg)
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	if _, err := c.Exec(ctx, "REVOKE ALL ON SCHEMA public FROM PUBLIC"); err != nil {
		return fmt.Errorf("rulestore: setup: revoke public schema in %s: %w", Database, err)
	}
	if err := execFormat(ctx, c, "SET ROLE %I", OwnerRole); err != nil {
		return fmt.Errorf("rulestore: setup: become %s: %w", OwnerRole, err)
	}
	if _, err := c.Exec(ctx, schemaSQL); err != nil {
		return fmt.Errorf("rulestore: setup: apply schema: %w", err)
	}
	return nil
}

// runSteps runs steps in order and stops at the first error.
func runSteps(steps ...func() error) error {
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// connectWithin connects with cfg, retrying while the server is unreachable
// or starting up, for up to timeout. An answer that retrying cannot change,
// such as a refused password, ends it at once.
func connectWithin(ctx context.Context, cfg *pgx.ConnConfig, timeout, interval time.Duration) (*pgx.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err == nil || !retryable(err) {
			return c, wrapConnect(err, cfg)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("rulestore: postgres not reachable after %s: %w", timeout, err)
		case <-time.After(interval):
		}
	}
}

// retryable reports whether a failed connect may succeed later: the server
// did not answer, or answered that it is starting up (SQLSTATE 57P03).
func retryable(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "57P03"
	}
	return true
}

func wrapConnect(err error, cfg *pgx.ConnConfig) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("rulestore: connect as %s to %s: %w", cfg.User, cfg.Database, err)
}

// quietLogging keeps this session's statements, which carry a password, out
// of the server log, including a failing one, which
// log_min_error_statement would otherwise print. The admin is a superuser,
// so it may.
func quietLogging(ctx context.Context, c conn) error {
	if _, err := c.Exec(ctx, `SET log_statement = 'none';
SET log_min_error_statement = 'panic';
SET log_min_duration_statement = -1`); err != nil {
		return fmt.Errorf("rulestore: setup: quiet statement logging: %w", err)
	}
	return nil
}

// ensureRole creates the role if missing and runs alter, a format() string
// whose first argument is the role's name, every time, so its attributes
// and password converge.
func ensureRole(ctx context.Context, c conn, name, alter string, args ...string) error {
	var exists bool
	if err := c.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = $1)", name).Scan(&exists); err != nil {
		return fmt.Errorf("rulestore: setup: look up role %s: %w", name, err)
	}
	if !exists {
		if err := execFormat(ctx, c, "CREATE ROLE %I", name); err != nil {
			return fmt.Errorf("rulestore: setup: create role %s: %w", name, err)
		}
	}
	if err := execFormat(ctx, c, alter, append([]string{name}, args...)...); err != nil {
		return fmt.Errorf("rulestore: setup: alter role %s: %w", name, err)
	}
	return nil
}

// ensureDatabase creates the database owned by owner if missing, and
// otherwise makes owner its owner.
func ensureDatabase(ctx context.Context, c conn, name, owner string) error {
	var exists bool
	if err := c.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_database WHERE datname = $1)", name).Scan(&exists); err != nil {
		return fmt.Errorf("rulestore: setup: look up database %s: %w", name, err)
	}
	stmt := "ALTER DATABASE %I OWNER TO %I"
	if !exists {
		stmt = "CREATE DATABASE %I OWNER %I"
	}
	if err := execFormat(ctx, c, stmt, name, owner); err != nil {
		return fmt.Errorf("rulestore: setup: database %s owned by %s: %w", name, owner, err)
	}
	return nil
}

// revokePublicConnect takes every privilege on every database that accepts
// connections away from PUBLIC, so the verifier reaches access_rules alone
// whether or not anything else set up this cluster first. A database
// Postgres creates grants CONNECT to PUBLIC by default, access_rules
// included. Owners and superusers keep theirs.
func revokePublicConnect(ctx context.Context, c conn) error {
	names, err := queryStrings(ctx, c, "SELECT datname FROM pg_database WHERE datallowconn ORDER BY datname")
	if err != nil {
		return fmt.Errorf("rulestore: setup: list databases: %w", err)
	}
	for _, name := range names {
		if err := execFormat(ctx, c, "REVOKE ALL ON DATABASE %I FROM PUBLIC", name); err != nil {
			return fmt.Errorf("rulestore: setup: revoke public on %s: %w", name, err)
		}
	}
	return nil
}

// execFormat builds a statement on the server with format(), so identifiers
// (%I) and literals (%L), the password among them, are quoted by Postgres
// and never pasted into SQL here, then runs it. Errors never include the
// statement.
func execFormat(ctx context.Context, c conn, format string, args ...string) error {
	var stmt string
	if err := c.QueryRow(ctx, "SELECT format($1, VARIADIC $2::text[])", format, args).Scan(&stmt); err != nil {
		return err
	}
	_, err := c.Exec(ctx, stmt)
	return err
}

// queryStrings runs a query whose rows are one text column and returns them.
func queryStrings(ctx context.Context, c conn, sql string, args ...any) ([]string, error) {
	rows, err := c.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
