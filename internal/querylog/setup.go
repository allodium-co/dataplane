// Package querylog is the query-log store in the data plane's Postgres: the
// query_history database, its roles, the query_log.records table and its
// monthly partitions. The query-log service writes there; it shares no
// package with the agent.
package querylog

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

// The store's database and roles. Each role logs in to one database only:
// Setup takes CONNECT away from PUBLIC on every database, so a role reaches
// only the database it owns or was granted.
const (
	Database       = "query_history"
	WriterRole     = "query_log_writer"
	ReaderRole     = "query_log_reader"
	MaintainerRole = "query_log_maintainer"
)

// Polaris's database and the role that owns it, unless the install names
// others.
const (
	DefaultPolarisRole     = "polaris"
	DefaultPolarisDatabase = "polaris_db"
)

// waitTimeout bounds how long Setup waits for Postgres to accept
// connections. The setup Job can start alongside a Postgres pod that is
// still initialising its volume.
const (
	waitTimeout  = 5 * time.Minute
	waitInterval = 2 * time.Second
)

// roleAttributes are the same for all four roles: each logs in and can do
// nothing cluster-wide.
const roleAttributes = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"

//go:embed schema.sql
var schemaSQL string

// SetupConfig is what Setup needs beyond the admin connection. Every field
// is required.
type SetupConfig struct {
	WriterPassword     string
	ReaderPassword     string
	MaintainerPassword string
	PolarisPassword    string
	PolarisRole        string
	PolarisDatabase    string
	RetentionMonths    int
}

// conn is the part of *pgx.Conn and pgx.Tx the store uses.
type conn interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Setup creates or converges the store, as the bootstrap superuser admin
// names: the four roles and their passwords, query_history (owned by the
// maintainer) and the Polaris database (owned by the Polaris role, along
// with every object in it the admin owned), CONNECT taken from PUBLIC on
// every database, and then, as the maintainer, the table, its grants and its
// partitions (Maintain). It waits up to five minutes for Postgres. Running
// it again changes nothing but the passwords, which it sets every time so a
// rotated Secret takes effect on the next upgrade.
func Setup(ctx context.Context, admin *pgx.ConnConfig, cfg SetupConfig, now time.Time) (Result, error) {
	if err := cfg.validate(admin.User); err != nil {
		return Result{}, err
	}
	admin = maintenanceDatabase(admin)
	if err := prepareCluster(ctx, admin, cfg); err != nil {
		return Result{}, err
	}
	return applyStore(ctx, admin, cfg.MaintainerPassword, cfg.RetentionMonths, now)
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

// prepareCluster does everything the admin does: it waits for Postgres, then
// sets up roles, databases and database privileges, gives the Polaris
// database's objects to the Polaris role and locks query_history's public
// schema.
func prepareCluster(ctx context.Context, admin *pgx.ConnConfig, cfg SetupConfig) error {
	c, err := connectWithin(ctx, admin, waitTimeout, waitInterval)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	return runSteps(
		func() error { return quietLogging(ctx, c) },
		func() error { return setupRoles(ctx, c, cfg) },
		func() error { return setupDatabases(ctx, c, cfg.PolarisDatabase, cfg.PolarisRole) },
		func() error { return movePolarisObjects(ctx, admin, cfg.PolarisDatabase, cfg.PolarisRole) },
		func() error { return lockPublicSchema(ctx, admin) },
	)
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

func (c SetupConfig) validate(adminUser string) error {
	for _, p := range []struct{ name, value string }{
		{"writer password", c.WriterPassword},
		{"reader password", c.ReaderPassword},
		{"maintainer password", c.MaintainerPassword},
		{"polaris password", c.PolarisPassword},
	} {
		if p.value == "" {
			return fmt.Errorf("querylog: setup: %s is empty", p.name)
		}
	}
	if err := validatePolaris(c.PolarisRole, c.PolarisDatabase, adminUser); err != nil {
		return err
	}
	return ValidateRetention(c.RetentionMonths)
}

// validatePolaris refuses a Polaris role or database that would make Setup
// strip the admin of superuser, or hand this store, the access-rule store
// the same setup creates, or a system database to Polaris.
func validatePolaris(role, database, adminUser string) error {
	if role == "" || database == "" {
		return errors.New("querylog: setup: polaris role and database are required")
	}
	reservedRoles := []string{WriterRole, ReaderRole, MaintainerRole, rulestore.OwnerRole, rulestore.VerifierRole, adminUser}
	if strings.HasPrefix(role, "pg_") || slices.Contains(reservedRoles, role) {
		return fmt.Errorf("querylog: setup: %q cannot be the polaris role", role)
	}
	if slices.Contains([]string{Database, rulestore.Database, "postgres", "template0", "template1"}, database) {
		return fmt.Errorf("querylog: setup: %q cannot be the polaris database", database)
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
			return nil, fmt.Errorf("querylog: postgres not reachable after %s: %w", timeout, err)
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
	return fmt.Errorf("querylog: connect as %s to %s: %w", cfg.User, cfg.Database, err)
}

// connectAs connects to the admin's server as another role or to another
// database.
func connectAs(ctx context.Context, base *pgx.ConnConfig, user, password, database string) (*pgx.Conn, error) {
	cfg := base.Copy()
	cfg.User, cfg.Password, cfg.Database = user, password, database
	c, err := pgx.ConnectConfig(ctx, cfg)
	return c, wrapConnect(err, cfg)
}

// quietLogging keeps this session's statements, which carry passwords, out
// of the server log, including a failing one, which
// log_min_error_statement would otherwise print. The admin is a superuser,
// so it may.
func quietLogging(ctx context.Context, c conn) error {
	if _, err := c.Exec(ctx, `SET log_statement = 'none';
SET log_min_error_statement = 'panic';
SET log_min_duration_statement = -1`); err != nil {
		return fmt.Errorf("querylog: setup: quiet statement logging: %w", err)
	}
	return nil
}

// setupRoles creates or converges the four roles.
func setupRoles(ctx context.Context, c conn, cfg SetupConfig) error {
	for _, r := range []struct{ name, password string }{
		{WriterRole, cfg.WriterPassword},
		{ReaderRole, cfg.ReaderPassword},
		{MaintainerRole, cfg.MaintainerPassword},
		{cfg.PolarisRole, cfg.PolarisPassword},
	} {
		if err := ensureRole(ctx, c, r.name, r.password); err != nil {
			return err
		}
	}
	return nil
}

// setupDatabases creates or converges query_history and the Polaris
// database and their owners, then leaves CONNECT only to owners and to the
// writer and reader on query_history.
func setupDatabases(ctx context.Context, c conn, polarisDatabase, polarisRole string) error {
	return runSteps(
		func() error { return ensureDatabase(ctx, c, Database, MaintainerRole) },
		func() error { return ensureDatabase(ctx, c, polarisDatabase, polarisRole) },
		func() error { return revokePublicConnect(ctx, c) },
		func() error {
			if err := execFormat(ctx, c, "GRANT CONNECT ON DATABASE %I TO %I, %I", Database, WriterRole, ReaderRole); err != nil {
				return fmt.Errorf("querylog: setup: grant connect on %s: %w", Database, err)
			}
			return nil
		},
	)
}

// ensureRole creates the role if missing and sets its attributes and
// password every time.
func ensureRole(ctx context.Context, c conn, name, password string) error {
	var exists bool
	if err := c.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = $1)", name).Scan(&exists); err != nil {
		return fmt.Errorf("querylog: setup: look up role %s: %w", name, err)
	}
	if !exists {
		if err := execFormat(ctx, c, "CREATE ROLE %I", name); err != nil {
			return fmt.Errorf("querylog: setup: create role %s: %w", name, err)
		}
	}
	if err := execFormat(ctx, c, "ALTER ROLE %I WITH "+roleAttributes+" PASSWORD %L", name, password); err != nil {
		return fmt.Errorf("querylog: setup: alter role %s: %w", name, err)
	}
	return nil
}

// ensureDatabase creates the database owned by owner if missing, and
// otherwise makes owner its owner.
func ensureDatabase(ctx context.Context, c conn, name, owner string) error {
	var exists bool
	if err := c.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_database WHERE datname = $1)", name).Scan(&exists); err != nil {
		return fmt.Errorf("querylog: setup: look up database %s: %w", name, err)
	}
	stmt := "ALTER DATABASE %I OWNER TO %I"
	if !exists {
		stmt = "CREATE DATABASE %I OWNER %I"
	}
	if err := execFormat(ctx, c, stmt, name, owner); err != nil {
		return fmt.Errorf("querylog: setup: database %s owned by %s: %w", name, owner, err)
	}
	return nil
}

// revokePublicConnect takes every privilege on every database that accepts
// connections away from PUBLIC. Owners and superusers keep theirs.
func revokePublicConnect(ctx context.Context, c conn) error {
	names, err := queryStrings(ctx, c, "SELECT datname FROM pg_database WHERE datallowconn ORDER BY datname")
	if err != nil {
		return fmt.Errorf("querylog: setup: list databases: %w", err)
	}
	for _, name := range names {
		if err := execFormat(ctx, c, "REVOKE ALL ON DATABASE %I FROM PUBLIC", name); err != nil {
			return fmt.Errorf("querylog: setup: revoke public on %s: %w", name, err)
		}
	}
	return nil
}

// ownershipMoves lists, as statements, every object in the connected
// database that the current user owns outside the system schemas: schemas,
// tables, partitioned tables, views, materialized views, sequences, foreign
// tables, functions, procedures, aggregates, domains, and enum, range and
// composite types. REASSIGN OWNED cannot do this: Postgres refuses it for
// the bootstrap superuser, who owns the system catalogs. Indexes and the
// sequences behind serial and identity columns are left out because they
// follow their table; extension members are left to their extension.
const ownershipMoves = `
WITH me AS (SELECT oid FROM pg_roles WHERE rolname = current_user),
ns AS (
  SELECT oid, nspname, nspowner FROM pg_namespace
  WHERE nspname NOT IN ('pg_catalog', 'information_schema') AND nspname NOT LIKE 'pg\_%'
),
ext AS (SELECT classid, objid FROM pg_depend WHERE deptype = 'e')
SELECT format('ALTER SCHEMA %I OWNER TO %I', nspname, $1::text)
FROM ns WHERE nspowner = (SELECT oid FROM me)
  AND NOT EXISTS (SELECT FROM ext WHERE classid = 'pg_namespace'::regclass AND objid = ns.oid)
UNION ALL
SELECT format('ALTER %s %I.%I OWNER TO %I',
  CASE c.relkind WHEN 'r' THEN 'TABLE' WHEN 'p' THEN 'TABLE' WHEN 'v' THEN 'VIEW'
    WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'S' THEN 'SEQUENCE' WHEN 'f' THEN 'FOREIGN TABLE' END,
  ns.nspname, c.relname, $1::text)
FROM pg_class c JOIN ns ON ns.oid = c.relnamespace
WHERE c.relowner = (SELECT oid FROM me) AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
  AND NOT EXISTS (SELECT FROM ext WHERE classid = 'pg_class'::regclass AND objid = c.oid)
  AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
    AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i') AND c.relkind = 'S')
UNION ALL
SELECT format('ALTER ROUTINE %I.%I(%s) OWNER TO %I', ns.nspname, p.proname,
  pg_get_function_identity_arguments(p.oid), $1::text)
FROM pg_proc p JOIN ns ON ns.oid = p.pronamespace
WHERE p.proowner = (SELECT oid FROM me)
  AND NOT EXISTS (SELECT FROM ext WHERE classid = 'pg_proc'::regclass AND objid = p.oid)
UNION ALL
SELECT format('ALTER %s %I.%I OWNER TO %I',
  CASE t.typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END, ns.nspname, t.typname, $1::text)
FROM pg_type t JOIN ns ON ns.oid = t.typnamespace
WHERE t.typowner = (SELECT oid FROM me)
  AND (t.typtype IN ('d', 'e', 'r')
    OR (t.typtype = 'c' AND (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c'))
  AND NOT EXISTS (SELECT FROM ext WHERE classid = 'pg_type'::regclass AND objid = t.oid)`

// movePolarisObjects connects to the Polaris database as the admin and gives
// every object the admin owns there to the Polaris role, so Polaris runs
// without the superuser on an install whose tables the admin created.
func movePolarisObjects(ctx context.Context, admin *pgx.ConnConfig, database, role string) error {
	c, err := connectAs(ctx, admin, admin.User, admin.Password, database)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	stmts, err := queryStrings(ctx, c, ownershipMoves, role)
	if err != nil {
		return fmt.Errorf("querylog: setup: list objects in %s: %w", database, err)
	}
	for _, stmt := range stmts {
		if _, err := c.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("querylog: setup: %s: %w", stmt, err)
		}
	}
	return nil
}

// lockPublicSchema takes CREATE and USAGE on query_history's public schema
// away from PUBLIC, so no role can create objects beside the store. The
// schema belongs to the bootstrap superuser, so the admin does it.
func lockPublicSchema(ctx context.Context, admin *pgx.ConnConfig) error {
	c, err := connectAs(ctx, admin, admin.User, admin.Password, Database)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	if _, err := c.Exec(ctx, "REVOKE ALL ON SCHEMA public FROM PUBLIC"); err != nil {
		return fmt.Errorf("querylog: setup: revoke public schema in %s: %w", Database, err)
	}
	return nil
}

// applyStore connects as the maintainer, so it owns what it creates, applies
// the schema and runs Maintain.
func applyStore(ctx context.Context, admin *pgx.ConnConfig, password string, retentionMonths int, now time.Time) (Result, error) {
	c, err := connectAs(ctx, admin, MaintainerRole, password, Database)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	if _, err := c.Exec(ctx, schemaSQL); err != nil {
		return Result{}, fmt.Errorf("querylog: setup: apply schema: %w", err)
	}
	return Maintain(ctx, c, retentionMonths, now)
}

// execFormat builds a statement on the server with format(), so identifiers
// (%I) and literals (%L), passwords among them, are quoted by Postgres and
// never pasted into SQL here, then runs it. Errors never include the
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
