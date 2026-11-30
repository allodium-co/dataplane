// Package polarisschema runs the Polaris chart's schema migration,
// charts/polaris/files/schema-migration.sql, against a real PostgreSQL 14,
// the way the chart's schema-bootstrap Job runs it on every install and
// upgrade: as Polaris's own role, which owns the database and its tables and
// is no superuser, in one statement batch, as psql -c sends it.
//
// The databases it starts from are Polaris's own Postgres schemas, vendored
// under testdata with their license headers: schema v4 from Polaris 1.5.0,
// v5 from 1.7.0, and v6 from 1.9.1, the Polaris the chart pins. An upgrade
// must leave the tables a fresh install of the pinned Polaris would have,
// because Polaris itself refuses to serve a realm on any other version and
// never migrates them. The step is the one irreversible change the chart
// makes to customer data, so it is run here rather than only matched as text.
package polarisschema

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/allodium-co/dataplane/internal/pgtest"
)

func TestMain(m *testing.M) {
	os.Exit(pgtest.Main(m))
}

// migrationFile is the SQL the chart renders into the Job's psql command,
// read from the chart itself so the chart and this test share one text.
var migrationFile = filepath.Join("..", "..", "charts", "polaris", "files", "schema-migration.sql")

// Polaris's own schema files, as each release's admin tool applies them.
const (
	schemaV4 = "polaris-1.5.0-schema-v4.sql"
	schemaV5 = "polaris-1.7.0-schema-v5.sql"
	schemaV6 = "polaris-1.9.1-schema-v6.sql"
)

// polarisRole is the role Polaris and the Job connect as, named as the
// chart's values name it.
const (
	polarisRole     = "polaris"
	polarisPassword = "polaris-test-pw"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func ctxFor(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// newDatabase is an empty database owned by Polaris's role, which is a
// plain login role: no superuser, no CREATEDB, no CREATEROLE.
func newDatabase(t *testing.T) string {
	t.Helper()
	ctx := ctxFor(t)
	admin := pgtest.AdminConn(t, "postgres")
	var exists bool
	if err := admin.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", polarisRole).Scan(&exists); err != nil {
		t.Fatalf("look up role %s: %v", polarisRole, err)
	}
	if !exists {
		if _, err := admin.Exec(ctx, "CREATE ROLE "+pgx.Identifier{polarisRole}.Sanitize()+
			" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '"+polarisPassword+"'"); err != nil {
			t.Fatalf("create role %s: %v", polarisRole, err)
		}
	}
	return pgtest.Database(t, polarisRole)
}

// asPolaris is a new session as Polaris's role, with the server's default
// search_path, as each container of the Job opens one.
func asPolaris(t *testing.T, db string) *pgx.Conn {
	t.Helper()
	return pgtest.MustConnect(t, polarisRole, polarisPassword, db)
}

// migrate runs the chart's migration file the way the Job's psql -c does:
// the whole text in one simple-protocol message, which the server runs as
// one implicit transaction.
func migrate(t *testing.T, db string) error {
	t.Helper()
	_, err := asPolaris(t, db).Exec(ctxFor(t), readFile(t, migrationFile))
	return err
}

func mustMigrate(t *testing.T, db string) {
	t.Helper()
	if err := migrate(t, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
}

// exec runs sql as Polaris's role in a session of its own.
func exec(t *testing.T, db, sql string) {
	t.Helper()
	if _, err := asPolaris(t, db).Exec(ctxFor(t), sql); err != nil {
		t.Fatalf("exec %q: %v", firstLine(sql), err)
	}
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

// olderPolaris is a database an older Polaris's admin tool left behind: its
// schema file creates polaris_schema and the tables itself.
func olderPolaris(t *testing.T, schemaFile string) string {
	t.Helper()
	db := newDatabase(t)
	exec(t, db, readFile(t, filepath.Join("testdata", schemaFile)))
	return db
}

// freshPolaris191 is a database a fresh install of the pinned Polaris
// leaves: the Job's migration creates polaris_schema on the empty database,
// then the 1.9.1 admin tool's bootstrap creates its tables inside it. That
// schema file creates no schema and relies on the connection's current
// schema, which Polaris sets to polaris_schema.
func freshPolaris191(t *testing.T) string {
	t.Helper()
	db := newDatabase(t)
	mustMigrate(t, db)
	exec(t, db, "SET search_path TO polaris_schema;\n"+readFile(t, filepath.Join("testdata", schemaV6)))
	return db
}

func queryStrings(t *testing.T, db, sql string) []string {
	t.Helper()
	rows, err := asPolaris(t, db).Query(ctxFor(t), sql)
	if err != nil {
		t.Fatalf("query %q: %v", firstLine(sql), err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("query %q: %v", firstLine(sql), err)
	}
	return out
}

// shape is what Polaris depends on in polaris_schema: its tables, every
// column's type, nullability and default, and every index's definition.
type shape struct {
	tables, columns, indexes []string
}

func shapeOf(t *testing.T, db string) shape {
	t.Helper()
	return shape{
		tables: queryStrings(t, db, `SELECT tablename::text FROM pg_tables WHERE schemaname = 'polaris_schema' ORDER BY 1`),
		columns: queryStrings(t, db, `SELECT c.relname || '.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod)
  || CASE WHEN a.attnotnull THEN ' NOT NULL' ELSE ' NULL' END
  || coalesce(' DEFAULT ' || pg_get_expr(d.adbin, d.adrelid), '')
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE n.nspname = 'polaris_schema' AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY 1`),
		indexes: queryStrings(t, db, `SELECT indexdef FROM pg_indexes WHERE schemaname = 'polaris_schema' ORDER BY 1`),
	}
}

// state is everything a migration that must change nothing could touch:
// the schemas, every relation in polaris_schema with its identity on disk
// (so a dropped and recreated index counts as a change), its columns, the
// version row and the events.
func stateOf(t *testing.T, db string) []string {
	t.Helper()
	s := shapeOf(t, db)
	var out []string
	add := func(kind string, lines []string) {
		for _, l := range lines {
			out = append(out, kind+": "+l)
		}
	}
	add("schema", queryStrings(t, db, `SELECT nspname::text FROM pg_namespace
WHERE nspname NOT LIKE 'pg\_%' AND nspname <> 'information_schema' ORDER BY 1`))
	add("relation", queryStrings(t, db, `SELECT c.relname || ' ' || c.relkind || ' oid=' || c.oid || ' file=' || c.relfilenode
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'polaris_schema' ORDER BY 1`))
	add("column", s.columns)
	add("index", s.indexes)
	if slices.Contains(s.tables, "version") {
		add("version", queryStrings(t, db, `SELECT version_key || '=' || version_value FROM polaris_schema.version ORDER BY 1`))
	}
	if slices.Contains(s.tables, "events") {
		add("event", queryStrings(t, db, `SELECT event_id || ' catalog=' || coalesce(catalog_id, '<null>') FROM polaris_schema.events ORDER BY 1`))
	}
	return out
}

// diff lists the lines only in got as "+" and only in want as "-".
func diff(got, want []string) []string {
	var d []string
	for _, g := range got {
		if !slices.Contains(want, g) {
			d = append(d, "+ "+g)
		}
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			d = append(d, "- "+w)
		}
	}
	return d
}

func requireSame(t *testing.T, what string, got, want []string) {
	t.Helper()
	if d := diff(got, want); len(d) > 0 {
		t.Errorf("%s not as expected (+ got, - want):\n%s", what, strings.Join(d, "\n"))
	}
}

func schemaVersion(t *testing.T, db string) string {
	t.Helper()
	v := queryStrings(t, db, `SELECT version_value::text FROM polaris_schema.version WHERE version_key = 'version'`)
	return strings.Join(v, ",")
}

// realmAt15 and realmAt17 are how Polaris 1.5.0 and 1.7.0 store the
// catalog of an event that belongs to the realm rather than a catalog.
var (
	realmAt15 any = "__realm__"
	realmAt17 any // NULL
)

// insertEvents records an event of the realm, its catalog stored as
// realmCatalogID, and one of catalog 42.
func insertEvents(t *testing.T, db string, realmCatalogID any) {
	t.Helper()
	if _, err := asPolaris(t, db).Exec(ctxFor(t), `INSERT INTO polaris_schema.events
  (realm_id, catalog_id, event_id, event_type, timestamp_ms, resource_type, resource_identifier)
VALUES
  ('acme', $1, 'realm-event', 'AFTER_CREATE_CATALOG', 1, 'CATALOG', 'lake'),
  ('acme', '42', 'catalog-event', 'AFTER_CREATE_TABLE', 2, 'TABLE', 'lake.sales.orders')`, realmCatalogID); err != nil {
		t.Fatalf("insert events: %v", err)
	}
}

// A first install runs the migration on an empty database. It must create
// the schema the admin tool's bootstrap needs and nothing else, so the
// bootstrap creates the pinned Polaris's tables itself.
func TestFirstInstallCreatesOnlyThePolarisSchema(t *testing.T) {
	db := newDatabase(t)
	before := stateOf(t, db)

	mustMigrate(t, db)

	requireSame(t, "database", stateOf(t, db), append(before, "schema: polaris_schema"))
	if objs := queryStrings(t, db, `SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'polaris_schema'
UNION ALL SELECT p.proname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'polaris_schema'`); len(objs) > 0 {
		t.Errorf("polaris_schema holds %v, want nothing before the bootstrap runs", objs)
	}
	if owner := queryStrings(t, db, `SELECT pg_get_userbyid(nspowner)::text FROM pg_namespace WHERE nspname = 'polaris_schema'`); !slices.Equal(owner, []string{polarisRole}) {
		t.Errorf("polaris_schema is owned by %v, want %s, which the bootstrap creates tables as", owner, polarisRole)
	}
}

// An upgrade from an older Polaris must leave the tables exactly as a fresh
// install of the pinned Polaris has them, or Polaris refuses the realm or
// fails on the first query that needs what changed, and keep the catalog's
// events, with realm events stored as the pinned Polaris stores them.
func TestUpgradeFromOlderPolarisLeavesTheTablesOfAFreshInstall(t *testing.T) {
	fresh := freshPolaris191(t)
	want := shapeOf(t, fresh)
	if v := schemaVersion(t, fresh); v != "6" || len(want.tables) == 0 || len(want.indexes) == 0 {
		t.Fatalf("a fresh Polaris 1.9.1 database is at version %q with tables %v: not the baseline to compare against", v, want.tables)
	}

	for _, tc := range []struct {
		name, schema string
		// realmCatalogID is how that Polaris stored a realm event's catalog.
		realmCatalogID any
	}{
		{"from Polaris 1.5.0, schema v4", schemaV4, realmAt15},
		{"from Polaris 1.7.0, schema v5", schemaV5, realmAt17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := olderPolaris(t, tc.schema)
			insertEvents(t, db, tc.realmCatalogID)

			mustMigrate(t, db)

			if v := schemaVersion(t, db); v != "6" {
				t.Errorf("schema version %s, want 6, the version Polaris 1.9.1 serves", v)
			}
			got := shapeOf(t, db)
			requireSame(t, "tables", got.tables, want.tables)
			requireSame(t, "columns", got.columns, want.columns)
			requireSame(t, "indexes", got.indexes, want.indexes)
			requireSame(t, "events",
				queryStrings(t, db, `SELECT event_id || ' catalog=' || coalesce(catalog_id, '<null>') FROM polaris_schema.events ORDER BY 1`),
				[]string{"catalog-event catalog=42", "realm-event catalog=<null>"})
		})
	}
}

// Every later upgrade of the same chart runs the migration again, on tables
// already at the pinned version. It must not touch them.
func TestUpgradeAgainChangesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		db   func(t *testing.T) string
	}{
		{"after a fresh install of Polaris 1.9.1", func(t *testing.T) string {
			db := freshPolaris191(t)
			insertEvents(t, db, realmAt17)
			return db
		}},
		{"after an upgrade from Polaris 1.5.0", func(t *testing.T) string {
			db := olderPolaris(t, schemaV4)
			insertEvents(t, db, realmAt15)
			mustMigrate(t, db)
			return db
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := tc.db(t)
			before := stateOf(t, db)

			mustMigrate(t, db)

			requireSame(t, "database", stateOf(t, db), before)
		})
	}
}

// A schema the chart cannot bring to the pinned version must fail the
// install or upgrade with a message saying what to do, and leave the
// database exactly as it was, so the customer can roll back or restore.
func TestUpgradeRefusesASchemaVersionItCannotMigrateAndChangesNothing(t *testing.T) {
	for _, tc := range []struct {
		name, tamper, message string
	}{
		{"version 3, older than any Polaris the chart shipped",
			`UPDATE polaris_schema.version SET version_value = 3`, "older than the oldest this chart migrates (4)"},
		{"version 7, written by a newer Polaris",
			`UPDATE polaris_schema.version SET version_value = 7`, "newer than this Polaris uses (6)"},
		{"no version row",
			`DELETE FROM polaris_schema.version`, "holds no schema version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := olderPolaris(t, schemaV4)
			insertEvents(t, db, realmAt15)
			exec(t, db, tc.tamper)
			before := stateOf(t, db)

			err := migrate(t, db)

			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "P0001" {
				t.Fatalf("migrate: want a raised exception (SQLSTATE P0001), got %v", err)
			}
			if !strings.Contains(pgErr.Message, tc.message) {
				t.Errorf("migrate failed with %q, want it to say %q", pgErr.Message, tc.message)
			}
			requireSame(t, "database", stateOf(t, db), before)
		})
	}
}
