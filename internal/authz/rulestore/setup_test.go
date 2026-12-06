package rulestore

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/allodium-co/dataplane/internal/pgtest"
)

// The password carries a quote and a backslash, which only server-side
// quoting gets right.
const verifierPassword = `verifier-'pw\1` //nolint:gosec // a throwaway test server's password

// bystander is a login role Setup knows nothing of, standing in for PUBLIC:
// every other role on the cluster.
const (
	bystander         = "bystander"
	bystanderPassword = "bystander-pw" //nolint:gosec // a throwaway test server's password
)

// resetInstall removes what an earlier test in this binary left, so the
// test starts from a cluster that has never seen Setup.
func resetInstall(t *testing.T) {
	t.Helper()
	admin := pgtest.AdminConn(t, "postgres")
	if _, err := admin.Exec(t.Context(), "DROP DATABASE IF EXISTS "+Database+" WITH (FORCE)"); err != nil {
		t.Fatalf("drop %s: %v", Database, err)
	}
	for _, role := range []string{OwnerRole, VerifierRole, bystander} {
		if _, err := admin.Exec(t.Context(), "DROP ROLE IF EXISTS "+role); err != nil {
			t.Fatalf("drop role %s: %v", role, err)
		}
	}
}

// requireCode requires err to be a Postgres error with one of codes.
func requireCode(t *testing.T, err error, what string, codes ...string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Errorf("%s: want SQLSTATE %v, got %v", what, codes, err)
		return
	}
	if !slices.Contains(codes, pgErr.Code) {
		t.Errorf("%s: want SQLSTATE %v, got %s (%s)", what, codes, pgErr.Code, pgErr.Message)
	}
}

// denied runs each statement and requires insufficient_privilege.
func denied(t *testing.T, c *pgx.Conn, stmts ...string) {
	t.Helper()
	for _, stmt := range stmts {
		_, err := c.Exec(t.Context(), stmt)
		requireCode(t, err, stmt, "42501")
	}
}

func catalogLines(t *testing.T, db, query string) []string {
	t.Helper()
	lines, err := queryStrings(t.Context(), pgtest.AdminConn(t, db), "SELECT x FROM ("+query+") s(x) ORDER BY x")
	if err != nil {
		t.Fatalf("read catalogs of %s: %v", db, err)
	}
	return lines
}

// clusterState prints, from the catalogs, what Setup decides: database
// owners and ACLs, the roles' attributes, and in access_rules every
// schema's, relation's and constraint's owner, ACL or definition. Passwords
// are not in it.
func clusterState(t *testing.T) string {
	t.Helper()
	lines := catalogLines(t, "postgres", `
SELECT format('database %s owner=%s acl=%s', datname, pg_get_userbyid(datdba), datacl) FROM pg_database
UNION ALL
SELECT format('role %s super=%s createdb=%s createrole=%s inherit=%s replication=%s bypassrls=%s login=%s',
  rolname, rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolreplication, rolbypassrls, rolcanlogin)
FROM pg_roles WHERE rolname IN ('access_rules_owner', 'access_rules_verifier')`)
	lines = append(lines, catalogLines(t, Database, `
SELECT format('schema %s owner=%s acl=%s', nspname, pg_get_userbyid(nspowner), nspacl) FROM pg_namespace
UNION ALL
SELECT format('relation %s.%s kind=%s owner=%s acl=%s', n.nspname, c.relname, c.relkind, pg_get_userbyid(c.relowner), c.relacl)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
UNION ALL
SELECT format('constraint %s %s', conname, pg_get_constraintdef(oid)) FROM pg_constraint WHERE connamespace = 'access_rules'::regnamespace
UNION ALL
SELECT format('index %s', pg_get_indexdef(indexrelid)) FROM pg_index WHERE indrelid IN ('access_rules.rules'::regclass, 'access_rules.history'::regclass)`)...)
	return strings.Join(lines, "\n") + "\n"
}

func TestSetup(t *testing.T) {
	ctx := t.Context()
	resetInstall(t)
	// A database that predates Setup, as query_history and Polaris's do on
	// an install.
	other := pgtest.Database(t, pgtest.AdminUser)
	admin := pgtest.AdminConn(t, "postgres")
	if _, err := admin.Exec(ctx, "CREATE ROLE "+bystander+" LOGIN PASSWORD '"+bystanderPassword+"'"); err != nil {
		t.Fatal(err)
	}

	cfg := pgtest.Admin(t)
	// As the setup Job runs it: PGDATABASE unset.
	cfg.Database = ""
	if err := Setup(ctx, cfg, verifierPassword); err != nil {
		t.Fatalf("setup: %v", err)
	}

	t.Run("the owner owns everything", requireOwnerOwnsEverything)
	t.Run("the owner cannot log in", requireOwnerCannotLogIn)
	t.Run("no role has cluster-wide power", requireNoClusterPower)
	t.Run("the verifier changes rules", func(t *testing.T) { requireVerifierChangesRules(t, verifierPassword) })
	t.Run("the verifier reads history only", requireVerifierReadsHistoryOnly)
	t.Run("no change goes unrecorded", requireNoUnrecordedChange)
	t.Run("history takes the database's time", requireHistoryTakesDatabaseTime)
	t.Run("a rule's id, table and kind never change", requireRuleIdentityFixed)
	t.Run("the trigger runs as the owner, and only as a trigger", requireTrigger)
	t.Run("the verifier creates nothing", requireVerifierCreatesNothing)
	t.Run("the verifier reaches access_rules alone", func(t *testing.T) {
		for _, db := range []string{other, "postgres", "template1"} {
			_, err := pgtest.Connect(t, VerifierRole, verifierPassword, db)
			requireCode(t, err, "verifier connecting to "+db, "42501")
		}
	})
	t.Run("no other role reaches access_rules", func(t *testing.T) {
		_, err := pgtest.Connect(t, bystander, bystanderPassword, Database)
		requireCode(t, err, "bystander connecting to "+Database, "42501")
	})

	t.Run("a second run changes nothing but the password", func(t *testing.T) {
		before := clusterState(t)
		rotated := `verifier-rotated-'pw\2`
		if err := Setup(ctx, cfg, rotated); err != nil {
			t.Fatalf("second setup: %v", err)
		}
		if after := clusterState(t); after != before {
			t.Errorf("catalogs changed:\n--- before\n%s--- after\n%s", before, after)
		}
		_, err := pgtest.Connect(t, VerifierRole, verifierPassword, Database)
		requireCode(t, err, "verifier login with the old password", "28P01")
		requireVerifierChangesRules(t, rotated)
	})

	t.Run("a rerun takes back a grant on history", func(t *testing.T) {
		admin := pgtest.AdminConn(t, Database)
		if _, err := admin.Exec(ctx, "GRANT INSERT, UPDATE, DELETE, TRUNCATE ON access_rules.history TO "+VerifierRole); err != nil {
			t.Fatal(err)
		}
		if err := Setup(ctx, cfg, verifierPassword); err != nil {
			t.Fatalf("setup: %v", err)
		}
		requireVerifierReadsHistoryOnly(t)
	})
}

// asActor begins a transaction on c with the actor settings the store sets.
func asActor(t *testing.T, c *pgx.Conn, subject string) pgx.Tx {
	t.Helper()
	tx, err := c.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) })
	if _, err := tx.Exec(t.Context(), "SELECT set_config('access_rules.actor_subject', $1, true), set_config('access_rules.actor_name', 'name', true)", subject); err != nil {
		t.Fatal(err)
	}
	return tx
}

// tableCounts is how many rows rules and history hold.
func tableCounts(t *testing.T) [2]int {
	t.Helper()
	var n [2]int
	if err := pgtest.AdminConn(t, Database).QueryRow(t.Context(),
		"SELECT (SELECT count(*) FROM access_rules.rules), (SELECT count(*) FROM access_rules.history)").Scan(&n[0], &n[1]); err != nil {
		t.Fatal(err)
	}
	return n
}

// emptyRules removes every rule, so a subtest's statements, which address
// the rules of catalog setup-test, touch only its own. TRUNCATE fires no
// row trigger, so the admin needs no actor for it.
func emptyRules(t *testing.T) {
	t.Helper()
	if _, err := pgtest.AdminConn(t, Database).Exec(t.Context(), "TRUNCATE access_rules.rules"); err != nil {
		t.Fatal(err)
	}
}

const insertRuleSQL = `INSERT INTO access_rules.rules (id, catalog, namespace, table_name, kind, body, version, updated_at, updated_by)
  VALUES (gen_random_uuid(), 'setup-test', '{ns}', 't', 'row_filter', '{}', 1, now(), 'v')`

func requireOwnerOwnsEverything(t *testing.T) {
	notOwned := catalogLines(t, Database, `
SELECT 'schema ' || nspname FROM pg_namespace WHERE nspname = 'access_rules' AND nspowner <> 'access_rules_owner'::regrole
UNION ALL
SELECT 'relation ' || relname FROM pg_class WHERE relnamespace = 'access_rules'::regnamespace AND relowner <> 'access_rules_owner'::regrole
UNION ALL
SELECT 'database ' || datname FROM pg_database WHERE datname = current_database() AND datdba <> 'access_rules_owner'::regrole`)
	if len(notOwned) != 0 {
		t.Errorf("not owned by %s: %v", OwnerRole, notOwned)
	}
	tables := catalogLines(t, Database, "SELECT relname::text FROM pg_class WHERE relnamespace = 'access_rules'::regnamespace AND relkind = 'r'")
	if !slices.Equal(tables, []string{"history", "rules"}) {
		t.Errorf("tables in access_rules: %v", tables)
	}
}

func requireOwnerCannotLogIn(t *testing.T) {
	var login bool
	var password *string
	if err := pgtest.AdminConn(t, "postgres").QueryRow(t.Context(),
		"SELECT rolcanlogin, rolpassword FROM pg_authid WHERE rolname = $1", OwnerRole).Scan(&login, &password); err != nil {
		t.Fatal(err)
	}
	if login || password != nil {
		t.Errorf("%s: login=%v, has a password=%v", OwnerRole, login, password != nil)
	}
	for _, pw := range []string{"", verifierPassword} {
		_, err := pgtest.Connect(t, OwnerRole, pw, Database)
		requireCode(t, err, "owner login", "28P01", "28000")
	}
}

func requireNoClusterPower(t *testing.T) {
	powerful := catalogLines(t, "postgres", `SELECT rolname::text FROM pg_roles
WHERE rolname IN ('access_rules_owner', 'access_rules_verifier')
  AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls)`)
	if len(powerful) != 0 {
		t.Errorf("roles with cluster-wide power: %v", powerful)
	}
	members := catalogLines(t, "postgres", `SELECT pg_get_userbyid(roleid) || ' > ' || pg_get_userbyid(member) FROM pg_auth_members
WHERE pg_get_userbyid(member) IN ('access_rules_owner', 'access_rules_verifier')
   OR pg_get_userbyid(roleid) IN ('access_rules_owner', 'access_rules_verifier')`)
	if len(members) != 0 {
		t.Errorf("role memberships: %v", members)
	}
}

// requireVerifierChangesRules creates, reads, updates and deletes a rule as
// the verifier, naming an actor as the store does, and finds the three
// changes recorded.
func requireVerifierChangesRules(t *testing.T, password string) {
	emptyRules(t)
	before := tableCounts(t)
	v := pgtest.MustConnect(t, VerifierRole, password, Database)
	tx := asActor(t, v, "sub")
	for _, stmt := range []string{
		insertRuleSQL,
		"SELECT count(*) FROM access_rules.rules",
		"UPDATE access_rules.rules SET version = version + 1 WHERE catalog = 'setup-test'",
		"DELETE FROM access_rules.rules WHERE catalog = 'setup-test'",
	} {
		if _, err := tx.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("verifier: %s: %v", stmt, err)
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := tableCounts(t); after != [2]int{before[0], before[1] + 3} {
		t.Errorf("rules and history went from %v to %v, want three history rows", before, after)
	}
	denied(t, v, "TRUNCATE access_rules.rules")
}

// requireNoUnrecordedChange tries every kind of write as the verifier with
// no actor, an empty one, and one left over from an earlier transaction on
// the same session, and requires each refused with nothing changed.
func requireNoUnrecordedChange(t *testing.T) {
	emptyRules(t)
	ctx := t.Context()
	v := pgtest.MustConnect(t, VerifierRole, verifierPassword, Database)
	tx := asActor(t, v, "sub")
	if _, err := tx.Exec(ctx, insertRuleSQL); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	before := tableCounts(t)
	for _, stmt := range []string{
		insertRuleSQL,
		"UPDATE access_rules.rules SET version = version + 1 WHERE catalog = 'setup-test'",
		"DELETE FROM access_rules.rules WHERE catalog = 'setup-test'",
	} {
		_, err := v.Exec(ctx, stmt)
		requireCode(t, err, "with the actor left from a committed transaction: "+stmt, "P0001")
		tx := asActor(t, v, "")
		_, err = tx.Exec(ctx, stmt)
		requireCode(t, err, "with an empty actor: "+stmt, "P0001")
		_ = tx.Rollback(ctx)
	}
	fresh := pgtest.MustConnect(t, VerifierRole, verifierPassword, Database)
	_, err := fresh.Exec(ctx, insertRuleSQL)
	requireCode(t, err, "with no actor ever set", "P0001")
	if after := tableCounts(t); after != before {
		t.Errorf("refused writes changed rules and history from %v to %v", before, after)
	}
}

// requireHistoryTakesDatabaseTime writes a rule claiming a time in 2001,
// in a transaction held open a while first, and requires its history row
// stamped with the inserting statement's own start: neither the claimed
// time nor the transaction's earlier start, which would let a session that
// holds a transaction open backdate a change.
func requireHistoryTakesDatabaseTime(t *testing.T) {
	ctx := t.Context()
	v := pgtest.MustConnect(t, VerifierRole, verifierPassword, Database)
	tx := asActor(t, v, "sub")
	var txStart time.Time
	if err := tx.QueryRow(ctx, "SELECT now() FROM pg_sleep(0.2)").Scan(&txStart); err != nil {
		t.Fatal(err)
	}
	var id string
	var stmt time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO access_rules.rules (id, catalog, namespace, table_name, kind, body, version, updated_at, updated_by)
  VALUES (gen_random_uuid(), 'setup-test', '{ns}', 't', 'row_filter', '{}', 1, '2001-01-01', 'v') RETURNING id::text, statement_timestamp()`).Scan(&id, &stmt); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var at time.Time
	if err := v.QueryRow(ctx, "SELECT at FROM access_rules.history WHERE rule_id = $1::uuid", id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	if !at.Equal(stmt) {
		t.Errorf("history at = %s, want the inserting statement's start %s", at, stmt)
	}
	if !at.After(txStart.Add(150 * time.Millisecond)) {
		t.Errorf("history at = %s, want later than the transaction's start %s", at, txStart)
	}
}

func requireRuleIdentityFixed(t *testing.T) {
	emptyRules(t)
	ctx := t.Context()
	v := pgtest.MustConnect(t, VerifierRole, verifierPassword, Database)
	tx := asActor(t, v, "sub")
	if _, err := tx.Exec(ctx, insertRuleSQL); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	before := tableCounts(t)
	for _, set := range []string{"id = gen_random_uuid()", "catalog = 'elsewhere'", "namespace = '{other}'", "table_name = 'other'",
		"kind = 'column_mask', mask_key = 'c'"} {
		tx := asActor(t, v, "sub")
		_, err := tx.Exec(ctx, "UPDATE access_rules.rules SET "+set+" WHERE catalog = 'setup-test'")
		requireCode(t, err, "UPDATE ... SET "+set, "P0001")
		_ = tx.Rollback(ctx)
	}
	if after := tableCounts(t); after != before {
		t.Errorf("refused updates changed rules and history from %v to %v", before, after)
	}
}

// requireTrigger checks the function that writes history: it runs as the
// owner with a pinned search_path, no other role may execute it, and every
// write to rules fires it.
func requireTrigger(t *testing.T) {
	admin := pgtest.AdminConn(t, Database)
	var owner, config, events string
	var secdef, verifierExec, publicExec bool
	if err := admin.QueryRow(t.Context(), `SELECT pg_get_userbyid(p.proowner), p.prosecdef,
  coalesce(array_to_string(p.proconfig, ';'), ''),
  has_function_privilege('access_rules_verifier', p.oid, 'EXECUTE'),
  coalesce(aclcontains(p.proacl, makeaclitem(0, p.proowner, 'EXECUTE', false)), true),
  (SELECT string_agg(tgtype::text || '/' || tgenabled, ',') FROM pg_trigger WHERE tgfoid = p.oid AND tgrelid = 'access_rules.rules'::regclass)
FROM pg_proc p WHERE p.oid = 'access_rules.record_change()'::regprocedure`).Scan(&owner, &secdef, &config, &verifierExec, &publicExec, &events); err != nil {
		t.Fatal(err)
	}
	if owner != OwnerRole || !secdef || verifierExec || publicExec {
		t.Errorf("record_change: owner=%s security definer=%v verifier may execute=%v public may execute=%v",
			owner, secdef, verifierExec, publicExec)
	}
	// A security definer function that resolved names through the caller's
	// search_path could be handed the caller's own objects, run with the
	// owner's rights.
	if want := "search_path=pg_catalog, pg_temp"; config != want {
		t.Errorf("record_change runs with settings %q, want %q", config, want)
	}
	// tgtype 29 is ROW | INSERT | DELETE | UPDATE, an AFTER trigger; O is
	// enabled.
	if events != "29/O" {
		t.Errorf("triggers on rules calling record_change: %q, want one AFTER row trigger on every write", events)
	}
	v := pgtest.MustConnect(t, VerifierRole, verifierPassword, Database)
	denied(t, v, "SELECT access_rules.record_change()")
}

func requireVerifierReadsHistoryOnly(t *testing.T) {
	v := pgtest.MustConnect(t, VerifierRole, verifierPassword, Database)
	var n int
	if err := v.QueryRow(t.Context(), "SELECT count(*) FROM access_rules.history").Scan(&n); err != nil {
		t.Errorf("verifier reads history: %v", err)
	}
	denied(t, v,
		`INSERT INTO access_rules.history
  (rule_id, catalog, namespace, table_name, action, actor_subject, actor_name, at, new)
  VALUES (gen_random_uuid(), 'setup-test', '{ns}', 't', 'create', 'sub', 'name', now(), '{}')`,
		"UPDATE access_rules.history SET actor_name = 'someone else'",
		"DELETE FROM access_rules.history",
		"TRUNCATE access_rules.history",
		"SELECT setval(pg_get_serial_sequence('access_rules.history', 'seq'), 1)",
	)
}

func requireVerifierCreatesNothing(t *testing.T) {
	v := pgtest.MustConnect(t, VerifierRole, verifierPassword, Database)
	denied(t, v,
		"CREATE TABLE access_rules.planted (i int)",
		"CREATE TABLE public.planted (i int)",
		"CREATE SCHEMA planted",
		"ALTER TABLE access_rules.history DISABLE TRIGGER ALL",
		"DROP TABLE access_rules.history",
	)
}

func TestSetupRefusesAnEmptyPassword(t *testing.T) {
	err := Setup(t.Context(), pgtest.Admin(t), "")
	if err == nil || !strings.Contains(err.Error(), "verifier password is empty") {
		t.Errorf("setup with no password: %v", err)
	}
}

func TestSetupRefusesWrongAdminPasswordAtOnce(t *testing.T) {
	admin := pgtest.Admin(t)
	admin.Password = "wrong"
	start := time.Now()
	err := Setup(t.Context(), admin, verifierPassword)
	requireCode(t, err, "setup with a wrong admin password", "28P01")
	if waited := time.Since(start); waited > 10*time.Second {
		t.Errorf("setup retried a refused password for %s", waited)
	}
}

func TestConnectWithinGivesUp(t *testing.T) {
	// A port nothing listens on, the way a Postgres that never comes up
	// looks to the Job.
	cfg := pgtest.Admin(t)
	cfg.Port = 1
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err := connectWithin(ctx, cfg, 300*time.Millisecond, 50*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "not reachable after 300ms") {
		t.Errorf("want a not-reachable error, got %v", err)
	}
}

func TestRetryable(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{errors.New("connection refused"), true},
		{&pgconn.PgError{Code: "57P03"}, true},
		{&pgconn.PgError{Code: "28P01"}, false},
	} {
		if got := retryable(tc.err); got != tc.want {
			t.Errorf("retryable(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
