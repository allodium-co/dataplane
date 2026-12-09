// Package pgtest runs a real PostgreSQL 14 server for tests, the major
// version the data plane's storage chart deploys, so a test sees what a fake
// cannot: privilege checks failing with SQLSTATE 42501, CONNECT refused at
// login, partition routing, and catalog ownership.
//
// One server serves a whole test binary: its TestMain calls
// os.Exit(pgtest.Main(m)), or, when another harness already runs the tests,
// calls Stop once they have run. It starts on the first test that asks for it, so
// a run that filters every such test out pays nothing. initdb runs with
// password authentication for every connection, local or TCP, so a test
// that connects as a role exercises that role's password and its CONNECT
// privilege exactly as a pod does.
//
// The server's binaries come from github.com/fergusstrange/embedded-postgres,
// which downloads them from Maven Central on first use and caches the archive
// under ~/.embedded-postgres-go; each test binary extracts its own copy into
// a temporary directory, so test binaries running in parallel never share a
// data or binaries directory. A server that does not start fails every test
// that asks for it: there is no skip, so a suite can never pass with
// Postgres absent.
//
// A test binary that panics, or hits go test's -timeout, exits without
// reaching Stop and leaves its postgres running; kill it by hand
// (pgrep -fl pgtest-).
//
// The package name ends in "test" so scripts/crap.json leaves it out of the
// CRAP gate. It is imported only by tests, so embedded-postgres never
// reaches a shipped binary.
package pgtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/jackc/pgx/v5"
)

// AdminUser is the bootstrap superuser, named as the storage chart names it,
// so code that must treat that role specially meets the same name here.
const AdminUser = "pgadmin"

// serverTimezone is deliberately not UTC: code that builds time boundaries
// without an explicit offset would have them read in this zone, and the
// tests catch it.
const serverTimezone = "America/New_York"

var (
	startOnce  sync.Once
	server     *embeddedpostgres.EmbeddedPostgres
	runtimeDir string
	base       *pgx.ConnConfig
	adminPass  string
	// startErr is set when the server did not come up.
	startErr error

	dbSeq atomic.Int64
)

// Main runs a test binary's tests and then stops the server if one of them
// started it, whether or not they passed. A failed stop fails the run, since
// it leaves postgres running on the machine.
func Main(m *testing.M) int {
	code := m.Run()
	if err := Stop(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

// Stop stops the server if a test started it and removes its runtime
// directory, for a TestMain whose tests some other harness's Main runs. Its
// error means postgres may still be running, and should fail the run.
func Stop() error {
	var err error
	if server != nil {
		if stopErr := server.Stop(); stopErr != nil {
			err = fmt.Errorf("pgtest: stop postgres: %w", stopErr)
		}
	}
	if runtimeDir != "" {
		_ = os.RemoveAll(runtimeDir)
	}
	return err
}

// start boots the server once per binary. It records why it could not rather
// than failing, because it has no *testing.T of its own: config turns the
// record into a failure for each test that asks.
func start() {
	dir, err := os.MkdirTemp("", "pgtest-")
	if err != nil {
		startErr = fmt.Errorf("runtime directory: %w", err)
		return
	}
	runtimeDir = dir
	port, err := freePort()
	if err != nil {
		startErr = err
		return
	}
	pass, err := randomHex()
	if err != nil {
		startErr = err
		return
	}
	var logs bytes.Buffer
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.V14).
		Port(port).
		Username(AdminUser).
		Password(pass).
		Database("postgres").
		RuntimePath(dir).
		StartTimeout(60 * time.Second).
		Logger(&logs).
		StartParameters(map[string]string{
			"timezone": serverTimezone,
			// TCP only: no socket file lands in /tmp.
			"unix_socket_directories": "",
			// A throwaway server: durability only costs start-up and
			// test time.
			"fsync":              "off",
			"synchronous_commit": "off",
			"full_page_writes":   "off",
		}))
	if err := pg.Start(); err != nil {
		startErr = fmt.Errorf("start postgres 14 in %s: %w\n%s", dir, err, logs.String())
		return
	}
	cfg, err := pgx.ParseConfig(fmt.Sprintf("host=127.0.0.1 port=%d sslmode=disable connect_timeout=10", port))
	if err != nil {
		startErr = fmt.Errorf("connection config: %w", errors.Join(err, pg.Stop()))
		return
	}
	server, base, adminPass = pg, cfg, pass
}

// ensure starts the server on first use, or fails the test.
func ensure(t testing.TB) {
	t.Helper()
	startOnce.Do(start)
	if startErr != nil {
		t.Fatalf("pgtest: %v", startErr)
	}
}

// Config is the server's address with the given role, password and
// database, for code under test that takes a connection config. Each call
// returns a fresh copy the caller may change.
func Config(t testing.TB, user, password, database string) *pgx.ConnConfig {
	t.Helper()
	ensure(t)
	c := base.Copy()
	c.User, c.Password, c.Database = user, password, database
	return c
}

// Admin is the bootstrap superuser's config for database postgres.
func Admin(t testing.TB) *pgx.ConnConfig {
	t.Helper()
	ensure(t)
	return Config(t, AdminUser, adminPass, "postgres")
}

// Connect opens a connection as the given role, returning the error so a
// test can assert that a login is refused. A connection it opens is closed
// when the test ends.
func Connect(t testing.TB, user, password, database string) (*pgx.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, Config(t, user, password, database))
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { closeConn(conn) })
	return conn, nil
}

// MustConnect is Connect for a login the test needs to succeed.
func MustConnect(t testing.TB, user, password, database string) *pgx.Conn {
	t.Helper()
	conn, err := Connect(t, user, password, database)
	if err != nil {
		t.Fatalf("pgtest: connect as %s to %s: %v", user, database, err)
	}
	return conn
}

// AdminConn connects as the bootstrap superuser to the given database.
func AdminConn(t testing.TB, database string) *pgx.Conn {
	t.Helper()
	ensure(t)
	return MustConnect(t, AdminUser, adminPass, database)
}

// Database creates an empty database owned by owner for one test and
// returns its name, so tests sharing a binary's server never see each
// other's tables. It is dropped, with any connection still open to it, when
// the test ends.
func Database(t testing.TB, owner string) string {
	t.Helper()
	admin := AdminConn(t, "postgres")
	name := fmt.Sprintf("pgtest_%d", dbSeq.Add(1))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()+
		" OWNER "+pgx.Identifier{owner}.Sanitize()); err != nil {
		t.Fatalf("pgtest: create database %s: %v", name, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		conn, err := pgx.ConnectConfig(ctx, Config(t, AdminUser, adminPass, "postgres"))
		if err != nil {
			t.Errorf("pgtest: drop database %s: %v", name, err)
			return
		}
		defer closeConn(conn)
		if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Errorf("pgtest: drop database %s: %v", name, err)
		}
	})
	return name
}

func closeConn(conn *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = conn.Close(ctx)
}

// freePort asks the kernel for a port nothing listens on. Another process
// could take it before postgres binds it; the start then fails loudly.
func freePort() (uint32, error) {
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("find a free port: %w", err)
	}
	defer func() { _ = l.Close() }()
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("find a free port: unexpected address %v", l.Addr())
	}
	return uint32(addr.Port), nil //nolint:gosec // G115: a TCP port always fits
}

func randomHex() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("admin password: %w", err)
	}
	return hex.EncodeToString(b), nil
}
