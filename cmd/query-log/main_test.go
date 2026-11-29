package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/allodium-co/dataplane/internal/pgtest"
	"github.com/allodium-co/dataplane/internal/querylog"
)

func TestMain(m *testing.M) {
	os.Exit(pgtest.Main(m))
}

func noEnv(string) string { return "" }

func TestRunUsage(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		code int
		out  string
	}{
		{"no command", nil, exitUsage, "usage: query-log <command>"},
		{"unknown command", []string{"migrate"}, exitUsage, "usage: query-log <command>"},
		{"help", []string{"--help"}, exitOK, "usage: query-log <command>"},
		{"serve help", []string{"serve", "--help"}, exitOK, "-listen"},
		{"setup help", []string{"setup", "-h"}, exitOK, "-polaris-database"},
		{"maintain help", []string{"maintain", "-h"}, exitOK, "-retention-months"},
		{"unknown flag", []string{"serve", "--port", "1"}, exitUsage, "flag provided but not defined"},
		{"stray argument", []string{"maintain", "now"}, exitUsage, "unexpected arguments"},
		{"retention not a number", []string{"maintain", "--retention-months", "twelve"}, exitUsage, "invalid value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if code := run(t.Context(), tc.args, noEnv, &stderr); code != tc.code {
				t.Errorf("exit %d, want %d; stderr:\n%s", code, tc.code, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.out) {
				t.Errorf("stderr lacks %q:\n%s", tc.out, stderr.String())
			}
		})
	}
}

// libpqEnv points libpq's environment, which every subcommand reads, at the
// test server as the given role.
func libpqEnv(t *testing.T, cfg *pgx.ConnConfig) {
	t.Helper()
	t.Setenv("PGHOST", cfg.Host)
	t.Setenv("PGPORT", strconv.Itoa(int(cfg.Port)))
	t.Setenv("PGUSER", cfg.User)
	t.Setenv("PGPASSWORD", cfg.Password)
	t.Setenv("PGDATABASE", cfg.Database)
	t.Setenv("PGSSLMODE", "disable")
}

// passwords are the store roles' passwords on a throwaway test server.
var passwords = map[string]string{ //nolint:gosec // a throwaway test server's passwords
	"QUERY_LOG_WRITER_PASSWORD":     "writer-pw",
	"QUERY_LOG_READER_PASSWORD":     "reader-pw",
	"QUERY_LOG_MAINTAINER_PASSWORD": "maintainer-pw",
	"POLARIS_DB_PASSWORD":           "polaris-pw",
}

func TestSetupRefusesAMissingPassword(t *testing.T) {
	libpqEnv(t, pgtest.Admin(t))
	env := func(k string) string {
		if k == "POLARIS_DB_PASSWORD" {
			return ""
		}
		return passwords[k]
	}
	if code := run(t.Context(), []string{"setup"}, env, &bytes.Buffer{}); code != exitFailed {
		t.Errorf("setup without a Polaris password: exit %d, want %d", code, exitFailed)
	}
}

func TestCommandsFailOnBadConnectionSettings(t *testing.T) {
	t.Setenv("PGPORT", "not-a-port")
	for _, args := range [][]string{{"setup"}, {"maintain"}, {"serve"}} {
		if code := run(t.Context(), args, func(k string) string { return passwords[k] }, &bytes.Buffer{}); code != exitFailed {
			t.Errorf("%v with a bad PGPORT: exit %d, want %d", args, code, exitFailed)
		}
	}
}

func TestMaintainFailsWhenPostgresRefuses(t *testing.T) {
	cfg := pgtest.Config(t, querylog.MaintainerRole, "wrong", querylog.Database)
	libpqEnv(t, cfg)
	if code := run(t.Context(), []string{"maintain"}, noEnv, &bytes.Buffer{}); code != exitFailed {
		t.Errorf("maintain with a refused login: exit %d, want %d", code, exitFailed)
	}
}

func TestServeFailsWhenItCannotListen(t *testing.T) {
	libpqEnv(t, pgtest.Config(t, querylog.WriterRole, "x", querylog.Database))
	if code := run(t.Context(), []string{"serve", "--listen", "256.0.0.1:1"}, noEnv, &bytes.Buffer{}); code != exitFailed {
		t.Errorf("serve on an address it cannot bind: exit %d, want %d", code, exitFailed)
	}
}

// The three subcommands as the charts run them: setup as the admin, then
// maintain as the maintainer, then serve as the writer until SIGTERM.
func TestSubcommandsAsTheChartsRunThem(t *testing.T) {
	ctx := t.Context()
	env := func(k string) string { return passwords[k] }

	admin := pgtest.Admin(t)
	admin.Database = ""
	libpqEnv(t, admin)
	if code := run(ctx, []string{"setup", "--retention-months", "3"}, env, &bytes.Buffer{}); code != exitOK {
		t.Fatalf("setup: exit %d", code)
	}

	libpqEnv(t, pgtest.Config(t, querylog.MaintainerRole, passwords["QUERY_LOG_MAINTAINER_PASSWORD"], querylog.Database))
	if code := run(ctx, []string{"maintain", "--retention-months", "3"}, env, &bytes.Buffer{}); code != exitOK {
		t.Fatalf("maintain: exit %d", code)
	}

	libpqEnv(t, pgtest.Config(t, querylog.WriterRole, passwords["QUERY_LOG_WRITER_PASSWORD"], querylog.Database))
	addr := freeAddr(t)
	serveCtx, sigterm := context.WithCancel(ctx)
	defer sigterm()
	exited := make(chan int, 1)
	go func() { exited <- run(serveCtx, []string{"serve", "--listen", addr}, env, &bytes.Buffer{}) }()
	waitHealthy(t, "http://"+addr+"/healthz")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/v1/logs",
		strings.NewReader(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"severityText":"INFO","attributes":[{"key":"trino.query.id","value":{"stringValue":"q1"}}]}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/logs: %d", resp.StatusCode)
	}

	sigterm()
	select {
	case code := <-exited:
		if code != exitOK {
			t.Errorf("serve after SIGTERM: exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not exit after SIGTERM")
	}

	reader := pgtest.MustConnect(t, querylog.ReaderRole, passwords["QUERY_LOG_READER_PASSWORD"], querylog.Database)
	var id string
	if err := reader.QueryRow(ctx, "SELECT query_id FROM query_log.records").Scan(&id); err != nil || id != "q1" {
		t.Errorf("stored query_id %q, %v; want q1", id, err)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func waitHealthy(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s never answered 200", url)
}
