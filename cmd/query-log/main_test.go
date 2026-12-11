package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"github.com/allodium-co/dataplane/internal/authz/rulestore"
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
		{"init-secrets help", []string{"init-secrets", "-h"}, exitOK, "-mirror-namespace"},
		{"setup help", []string{"setup", "-h"}, exitOK, "-polaris-database"},
		{"maintain help", []string{"maintain", "-h"}, exitOK, "-retention-months"},
		{"read help", []string{"read", "-h"}, exitOK, "QUERY_LOG_JWKS_URI"},
		{"read without its settings", []string{"read"}, exitUsage, "QUERY_LOG_ISSUER, QUERY_LOG_AUDIENCE, QUERY_LOG_JWKS_URI"},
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
var passwords = map[string]string{
	"QUERY_LOG_WRITER_PASSWORD":      "writer-pw",
	"QUERY_LOG_READER_PASSWORD":      "reader-pw",
	"QUERY_LOG_MAINTAINER_PASSWORD":  "maintainer-pw",
	"POLARIS_DB_PASSWORD":            "polaris-pw",
	"ACCESS_RULES_VERIFIER_PASSWORD": "access-rules-pw",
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

// Without the access-rule store's password, setup fails before it touches
// either store, and says which variable is missing.
func TestSetupRefusesAMissingAccessRulesPassword(t *testing.T) {
	admin := pgtest.Admin(t)
	admin.Database = ""
	libpqEnv(t, admin)
	env := func(k string) string {
		if k == "ACCESS_RULES_VERIFIER_PASSWORD" {
			return ""
		}
		return passwords[k]
	}
	if code := run(t.Context(), []string{"setup"}, env, &bytes.Buffer{}); code != exitFailed {
		t.Errorf("setup without an access-rule password: exit %d, want %d", code, exitFailed)
	}
	// Nothing listens on port 1: an error naming the variable, not a
	// connection error, shows setup never tried to connect.
	t.Setenv("PGPORT", "1")
	err := setup(t.Context(), querylog.SetupConfig{}, "")
	if err == nil || err.Error() != "ACCESS_RULES_VERIFIER_PASSWORD is empty" {
		t.Errorf("setup without an access-rule password: %v, want it to name the variable", err)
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

	verifier := pgtest.MustConnect(t, rulestore.VerifierRole, passwords["ACCESS_RULES_VERIFIER_PASSWORD"], rulestore.Database)
	var n int
	if err := verifier.QueryRow(ctx, "SELECT count(*) FROM access_rules.rules").Scan(&n); err != nil {
		t.Errorf("the verifier reads the rules setup created: %v", err)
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

// readEnv is read's token settings for an issuer whose key set is served at
// jwksURI.
func readEnv(jwksURI, caFile string) map[string]string {
	return map[string]string{
		"QUERY_LOG_ISSUER":       "https://idp.example.com/realms/acme",
		"QUERY_LOG_AUDIENCE":     "allodium-data-plane",
		"QUERY_LOG_JWKS_URI":     jwksURI,
		"QUERY_LOG_JWKS_CA_FILE": caFile,
	}
}

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// Settings read cannot verify a token with are refused at start-up as a
// usage error; a CA bundle it cannot use fails the start.
func TestReadRefusesSettingsItCannotVerifyWith(t *testing.T) {
	libpqEnv(t, pgtest.Config(t, querylog.ReaderRole, "x", querylog.Database))
	notPEM := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]string)
		code int
		out  string
	}{
		{"no issuer", func(e map[string]string) { delete(e, "QUERY_LOG_ISSUER") }, exitUsage, "QUERY_LOG_ISSUER"},
		{"no audience", func(e map[string]string) { delete(e, "QUERY_LOG_AUDIENCE") }, exitUsage, "QUERY_LOG_AUDIENCE"},
		{"no jwks uri", func(e map[string]string) { delete(e, "QUERY_LOG_JWKS_URI") }, exitUsage, "QUERY_LOG_JWKS_URI"},
		{"a plain-http jwks uri", func(e map[string]string) { e["QUERY_LOG_JWKS_URI"] = "http://idp.example.com/certs" }, exitUsage, "https"},
		{"a CA file that is missing", func(e map[string]string) { e["QUERY_LOG_JWKS_CA_FILE"] = filepath.Join(t.TempDir(), "none.pem") }, exitFailed, ""},
		{"a CA file without a certificate", func(e map[string]string) { e["QUERY_LOG_JWKS_CA_FILE"] = notPEM }, exitFailed, ""},
		{"an address it cannot bind", func(e map[string]string) { e["listen"] = "256.0.0.1:1" }, exitFailed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := readEnv("https://idp.example.com/certs", "")
			tc.edit(env)
			listen := env["listen"]
			if listen == "" {
				listen = freeAddr(t)
			}
			var stderr bytes.Buffer
			if code := run(t.Context(), []string{"read", "--listen", listen}, envOf(env), &stderr); code != tc.code {
				t.Errorf("exit %d, want %d; stderr:\n%s", code, tc.code, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.out) {
				t.Errorf("stderr lacks %q:\n%s", tc.out, stderr.String())
			}
		})
	}
}

func TestReadFailsOnBadConnectionSettings(t *testing.T) {
	t.Setenv("PGPORT", "not-a-port")
	env := envOf(readEnv("https://idp.example.com/certs", ""))
	if code := run(t.Context(), []string{"read", "--listen", freeAddr(t)}, env, &bytes.Buffer{}); code != exitFailed {
		t.Errorf("read with a bad PGPORT: exit %d, want %d", code, exitFailed)
	}
}

// issuer is a test identity provider: a signing key whose public half is
// served as a JWKS over TLS by a certificate only caFile trusts.
type issuer struct {
	key     *ecdsa.PrivateKey
	jwksURI string
	caFile  string
}

func newIssuer(t *testing.T) issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	set, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(set)
	}))
	t.Cleanup(srv.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	return issuer{key: key, jwksURI: srv.URL + "/certs", caFile: caFile}
}

// token is a DPoP access token for sub, as the gateway forwards it.
func (i issuer) token(t *testing.T, sub string) string {
	t.Helper()
	claims, err := json.Marshal(map[string]any{
		"iss": "https://idp.example.com/realms/acme", "sub": sub, "aud": "allodium-data-plane",
		"exp": time.Now().Add(5 * time.Minute).Unix(), "typ": "DPoP", "cnf": map[string]any{"jkt": "browser-key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: i.key},
		(&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), "k1"))
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func getWithToken(t *testing.T, url, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

// read as its chart runs it: as query_log_reader, fetching the issuer's
// keys over TLS trusted through the CA file, answering a user's request
// with their stored query until SIGTERM.
func TestReadAsTheChartRunsIt(t *testing.T) {
	ctx := t.Context()
	admin := pgtest.Admin(t)
	admin.Database = ""
	libpqEnv(t, admin)
	if code := run(ctx, []string{"setup"}, func(k string) string { return passwords[k] }, &bytes.Buffer{}); code != exitOK {
		t.Fatalf("setup: exit %d", code)
	}
	w := pgtest.MustConnect(t, querylog.WriterRole, passwords["QUERY_LOG_WRITER_PASSWORD"], querylog.Database)
	if _, err := w.Exec(ctx, `INSERT INTO query_log.records (query_id, user_name, query_text)
  VALUES ('q-alice', 'alice', 'SELECT 1'), ('q-bob', 'bob', 'SELECT 2')`); err != nil {
		t.Fatal(err)
	}

	idp := newIssuer(t)
	libpqEnv(t, pgtest.Config(t, querylog.ReaderRole, passwords["QUERY_LOG_READER_PASSWORD"], querylog.Database))
	addr := freeAddr(t)
	readCtx, sigterm := context.WithCancel(ctx)
	defer sigterm()
	exited := make(chan int, 1)
	go func() {
		exited <- run(readCtx, []string{"read", "--listen", addr}, envOf(readEnv(idp.jwksURI, idp.caFile)), &bytes.Buffer{})
	}()
	waitHealthy(t, "http://"+addr+"/healthz")

	status, body := getWithToken(t, "http://"+addr+querylog.QueriesPath, idp.token(t, "alice"))
	var page struct {
		Scope   string `json:"scope"`
		Queries []struct {
			QueryID string `json:"query_id"`
		} `json:"queries"`
	}
	if err := json.Unmarshal(body, &page); status != http.StatusOK || err != nil {
		t.Fatalf("GET %s = %d %s (%v)", querylog.QueriesPath, status, body, err)
	}
	if page.Scope != "own" || len(page.Queries) != 1 || page.Queries[0].QueryID != "q-alice" {
		t.Errorf("alice's page = %s, want only q-alice", body)
	}
	if status, _ := getWithToken(t, "http://"+addr+querylog.QueriesPath, "not-a-token"); status != http.StatusUnauthorized {
		t.Errorf("an invalid token: %d, want 401", status)
	}

	sigterm()
	select {
	case code := <-exited:
		if code != exitOK {
			t.Errorf("read after SIGTERM: exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("read did not exit after SIGTERM")
	}
}

func TestInitSecretsCommand(t *testing.T) {
	dir := t.TempDir()
	var created []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPost:
			created = append(created, r.URL.Path)
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)

	caFile := filepath.Join(dir, "ca.crt")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	host, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	env := envOf(map[string]string{
		"KUBERNETES_SERVICE_HOST": host,
		"KUBERNETES_SERVICE_PORT": port,
	})

	args := []string{
		"init-secrets",
		"--namespace", "tenant-a-storage",
		"--secrets", "polaris-db-password,query-log-reader-password",
		"--mirror-namespace", "tenant-a-compute",
		"--mirror-secrets", "polaris-db-password",
		"--ca-file", caFile,
		"--token-file", tokenFile,
	}
	if code := run(t.Context(), args, env, &bytes.Buffer{}); code != exitOK {
		t.Fatalf("init-secrets: exit %d, want %d", code, exitOK)
	}
	if len(created) != 3 {
		t.Errorf("created %d secrets (%v), want 3", len(created), created)
	}

	if code := run(t.Context(), args, noEnv, &bytes.Buffer{}); code != exitFailed {
		t.Errorf("init-secrets without KUBERNETES_SERVICE_HOST: exit %d, want %d", code, exitFailed)
	}
	if code := run(t.Context(), []string{"init-secrets", "--namespace", "ns", "--secrets", "a", "--ca-file", filepath.Join(dir, "missing"), "--token-file", tokenFile}, env, &bytes.Buffer{}); code != exitFailed {
		t.Errorf("init-secrets with missing CA: exit %d, want %d", code, exitFailed)
	}
	if code := run(t.Context(), []string{"init-secrets", "--namespace", "ns", "--ca-file", caFile, "--token-file", tokenFile}, env, &bytes.Buffer{}); code != exitFailed {
		t.Errorf("init-secrets without --secrets: exit %d, want %d", code, exitFailed)
	}
}
