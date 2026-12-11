// Command query-log is the data plane's query-log service: it stores every
// finished Trino query, which the OpenTelemetry Collector exports as an
// OTLP log record, in the query_history database of the data plane's own
// Postgres, and serves it back to the browser. It is its own binary and
// image and shares no package with the agent, so query text never passes
// through the process that talks to the control plane. It builds from the
// auth gateway's token verification only to check the tokens the read API
// is called with. Its setup subcommand also creates the access_rules
// database the gateway's verifier keeps row filters and column masks in,
// since it is the one job that holds the Postgres superuser's password.
//
// Each subcommand runs as a different Postgres role, read like every other
// connection setting from libpq's environment (PGHOST, PGPORT, PGUSER,
// PGPASSWORD, PGDATABASE, PGSSLMODE):
//
//	setup     the bootstrap superuser, from a Helm-hook Job in the storage namespace;
//	          it sets up query_history, then access_rules
//	maintain  query_log_maintainer, from the retention CronJob
//	serve     query_log_writer, the Deployment the Collector exports to
//	read      query_log_reader, the Deployment the gateway routes the read API to
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/authz/rulestore"
	"github.com/allodium-co/dataplane/internal/querylog"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

// shutdownGrace is how long serve and read keep answering requests in
// flight after SIGTERM. It outlasts one batch's insert timeout and one
// read's timeout, and fits inside the pod's default 30-second termination
// grace period.
const shutdownGrace = 25 * time.Second

const usageText = `usage: query-log <command> [flags]

commands:
  init-secrets  create missing Postgres role password Secrets in Kubernetes, leaving existing ones untouched
  setup         create or converge the query_history and access_rules stores and their roles,
                as the Postgres admin
  maintain      create the coming months' partitions and drop expired ones, as query_log_maintainer
  serve         receive OTLP/HTTP logs from the Collector and store them, as query_log_writer
  read          serve the query history to the browser, through the gateway, as query_log_reader

Connection settings come from libpq's environment: PGHOST, PGPORT, PGUSER,
PGPASSWORD, PGDATABASE, PGSSLMODE. Run 'query-log <command> -h' for a
command's flags.
`

// commandFunc runs one subcommand with its arguments and returns the exit
// code.
type commandFunc func(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int

var commands = map[string]commandFunc{
	"init-secrets": initSecretsCommand,
	"setup":        setupCommand,
	"maintain":     maintainCommand,
	"serve":        serveCommand,
	"read":         readCommand,
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stderr)
	stop()
	os.Exit(code)
}

// run dispatches to the subcommand args name.
func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usageText)
		return exitUsage
	}
	if cmd, ok := commands[args[0]]; ok {
		return cmd(ctx, args[1:], getenv, stderr)
	}
	_, _ = io.WriteString(stderr, usageText)
	if isHelp(args[0]) {
		return exitOK
	}
	return exitUsage
}

func isHelp(arg string) bool {
	return arg == "-h" || arg == "-help" || arg == "--help" || arg == "help"
}

const (
	defaultServiceAccountCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	defaultServiceAccountTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // G101: Kubernetes projected service account token path
)

func initSecretsCommand(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	fs := newFlagSet("init-secrets", "Creates missing Postgres role password Secrets in Kubernetes, leaving existing\n"+
		"ones untouched, and optionally mirrors a subset to a second namespace.", stderr)
	namespace := fs.String("namespace", "", "namespace to create Secrets in")
	secrets := fs.String("secrets", "", "comma-separated Secret names to ensure in namespace")
	mirrorNamespace := fs.String("mirror-namespace", "", "optional namespace to mirror mirror-secrets into")
	mirrorSecrets := fs.String("mirror-secrets", "", "comma-separated subset of secrets to mirror")
	caFile := fs.String("ca-file", defaultServiceAccountCAFile, "path to the Kubernetes API CA bundle")
	tokenFile := fs.String("token-file", defaultServiceAccountTokenFile, "path to the Kubernetes service account token")
	if code, done := parse(fs, args); done {
		return code
	}
	cfg := querylog.RoleSecretsConfig{
		Namespace:       strings.TrimSpace(*namespace),
		SecretNames:     splitCommaList(*secrets),
		MirrorNamespace: strings.TrimSpace(*mirrorNamespace),
		MirrorNames:     splitCommaList(*mirrorSecrets),
	}
	return finish("init-secrets", initSecrets(ctx, getenv, *caFile, *tokenFile, cfg))
}

func initSecrets(ctx context.Context, getenv func(string) string, caFile, tokenFile string, cfg querylog.RoleSecretsConfig) error {
	apiServer, err := querylog.InClusterAPIServer(getenv)
	if err != nil {
		return err
	}
	client, err := querylog.NewSecretsClient(querylog.KubeClientConfig{
		APIServer: apiServer,
		CAFile:    caFile,
		TokenFile: tokenFile,
	})
	if err != nil {
		return err
	}
	res, err := querylog.EnsureRoleSecrets(ctx, client, cfg)
	if err != nil {
		return err
	}
	slog.Info("query-log: init-secrets done",
		"created", res.Created,
		"kept", res.Kept,
		"mirrored", res.Mirrored,
		"mirror_kept", res.MirrorKept,
		"mirror_synced", res.MirrorSynced,
	)
	return nil
}

func splitCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

func setupCommand(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	fs := newFlagSet("setup", "Creates or converges the query_history store, its roles and Polaris's role,\n"+
		"then the access_rules store and its roles, as the Postgres admin. Reads\n"+
		"QUERY_LOG_WRITER_PASSWORD, QUERY_LOG_READER_PASSWORD, QUERY_LOG_MAINTAINER_PASSWORD,\n"+
		"POLARIS_DB_PASSWORD and ACCESS_RULES_VERIFIER_PASSWORD.", stderr)
	retention := retentionFlag(fs)
	role := fs.String("polaris-role", querylog.DefaultPolarisRole, "the role that owns Polaris's database")
	database := fs.String("polaris-database", querylog.DefaultPolarisDatabase, "Polaris's database")
	if code, done := parse(fs, args); done {
		return code
	}
	return finish("setup", setup(ctx, querylog.SetupConfig{
		WriterPassword:     getenv("QUERY_LOG_WRITER_PASSWORD"),
		ReaderPassword:     getenv("QUERY_LOG_READER_PASSWORD"),
		MaintainerPassword: getenv("QUERY_LOG_MAINTAINER_PASSWORD"),
		PolarisPassword:    getenv("POLARIS_DB_PASSWORD"),
		PolarisRole:        *role,
		PolarisDatabase:    *database,
		RetentionMonths:    *retention,
	}, getenv("ACCESS_RULES_VERIFIER_PASSWORD")))
}

// setup sets up query_history, then access_rules. A missing access-rule
// password is refused before either is touched, so a misconfigured Job
// fails without half an upgrade.
func setup(ctx context.Context, cfg querylog.SetupConfig, accessRulesPassword string) error {
	if accessRulesPassword == "" {
		return errors.New("ACCESS_RULES_VERIFIER_PASSWORD is empty")
	}
	admin, err := pgx.ParseConfig("")
	if err != nil {
		return fmt.Errorf("connection settings: %w", err)
	}
	res, err := querylog.Setup(ctx, admin, cfg, time.Now())
	if err != nil {
		return err
	}
	logPartitions("setup", res)
	return rulestore.Setup(ctx, admin, accessRulesPassword)
}

func maintainCommand(ctx context.Context, args []string, _ func(string) string, stderr io.Writer) int {
	fs := newFlagSet("maintain", "Creates the coming months' partitions of query_log.records and drops the\nexpired ones, as query_log_maintainer.", stderr)
	retention := retentionFlag(fs)
	if code, done := parse(fs, args); done {
		return code
	}
	return finish("maintain", maintain(ctx, *retention))
}

func maintain(ctx context.Context, retentionMonths int) error {
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return fmt.Errorf("connection settings: %w", err)
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("connect as %s to %s: %w", cfg.User, cfg.Database, err)
	}
	defer func() { _ = c.Close(context.WithoutCancel(ctx)) }()
	res, err := querylog.Maintain(ctx, c, retentionMonths, time.Now())
	if err != nil {
		return err
	}
	logPartitions("maintain", res)
	return nil
}

func serveCommand(ctx context.Context, args []string, _ func(string) string, stderr io.Writer) int {
	fs := newFlagSet("serve", "Receives OTLP/HTTP logs from the Collector on POST /v1/logs and stores each\nrecord in query_log.records, as query_log_writer.", stderr)
	listen := fs.String("listen", ":4318", "address to listen on")
	if code, done := parse(fs, args); done {
		return code
	}
	return finish("serve", serve(ctx, *listen))
}

// serve runs the receiver until ctx is done. The pool connects lazily, so
// the receiver starts, and its health check answers, while Postgres is
// down; requests then get 503 until it is back.
func serve(ctx context.Context, listen string) error {
	pool, ln, err := poolAndListener(ctx, listen)
	if err != nil {
		return err
	}
	defer pool.Close()
	return serveUntilDone(ctx, ln, querylog.NewHandler(querylog.NewStore(pool), slog.Default()))
}

// readConfig is read's token verification settings, from the environment.
type readConfig struct {
	issuer   string
	audience string
	jwksURI  string
	// caFile is optional: a PEM bundle added to the system roots for the
	// jwks_uri fetch, for an issuer behind a private CA or a TLS-intercepting
	// proxy.
	caFile string
}

// readConfigFrom reads read's settings. A missing one, or a jwks_uri that
// is not https, is a usage error: the reader must never start unable to
// verify a token.
func readConfigFrom(getenv func(string) string) (readConfig, error) {
	c := readConfig{
		issuer:   getenv("QUERY_LOG_ISSUER"),
		audience: getenv("QUERY_LOG_AUDIENCE"),
		jwksURI:  getenv("QUERY_LOG_JWKS_URI"),
		caFile:   getenv("QUERY_LOG_JWKS_CA_FILE"),
	}
	var missing []string
	for _, v := range []struct{ name, value string }{
		{"QUERY_LOG_ISSUER", c.issuer}, {"QUERY_LOG_AUDIENCE", c.audience}, {"QUERY_LOG_JWKS_URI", c.jwksURI},
	} {
		if v.value == "" {
			missing = append(missing, v.name)
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("missing required environment: %s", strings.Join(missing, ", "))
	}
	return c, jwks.ValidateURI(c.jwksURI)
}

func readCommand(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	fs := newFlagSet("read", "Serves GET "+querylog.QueriesPath+", the query history, to the browser through\n"+
		"the gateway, as query_log_reader. It verifies the forwarded Bearer token against\n"+
		"the issuer's key set. Reads QUERY_LOG_ISSUER, QUERY_LOG_AUDIENCE, QUERY_LOG_JWKS_URI\n"+
		"and, optionally, QUERY_LOG_JWKS_CA_FILE.", stderr)
	listen := fs.String("listen", ":8080", "address to listen on")
	if code, done := parse(fs, args); done {
		return code
	}
	cfg, err := readConfigFrom(getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		fs.Usage()
		return exitUsage
	}
	return finish("read", read(ctx, *listen, cfg))
}

// read runs the read API until ctx is done. Like serve, it starts while
// Postgres or the issuer is down: the key set is fetched in the background,
// and requests get 503 until both are reachable.
func read(ctx context.Context, listen string, cfg readConfig) error {
	keys, err := liveKeys(cfg)
	if err != nil {
		return err
	}
	verifier, err := querylog.NewTokenVerifier(keys, cfg.issuer, cfg.audience, nil)
	if err != nil {
		return err
	}
	pool, ln, err := poolAndListener(ctx, listen)
	if err != nil {
		return err
	}
	defer pool.Close()
	keys.Start(ctx)
	return serveUntilDone(ctx, ln, querylog.NewReadHandler(verifier, querylog.NewReader(pool), slog.Default(), time.Now))
}

// liveKeys is the issuer's key set, fetched from the jwks_uri and cached
// the way the gateway's own verifier does.
func liveKeys(cfg readConfig) (*jwks.Source, error) {
	if cfg.caFile == "" {
		client, err := jwks.NewHTTPClient(nil)
		if err != nil {
			return nil, err
		}
		return jwks.NewLive(cfg.jwksURI, client, nil)
	}
	caPEM, err := os.ReadFile(cfg.caFile)
	if err != nil {
		return nil, fmt.Errorf("jwks CA bundle: %w", err)
	}
	client, err := jwks.NewPrivateCAHTTPClient(caPEM)
	if err != nil {
		return nil, err
	}
	return jwks.NewLive(cfg.jwksURI, client, nil)
}

// poolAndListener opens a lazily connecting pool from libpq's environment
// and the listener.
func poolAndListener(ctx context.Context, listen string) (*pgxpool.Pool, net.Listener, error) {
	cfg, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, nil, fmt.Errorf("connection settings: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("connection pool: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listen)
	if err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("listen: %w", err)
	}
	slog.Info("query-log: serving", "address", ln.Addr().String(), "user", cfg.ConnConfig.User, "database", cfg.ConnConfig.Database)
	return pool, ln, nil
}

func serveUntilDone(ctx context.Context, ln net.Listener, h http.Handler) error {
	err := querylog.Serve(ctx, ln, h, shutdownGrace)
	slog.Info("query-log: stopped")
	return err
}

func newFlagSet(name, about string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(stderr, "usage: query-log %s [flags]\n\n%s\n\nflags:\n", name, about)
		fs.PrintDefaults()
	}
	return fs
}

func retentionFlag(fs *flag.FlagSet) *int {
	return fs.Int("retention-months", querylog.DefaultRetentionMonths,
		fmt.Sprintf("whole months a row is kept, %d to %d", querylog.MinRetentionMonths, querylog.MaxRetentionMonths))
}

// parse parses a subcommand's flags. done is true when the command must not
// run: -h asked for help (exit 0) or the arguments are wrong (exit 2).
func parse(fs *flag.FlagSet, args []string) (code int, done bool) {
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK, true
	case err != nil:
		return exitUsage, true
	case fs.NArg() > 0:
		_, _ = fmt.Fprintf(fs.Output(), "unexpected arguments: %q\n", fs.Args())
		fs.Usage()
		return exitUsage, true
	}
	return exitOK, false
}

// finish logs a subcommand's error and turns it into an exit code. Setup's
// and Maintain's errors never quote a password, and serve and read never
// return a database error, which could quote a stored value.
func finish(name string, err error) int {
	if err != nil {
		slog.Error("query-log: "+name+" failed", "error", err.Error())
		return exitFailed
	}
	return exitOK
}

func logPartitions(name string, res querylog.Result) {
	slog.Info("query-log: "+name+" done", "partitions_created", res.Created, "partitions_dropped", res.Dropped)
}
