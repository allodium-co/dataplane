// Command query-log is the data plane's query-log service: it stores every
// finished Trino query, which the OpenTelemetry Collector exports as an
// OTLP log record, in the query_history database of the data plane's own
// Postgres. It is its own binary and image and shares no package with the
// agent, so query text never passes through the process that talks to the
// control plane.
//
// Each subcommand runs as a different Postgres role, read like every other
// connection setting from libpq's environment (PGHOST, PGPORT, PGUSER,
// PGPASSWORD, PGDATABASE, PGSSLMODE):
//
//	setup     the bootstrap superuser, from a Helm-hook Job in the storage namespace
//	maintain  query_log_maintainer, from the retention CronJob
//	serve     query_log_writer, the Deployment the Collector exports to
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/allodium-co/dataplane/internal/querylog"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

// shutdownGrace is how long serve keeps answering requests in flight after
// SIGTERM. It outlasts one batch's insert timeout and fits inside the
// pod's default 30-second termination grace period.
const shutdownGrace = 25 * time.Second

const usageText = `usage: query-log <command> [flags]

commands:
  setup     create or converge the query_history store and its roles, as the Postgres admin
  maintain  create the coming months' partitions and drop expired ones, as query_log_maintainer
  serve     receive OTLP/HTTP logs from the Collector and store them, as query_log_writer

Connection settings come from libpq's environment: PGHOST, PGPORT, PGUSER,
PGPASSWORD, PGDATABASE, PGSSLMODE. Run 'query-log <command> -h' for a
command's flags.
`

// commandFunc runs one subcommand with its arguments and returns the exit
// code.
type commandFunc func(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int

var commands = map[string]commandFunc{
	"setup":    setupCommand,
	"maintain": maintainCommand,
	"serve":    serveCommand,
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

func setupCommand(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	fs := newFlagSet("setup", "Creates or converges the query_history store, its roles and Polaris's role,\nas the Postgres admin. Reads QUERY_LOG_WRITER_PASSWORD, QUERY_LOG_READER_PASSWORD,\nQUERY_LOG_MAINTAINER_PASSWORD and POLARIS_DB_PASSWORD.", stderr)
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
	}))
}

func setup(ctx context.Context, cfg querylog.SetupConfig) error {
	admin, err := pgx.ParseConfig("")
	if err != nil {
		return fmt.Errorf("connection settings: %w", err)
	}
	res, err := querylog.Setup(ctx, admin, cfg, time.Now())
	if err != nil {
		return err
	}
	logPartitions("setup", res)
	return nil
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
	cfg, err := pgxpool.ParseConfig("")
	if err != nil {
		return fmt.Errorf("connection settings: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("connection pool: %w", err)
	}
	defer pool.Close()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	slog.Info("query-log: serving", "address", ln.Addr().String(), "user", cfg.ConnConfig.User, "database", cfg.ConnConfig.Database)
	err = querylog.Serve(ctx, ln, querylog.NewHandler(querylog.NewStore(pool), slog.Default()), shutdownGrace)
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
// and Maintain's errors never quote a password, and serve never returns an
// insert's error, which could quote a stored value.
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
