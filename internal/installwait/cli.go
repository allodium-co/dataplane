package installwait

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
)

const (
	Command = "await-install"

	DefaultTimeout  = 25 * time.Minute
	DefaultInterval = 5 * time.Second
	DefaultSettle   = 2 * time.Minute

	defaultNamespace = "allodium-updater"
)

type cliFlags struct {
	namespace string
	timeout   time.Duration
	interval  time.Duration
	settle    time.Duration
	apiServer string
	caFile    string
	tokenFile string
}

var flagEnvironment = []struct{ flag, variable string }{
	{"namespace", "VERIFIER_NAMESPACE"},
	{"timeout", "AWAIT_TIMEOUT"},
	{"interval", "AWAIT_INTERVAL"},
	{"settle", "AWAIT_SETTLE"},
	{"k8s-api-server", "VERIFIER_K8S_API_SERVER"},
	{"k8s-ca-file", "VERIFIER_K8S_CA_FILE"},
	{"k8s-token-file", "VERIFIER_K8S_TOKEN_FILE"},
}

func RunCLI(ctx context.Context, args []string, getenv func(string) string) int {
	return RunCLIWithIO(ctx, args, getenv, os.Stdout, os.Stderr)
}

func RunCLIWithIO(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	flags, err := parseFlags(args, getenv, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintf(stderr, "release-verifier %s: %v\n", Command, err)
		}
		return 2
	}
	if err := runWait(ctx, flags, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier %s: %v\n", Command, err)
		return 1
	}
	return 0
}

func parseFlags(args []string, getenv func(string) string, stderr io.Writer) (cliFlags, error) {
	var f cliFlags
	fs := flag.NewFlagSet(Command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.namespace, "namespace", defaultNamespace, "updater namespace holding the PlatformState object")
	fs.DurationVar(&f.timeout, "timeout", DefaultTimeout, "longest wait for the install to have a verdict")
	fs.DurationVar(&f.interval, "interval", DefaultInterval, "time between reads of the PlatformState object")
	fs.DurationVar(&f.settle, "settle", DefaultSettle, "how long the same Blocked or Failed phase and reason must hold before it counts as the verdict")
	fs.StringVar(&f.apiServer, "k8s-api-server", "", "Kubernetes API server URL (default: the cluster this runs in)")
	fs.StringVar(&f.caFile, "k8s-ca-file", "", "Kubernetes API CA certificate path, used with --k8s-api-server")
	fs.StringVar(&f.tokenFile, "k8s-token-file", "", "Kubernetes API bearer token path, used with --k8s-api-server")
	if err := applyEnvironment(fs, getenv); err != nil {
		return cliFlags{}, err
	}
	if err := fs.Parse(args); err != nil {
		return cliFlags{}, err
	}
	if fs.NArg() > 0 {
		return cliFlags{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return f, f.validate()
}

func applyEnvironment(fs *flag.FlagSet, getenv func(string) string) error {
	for _, entry := range flagEnvironment {
		value := strings.TrimSpace(getenv(entry.variable))
		if value == "" {
			continue
		}
		if err := fs.Set(entry.flag, value); err != nil {
			return fmt.Errorf("invalid %s %q: %w", entry.variable, value, err)
		}
	}
	return nil
}

func (f cliFlags) validate() error {
	if strings.TrimSpace(f.namespace) == "" {
		return errors.New("updater namespace is required")
	}
	for _, duration := range []struct {
		name  string
		value time.Duration
	}{{"timeout", f.timeout}, {"interval", f.interval}, {"settle", f.settle}} {
		if duration.value <= 0 {
			return fmt.Errorf("%s %s must be positive", duration.name, duration.value)
		}
	}
	return nil
}

func runWait(ctx context.Context, flags cliFlags, stdout io.Writer) error {
	client, err := flags.client()
	if err != nil {
		return err
	}
	report := func(line string) { _, _ = fmt.Fprintln(stdout, line) }
	verdict, err := Waiter{
		State:    releaseapplier.NewK8sStateStore(client, strings.TrimSpace(flags.namespace)),
		Now:      time.Now,
		Sleep:    sleep,
		Report:   report,
		Timeout:  flags.timeout,
		Interval: flags.interval,
		Settle:   flags.settle,
	}.Wait(ctx)
	if err != nil {
		return err
	}
	report(verdict)
	return nil
}

func (f cliFlags) client() (*k8sclient.Client, error) {
	if f.apiServer != "" {
		return k8sclient.NewFromFiles(f.apiServer, f.tokenFile, f.caFile)
	}
	return k8sclient.New()
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
