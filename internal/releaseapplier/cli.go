package releaseapplier

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	defaultNamespace   = "allodium-updater"
	defaultMetricsAddr = ":9090"
)

type cliFlags struct {
	common                releaseverifier.CommonFlags
	namespace             string
	updatePolicy          string
	releaseVersion        string
	installConfigName     string
	allowListName         string
	interval              time.Duration
	releaseMaxAge         time.Duration
	watchPeriod           time.Duration
	allowUnenforcedSigsum bool
	resetFloorForRoot     string
	holder                string
	cosignPublicKeysFile  string
	metricsAddr           string
	once                  bool
	automaticRollback     bool
}

var flagEnvironment = []struct{ flag, variable string }{
	{"min-sequence", "VERIFIER_MIN_SEQUENCE"},
	{"namespace", "VERIFIER_NAMESPACE"},
	{"update-policy", "VERIFIER_UPDATE_POLICY"},
	{"release-version", "VERIFIER_RELEASE_VERSION"},
	{"install-config-name", "VERIFIER_INSTALL_CONFIG_NAME"},
	{"allowlist-name", "VERIFIER_ALLOWLIST_NAME"},
	{"cosign-public-keys-file", "VERIFIER_COSIGN_PUBLIC_KEYS_FILE"},
	{"interval", "APPLIER_INTERVAL"},
	{"release-max-age", "APPLIER_RELEASE_MAX_AGE"},
	{"watch-period", "APPLIER_WATCH_PERIOD"},
	{"allow-unenforced-sigsum", "APPLIER_ALLOW_UNENFORCED_SIGSUM"},
	{"automatic-rollback", "APPLIER_AUTOMATIC_ROLLBACK"},
	{"reset-floor-for-root", ResetFloorVariable},
	{"holder", "APPLIER_POD_NAME"},
	{"metrics-addr", "APPLIER_METRICS_ADDR"},
}

func RunCLI(ctx context.Context, args []string, getenv func(string) string) int {
	return RunCLIWithIO(ctx, args, getenv, os.Stdout, os.Stderr)
}

func RunCLIWithIO(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	flags, err := parseFlags(args, getenv, stderr)
	if err != nil {
		return 2
	}
	if err := runApply(ctx, flags, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier apply: %v\n", err)
		return 1
	}
	return 0
}

func parseFlags(args []string, getenv func(string) string, stderr io.Writer) (cliFlags, error) {
	var f cliFlags
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f.common.Bind(fs, getenv)
	fs.StringVar(&f.namespace, "namespace", defaultNamespace, "updater namespace holding PlatformState, Release and ReleaseApproval objects")
	fs.StringVar(&f.updatePolicy, "update-policy", string(releaseverifier.UpdatePolicyManual), "release update policy (manual|approve|patch-auto|auto)")
	fs.StringVar(&f.releaseVersion, "release-version", "", "release version to apply under the manual update policy, and to install first under every policy")
	fs.StringVar(&f.installConfigName, "install-config-name", installconfig.ConfigMapName, "ConfigMap name in the updater namespace holding install facts")
	fs.StringVar(&f.allowListName, "allowlist-name", releaseverifier.AllowListObjectName, "ImageAllowList name in the updater namespace")
	fs.DurationVar(&f.interval, "interval", DefaultInterval, "time between reconciles")
	fs.DurationVar(&f.releaseMaxAge, "release-max-age", DefaultReleaseMaxAge, "oldest accepted verification of a Release object")
	fs.DurationVar(&f.watchPeriod, "watch-period", DefaultWatchPeriod, "how long a release must stay healthy after its last step before it is recorded as applied")
	fs.BoolVar(&f.allowUnenforcedSigsum, "allow-unenforced-sigsum", false, "accept a root that does not require sigsum log proofs (development and staging roots only)")
	fs.BoolVar(&f.automaticRollback, "automatic-rollback", true, "put the release before a failed update back when the cluster proves which one that was")
	fs.StringVar(&f.resetFloorForRoot, "reset-floor-for-root", "", "sha256 fingerprint of a newly pinned root that may start at a lower sequence than other roots reached, never at a lower version than the applied release; has no effect once a release was applied under it")
	fs.StringVar(&f.cosignPublicKeysFile, "cosign-public-keys-file", "", "path to PEM file of cosign public keys; when set, every release needs a cosigned ReleaseApproval")
	fs.StringVar(&f.holder, "holder", "", "identity recorded in the PlatformState lock (default: the host name)")
	fs.StringVar(&f.metricsAddr, "metrics-addr", defaultMetricsAddr, "HTTP listen address for /metrics, /healthz and /readyz")
	fs.BoolVar(&f.once, "once", false, "run a single reconcile, print the PlatformState and exit")
	if err := applyEnvironment(fs, getenv); err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier apply: %v\n", err)
		return cliFlags{}, err
	}
	if err := fs.Parse(args); err != nil {
		return cliFlags{}, err
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "release-verifier apply: unexpected argument %q\n", fs.Arg(0))
		return cliFlags{}, errors.New("unexpected argument")
	}
	return f, nil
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

func runApply(ctx context.Context, flags cliFlags, stdout io.Writer) error {
	applier, err := buildApplier(flags)
	if err != nil {
		return err
	}
	if flags.once {
		return runOnce(ctx, applier, stdout)
	}
	if flags.metricsAddr != "" {
		stop, err := releaseverifier.StartHealthServer(ctx, flags.metricsAddr, applier.Ready, applier.MetricsHandler())
		if err != nil {
			return err
		}
		defer stop()
	}
	if err := applier.Run(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func runOnce(ctx context.Context, applier *Applier, stdout io.Writer) error {
	defer applier.ReleaseLock(context.WithoutCancel(ctx))
	state, err := applier.Tick(ctx)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(state)
}

func buildApplier(flags cliFlags) (*Applier, error) {
	namespace := strings.TrimSpace(flags.namespace)
	if namespace == "" {
		return nil, errors.New("updater namespace is required")
	}
	if flags.watchPeriod <= 0 {
		return nil, fmt.Errorf("watch period %s must be positive", flags.watchPeriod)
	}
	holder, err := resolveHolder(flags.holder, os.Hostname)
	if err != nil {
		return nil, err
	}
	cosignKeys, err := releaseverifier.LoadCosignPublicKeys(flags.cosignPublicKeysFile)
	if err != nil {
		return nil, err
	}
	inputs, err := flags.common.Open(namespace)
	if err != nil {
		return nil, err
	}
	return NewApplier(Config{
		PinnedRoot:            inputs.PinnedRoot,
		MinSequence:           inputs.MinSequence,
		Channel:               inputs.Channel,
		Policy:                releaseverifier.UpdatePolicy(strings.TrimSpace(flags.updatePolicy)),
		ReleaseVersion:        flags.releaseVersion,
		Namespace:             namespace,
		InstallConfigName:     flags.installConfigName,
		Render:                inputs.Render,
		Holder:                holder,
		Interval:              flags.interval,
		ReleaseMaxAge:         flags.releaseMaxAge,
		WatchPeriod:           flags.watchPeriod,
		AllowUnenforcedSigsum: flags.allowUnenforcedSigsum,
		ResetFloorForRoot:     flags.resetFloorForRoot,
		CosignPublicKeys:      cosignKeys,

		DisableAutomaticRollback: !flags.automaticRollback,
	}, newK8sDependencies(inputs, namespace, holder, flags))
}

func newK8sDependencies(inputs releaseverifier.CommonInputs, namespace, holder string, flags cliFlags) Dependencies {
	return Dependencies{
		Repo:        inputs.Repo,
		Charts:      inputs.Charts,
		State:       NewK8sStateStore(inputs.Client, namespace),
		Facts:       installconfig.NewK8sReader(inputs.Client, namespace, strings.TrimSpace(flags.installConfigName)),
		KubeVersion: releaseverifier.NewK8sKubeVersionReader(inputs.Client),
		Releases:    releaseverifier.NewK8sReleaseStore(inputs.Client, namespace),
		Approvals:   releaseverifier.NewK8sReleaseApprovalStore(inputs.Client, namespace),
		AllowList:   releaseverifier.NewK8sAllowListStore(inputs.Client, namespace, strings.TrimSpace(flags.allowListName)),
		Cluster:     NewK8sCluster(inputs.Client),
		Events:      releaseverifier.NewK8sEventRecorderFor(inputs.Client, namespace, holder, PlatformStateKind, EventSource, nil),
	}
}

func resolveHolder(configured string, hostname func() (string, error)) (string, error) {
	if holder := strings.TrimSpace(configured); holder != "" {
		return holder, nil
	}
	host, err := hostname()
	if err != nil {
		return "", fmt.Errorf("resolve lock holder: %w", err)
	}
	return cmp.Or(strings.TrimSpace(host), "release-applier"), nil
}
