package releaseverifier

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"go.yaml.in/yaml/v3"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	defaultNamespace   = "allodium-updater"
	defaultMetricsAddr = ":9090"
	httpHeaderTimeout  = 10 * time.Second
	httpShutdownPeriod = 5 * time.Second
)

func RunCLI(ctx context.Context, args []string, getenv func(string) string) int {
	return RunCLIWithIO(ctx, args, getenv, os.Stdout, os.Stderr)
}

func RunCLIWithIO(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if getenv == nil {
		getenv = os.Getenv
	}
	if len(args) == 0 {
		printCLIUsage(stderr)
		return 2
	}
	subcommands := map[string]func(context.Context, []string, func(string) string, io.Writer, io.Writer) int{
		"run":     runDaemonCommand,
		"status":  runStatusCommand,
		"verify":  runVerifyCommand,
		"render":  runRenderCommand,
		"diff":    runDiffCommand,
		"approve": runApproveCommand,
	}
	fn, ok := subcommands[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "release-verifier: unknown command %q\n", args[0])
		printCLIUsage(stderr)
		return 2
	}
	return fn(ctx, args[1:], getenv, stdout, stderr)
}

func printCLIUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: release-verifier <run|apply|status|verify|render|diff|approve> [flags]")
}

type feedFlags struct {
	feedURL     string
	feedDir     string
	pinnedRoot  string
	minSequence int64
	channel     string
}

func (f *feedFlags) bind(fs *flag.FlagSet, getenv func(string) string) {
	fs.StringVar(&f.feedURL, "feed-url", getenv("VERIFIER_FEED_URL"), "release feed HTTP(S) base URL")
	fs.StringVar(&f.feedDir, "feed-dir", "", "local release feed directory")
	fs.StringVar(&f.pinnedRoot, "pinned-root", getenv("VERIFIER_PINNED_ROOT"), "path to pinned TUF root.json")
	fs.Int64Var(&f.minSequence, "min-sequence", envInt64(getenv, "VERIFIER_MIN_SEQUENCE", 1), "minimum acceptable release sequence")
	fs.StringVar(&f.channel, "channel", envOr(getenv, "VERIFIER_CHANNEL", string(release.ChannelStable)), "release channel")
}

type chartFlags struct {
	chartBaseURL string
	chartDir     string
	chartPrefix  string
}

func (f *chartFlags) bind(fs *flag.FlagSet, getenv func(string) string) {
	fs.StringVar(&f.chartBaseURL, "chart-base-url", getenv("VERIFIER_CHART_BASE_URL"), "chart archive HTTP(S) base URL")
	fs.StringVar(&f.chartDir, "chart-dir", "", "local directory containing chart .tgz archives")
	fs.StringVar(&f.chartPrefix, "chart-prefix", envOr(getenv, "VERIFIER_CHART_PREFIX", defaultChartPrefix), "chart archive path prefix in repository")
}

type renderFlags struct {
	valuesFile        string
	installConfigFile string
	imageRegistry     string
	namespaceMap      string
	kubeVersion       string
}

func (f *renderFlags) bind(fs *flag.FlagSet, getenv func(string) string) {
	fs.StringVar(&f.valuesFile, "values-file", "", "path to YAML values file")
	fs.StringVar(&f.installConfigFile, "install-config-file", "", "path to install.json file")
	fs.StringVar(&f.imageRegistry, "image-registry", getenv("VERIFIER_IMAGE_REGISTRY"), "first-party image registry override")
	fs.StringVar(&f.namespaceMap, "namespace-map", getenv("VERIFIER_NAMESPACE_MAP"), "comma-separated src=dst namespace mappings")
	fs.StringVar(&f.kubeVersion, "kube-version", "", "static Kubernetes version for chart rendering")
}

type k8sFlags struct {
	apiServer  string
	caFile     string
	tokenFile  string
	kubeconfig string
	context    string
}

func (f *k8sFlags) bind(fs *flag.FlagSet, getenv func(string) string) {
	fs.StringVar(&f.apiServer, "k8s-api-server", getenv("VERIFIER_K8S_API_SERVER"), "Kubernetes API server URL")
	fs.StringVar(&f.caFile, "k8s-ca-file", getenv("VERIFIER_K8S_CA_FILE"), "Kubernetes API CA certificate path")
	fs.StringVar(&f.tokenFile, "k8s-token-file", getenv("VERIFIER_K8S_TOKEN_FILE"), "Kubernetes API bearer token path")
	fs.StringVar(&f.kubeconfig, "kubeconfig", getenv("KUBECONFIG"), "path to kubeconfig file")
	fs.StringVar(&f.context, "context", "", "kubeconfig context name")
}

type CommonFlags struct {
	feed   feedFlags
	chart  chartFlags
	render renderFlags
	k8s    k8sFlags
}

type CommonInputs struct {
	Repo        releasetrust.Repository
	PinnedRoot  []byte
	MinSequence int64
	Channel     release.Channel
	Render      RenderOptions
	Charts      ChartSource
	Client      *k8sclient.Client
}

func (f *CommonFlags) Bind(fs *flag.FlagSet, getenv func(string) string) {
	f.feed.bind(fs, getenv)
	f.chart.bind(fs, getenv)
	f.render.bind(fs, getenv)
	f.k8s.bind(fs, getenv)
}

func (f *CommonFlags) Open(updaterNamespace string) (CommonInputs, error) {
	repo, cfg, err := loadFeedConfig(f.feed)
	if err != nil {
		return CommonInputs{}, err
	}
	renderOpts, err := buildDaemonRenderOptions(f.render, updaterNamespace)
	if err != nil {
		return CommonInputs{}, err
	}
	charts, err := openChartSource(f.chart, repo)
	if err != nil {
		return CommonInputs{}, err
	}
	client, err := buildK8sClient(f.k8s)
	if err != nil {
		return CommonInputs{}, err
	}
	return CommonInputs{
		Repo:        repo,
		PinnedRoot:  cfg.PinnedRoot,
		MinSequence: cfg.MinSequence,
		Channel:     cfg.Channel,
		Render:      renderOpts,
		Charts:      charts,
		Client:      client,
	}, nil
}

type gateFlags struct {
	releaseVersion       string
	ring                 string
	securitySoak         string
	featureSoak          string
	approvalSoak         string
	cosignPublicKeysFile string
}

func (f *gateFlags) bind(fs *flag.FlagSet, getenv func(string) string) {
	fs.StringVar(&f.releaseVersion, "release-version", getenv("VERIFIER_RELEASE_VERSION"), "target release version for manual update policy")
	fs.StringVar(&f.ring, "ring", envOr(getenv, "VERIFIER_RING", string(DefaultRing)), "rollout ring (early|standard|late)")
	fs.StringVar(&f.securitySoak, "security-soak", envOr(getenv, "VERIFIER_SECURITY_SOAK", "72h"), "soak duration for security releases")
	fs.StringVar(&f.featureSoak, "feature-soak", envOr(getenv, "VERIFIER_FEATURE_SOAK", "168h"), "soak duration for feature releases")
	fs.StringVar(&f.approvalSoak, "approval-soak", envOr(getenv, "VERIFIER_APPROVAL_SOAK", "72h"), "soak duration for approved releases")
	fs.StringVar(&f.cosignPublicKeysFile, "cosign-public-keys-file", getenv("VERIFIER_COSIGN_PUBLIC_KEYS_FILE"), "path to PEM file of cosign public keys")
}

type parsedGateFlags struct {
	releaseVersion   string
	ring             release.Ring
	securitySoak     *time.Duration
	featureSoak      *time.Duration
	approvalSoak     *time.Duration
	cosignPublicKeys []string
}

type daemonFlags struct {
	feed                feedFlags
	chart               chartFlags
	render              renderFlags
	k8s                 k8sFlags
	gate                gateFlags
	namespace           string
	runningVersion      string
	updatePolicy        string
	platformNamespaces  string
	allowListName       string
	installConfigName   string
	extraAllowedDigests string
	pollInterval        time.Duration
	metricsAddr         string
	podName             string
	once                bool
}

func parseDaemonFlags(args []string, getenv func(string) string, stderr io.Writer) (daemonFlags, error) {
	var f daemonFlags
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f.feed.bind(fs, getenv)
	f.chart.bind(fs, getenv)
	f.render.bind(fs, getenv)
	f.k8s.bind(fs, getenv)
	f.gate.bind(fs, getenv)
	fs.StringVar(&f.namespace, "namespace", envOr(getenv, "VERIFIER_NAMESPACE", defaultNamespace), "namespace for Release CRs and Events")
	fs.StringVar(&f.runningVersion, "running-version", getenv("VERIFIER_RUNNING_VERSION"), "currently installed platform release version")
	fs.StringVar(&f.updatePolicy, "update-policy", envOr(getenv, "VERIFIER_UPDATE_POLICY", string(UpdatePolicyManual)), "release update policy (manual|approve|security-auto|auto)")
	fs.StringVar(&f.platformNamespaces, "platform-namespaces", getenv("VERIFIER_PLATFORM_NAMESPACES"), "comma-separated platform namespaces for pod drift scanning")
	fs.StringVar(&f.allowListName, "allowlist-name", getenv("VERIFIER_ALLOWLIST_NAME"), "ImageAllowList resource name in verifier namespace holding the image digest allow-list")
	fs.StringVar(&f.installConfigName, "install-config-name", envOr(getenv, "VERIFIER_INSTALL_CONFIG_NAME", installconfig.ConfigMapName), "ConfigMap name in verifier namespace holding install facts")
	fs.StringVar(&f.extraAllowedDigests, "extra-allowed-digests", getenv("VERIFIER_EXTRA_ALLOWED_DIGESTS"), "comma-separated extra allowed sha256 image digests")
	fs.DurationVar(&f.pollInterval, "poll-interval", envDuration(getenv, "VERIFIER_POLL_INTERVAL", defaultPollInterval), "feed poll interval")
	fs.StringVar(&f.metricsAddr, "metrics-addr", envOr(getenv, "VERIFIER_METRICS_ADDR", defaultMetricsAddr), "HTTP listen address for /metrics, /healthz, /readyz")
	fs.StringVar(&f.podName, "pod-name", getenv("VERIFIER_POD_NAME"), "pod name for Kubernetes Event source.host")
	fs.BoolVar(&f.once, "once", false, "run a single poll cycle and exit")
	if err := fs.Parse(args); err != nil {
		return daemonFlags{}, err
	}
	return f, nil
}

func runDaemonCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	f, err := parseDaemonFlags(args, getenv, stderr)
	if err != nil {
		return 2
	}
	verifier, err := buildDaemonVerifier(f)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier run: %v\n", err)
		return 1
	}
	srv, err := startMetricsServer(ctx, f.metricsAddr, verifier.Metrics(), verifier.Ready)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier run: %v\n", err)
		return 1
	}
	defer shutdownHTTPServer(srv)
	return executeDaemon(ctx, verifier, f.once, stdout, stderr)
}

func executeDaemon(ctx context.Context, v *Verifier, once bool, stdout, stderr io.Writer) int {
	if once {
		rel, err := v.PollOnce(ctx)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "release-verifier run: %v\n", err)
			return 1
		}
		if err := writeJSON(stdout, rel); err != nil {
			_, _ = fmt.Fprintf(stderr, "release-verifier run: %v\n", err)
			return 1
		}
		return 0
	}
	if err := v.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(stderr, "release-verifier run: %v\n", err)
		return 1
	}
	return 0
}

func buildDaemonVerifier(f daemonFlags) (*Verifier, error) {
	platformNS := parseCommaList(f.platformNamespaces)
	policy, extraDigests, gateCfg, err := parseDaemonSettings(f)
	if err != nil {
		return nil, err
	}
	repo, cfg, charts, err := loadDaemonInputs(f, platformNS)
	if err != nil {
		return nil, err
	}
	k8sClient, err := buildK8sClient(f.k8s)
	if err != nil {
		return nil, err
	}
	wireDaemonConfig(&cfg, k8sClient, f, policy, platformNS, extraDigests, gateCfg)
	if err := wireDaemonInstallConfig(&cfg, k8sClient, f.namespace, f.installConfigName); err != nil {
		return nil, err
	}
	store := NewK8sReleaseStore(k8sClient, f.namespace)
	cluster := NewK8sClusterReader(k8sClient)
	events := NewK8sEventRecorder(k8sClient, f.namespace, f.podName, nil)
	return NewVerifier(cfg, repo, charts, store, cluster, events, NewMetrics())
}

func parseDaemonSettings(f daemonFlags) (UpdatePolicy, []string, parsedGateFlags, error) {
	policy, extraDigests, err := parseDaemonPolicyFlags(f.updatePolicy, f.extraAllowedDigests)
	if err != nil {
		return "", nil, parsedGateFlags{}, err
	}
	gateCfg, err := parseDaemonGateFlags(f.gate)
	if err != nil {
		return "", nil, parsedGateFlags{}, err
	}
	return policy, extraDigests, gateCfg, nil
}

func loadDaemonInputs(f daemonFlags, platformNS []string) (releasetrust.Repository, Config, ChartSource, error) {
	repo, cfg, err := loadDaemonFeedOrOffline(f, platformNS)
	if err != nil {
		return nil, Config{}, nil, err
	}
	renderOpts, err := buildDaemonRenderOptions(f.render, f.namespace)
	if err != nil {
		return nil, Config{}, nil, err
	}
	cfg.Render = renderOpts
	charts, err := openOptionalChartSource(f.chart, repo)
	if err != nil {
		return nil, Config{}, nil, err
	}
	return repo, cfg, charts, nil
}

func wireDaemonConfig(
	cfg *Config,
	k8sClient *k8sclient.Client,
	f daemonFlags,
	policy UpdatePolicy,
	platformNS, extraDigests []string,
	gateCfg parsedGateFlags,
) {
	cfg.RunningVersion = f.runningVersion
	cfg.PollInterval = f.pollInterval
	cfg.ReleaseVersion = gateCfg.releaseVersion
	cfg.Ring = gateCfg.ring
	cfg.SecuritySoak = gateCfg.securitySoak
	cfg.FeatureSoak = gateCfg.featureSoak
	cfg.ApprovalSoak = gateCfg.approvalSoak
	cfg.CosignPublicKeys = gateCfg.cosignPublicKeys
	cfg.Approvals = NewK8sReleaseApprovalStore(k8sClient, f.namespace)
	cfg.ServerClock = NewK8sServerClock(k8sClient, f.namespace)
	wireDaemonAllowList(cfg, k8sClient, f.namespace, f.allowListName, policy, platformNS, extraDigests)
}

func parseDaemonGateFlags(f gateFlags) (parsedGateFlags, error) {
	ring, err := release.ParseRing(strings.TrimSpace(f.ring))
	if err != nil {
		return parsedGateFlags{}, err
	}
	secSoak, featSoak, appSoak, err := parseDaemonSoakDurations(f)
	if err != nil {
		return parsedGateFlags{}, err
	}
	keys, err := loadOptionalCosignKeysFile(f.cosignPublicKeysFile)
	if err != nil {
		return parsedGateFlags{}, err
	}
	return parsedGateFlags{
		releaseVersion:   strings.TrimSpace(f.releaseVersion),
		ring:             ring,
		securitySoak:     secSoak,
		featureSoak:      featSoak,
		approvalSoak:     appSoak,
		cosignPublicKeys: keys,
	}, nil
}

func parseDaemonSoakDurations(f gateFlags) (*time.Duration, *time.Duration, *time.Duration, error) {
	sec, err := parseSoakDuration("security-soak", f.securitySoak)
	if err != nil {
		return nil, nil, nil, err
	}
	feat, err := parseSoakDuration("feature-soak", f.featureSoak)
	if err != nil {
		return nil, nil, nil, err
	}
	app, err := parseSoakDuration("approval-soak", f.approvalSoak)
	if err != nil {
		return nil, nil, nil, err
	}
	return sec, feat, app, nil
}

func parseSoakDuration(name, raw string) (*time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid --%s %q: %w", name, raw, err)
	}
	if d < 0 {
		return nil, fmt.Errorf("--%s must be non-negative: %s", name, d)
	}
	return &d, nil
}

func loadOptionalCosignKeysFile(path string) ([]string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, fmt.Errorf("read cosign public keys file: %w", err)
	}
	return []string{string(raw)}, nil
}

func LoadCosignPublicKeys(path string) ([]crypto.PublicKey, error) {
	pems, err := loadOptionalCosignKeysFile(path)
	if err != nil {
		return nil, err
	}
	return ParseCosignPublicKeysPEM(pems)
}

func parseDaemonPolicyFlags(rawPolicy, rawExtra string) (UpdatePolicy, []string, error) {
	policy, err := ParseUpdatePolicy(rawPolicy)
	if err != nil {
		return "", nil, err
	}
	extraDigests, err := parseExtraAllowedDigests(rawExtra)
	if err != nil {
		return "", nil, err
	}
	return policy, extraDigests, nil
}

func loadDaemonFeedOrOffline(f daemonFlags, platformNS []string) (releasetrust.Repository, Config, error) {
	if f.feed.feedURL != "" || f.feed.feedDir != "" {
		return loadFeedConfig(f.feed)
	}
	if f.allowListName != "" && len(platformNS) > 0 {
		cfg, err := loadOfflineConfig(f.feed)
		return nil, cfg, err
	}
	return loadFeedConfig(f.feed)
}

func loadOfflineConfig(f feedFlags) (Config, error) {
	var pinnedRoot []byte
	if f.pinnedRoot != "" {
		raw, err := os.ReadFile(f.pinnedRoot)
		if err != nil {
			return Config{}, fmt.Errorf("read pinned root: %w", err)
		}
		pinnedRoot = raw
	}
	ch, err := release.ParseChannel(f.channel)
	if err != nil {
		return Config{}, err
	}
	return Config{
		PinnedRoot:  pinnedRoot,
		MinSequence: f.minSequence,
		Channel:     ch,
	}, nil
}

func openOptionalChartSource(f chartFlags, feedRepo releasetrust.Repository) (ChartSource, error) {
	if feedRepo == nil && f.chartDir == "" && f.chartBaseURL == "" {
		return nil, nil
	}
	return openChartSource(f, feedRepo)
}

func wireDaemonInstallConfig(cfg *Config, k8sClient *k8sclient.Client, namespace, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("install-config-name must not be empty")
	}
	cfg.InstallConfig = installconfig.NewK8sReader(k8sClient, namespace, name)
	return nil
}

func wireDaemonAllowList(
	cfg *Config,
	k8sClient *k8sclient.Client,
	namespace, allowListName string,
	policy UpdatePolicy,
	platformNS, extraDigests []string,
) {
	cfg.UpdatePolicy = policy
	cfg.PlatformNamespaces = platformNS
	cfg.ExtraAllowedDigests = extraDigests
	if allowListName != "" {
		cfg.AllowList = NewK8sAllowListStore(k8sClient, namespace, allowListName)
		cfg.Pods = NewK8sPodReader(k8sClient)
		cfg.Installed = NewK8sInstalledReleaseReader(k8sClient, namespace)
	}
}

func parseCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, entry := range strings.Split(raw, ",") {
		item := strings.TrimSpace(entry)
		if item == "" {
			continue
		}
		if _, dup := seen[item]; !dup {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func parseExtraAllowedDigests(raw string) ([]string, error) {
	items := parseCommaList(raw)
	for _, item := range items {
		if !isValidDigest(item) {
			return nil, fmt.Errorf("invalid extra allowed digest %q (expected sha256:<64hex>)", item)
		}
	}
	return items, nil
}

func runStatusCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	var kf k8sFlags
	var namespace, output string
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kf.bind(fs, getenv)
	fs.StringVar(&namespace, "namespace", envOr(getenv, "VERIFIER_NAMESPACE", defaultNamespace), "namespace containing Release CRs")
	fs.StringVar(&output, "output", "table", "output format (table|json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if output != "table" && output != "json" {
		_, _ = fmt.Fprintf(stderr, "release-verifier status: unsupported output %q\n", output)
		return 2
	}
	return executeStatus(ctx, kf, namespace, output, stdout, stderr)
}

func executeStatus(ctx context.Context, kf k8sFlags, namespace, output string, stdout, stderr io.Writer) int {
	client, err := buildK8sClient(kf)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier status: %v\n", err)
		return 1
	}
	items, err := NewK8sReleaseStore(client, namespace).List(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier status: %v\n", err)
		return 1
	}
	if output == "json" {
		if err := writeJSON(stdout, items); err != nil {
			_, _ = fmt.Fprintf(stderr, "release-verifier status: %v\n", err)
			return 1
		}
		return 0
	}
	writeStatusTable(stdout, items)
	return 0
}

func writeStatusTable(w io.Writer, items []Release) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tVERSION\tPHASE\tKIND\tREASON\tDRIFTED")
	for _, item := range items {
		drifted := 0
		if item.Status.Drift != nil {
			drifted = item.Status.Drift.DriftedCount
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\n",
			item.Metadata.Name,
			item.Status.Version,
			item.Status.Phase,
			item.Status.Kind,
			item.Status.Reason,
			drifted,
		)
	}
	_ = tw.Flush()
}

type verifyCLIOutput struct {
	Verified    bool                  `json:"verified"`
	Stale       bool                  `json:"stale"`
	Channel     string                `json:"channel,omitempty"`
	Version     string                `json:"version,omitempty"`
	Sequence    int64                 `json:"sequence,omitempty"`
	Kind        string                `json:"kind,omitempty"`
	Digest      string                `json:"digest,omitempty"`
	RootVersion int64                 `json:"rootVersion,omitempty"`
	Reason      string                `json:"reason,omitempty"`
	Error       string                `json:"error,omitempty"`
	Warnings    []VerificationWarning `json:"warnings,omitempty"`
}

func runVerifyCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	var ff feedFlags
	var output string
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ff.bind(fs, getenv)
	fs.StringVar(&output, "output", "text", "output format (text|json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if output != "text" && output != "json" {
		_, _ = fmt.Fprintf(stderr, "release-verifier verify: unsupported output %q\n", output)
		return 2
	}
	repo, cfg, err := loadFeedConfig(ff)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier verify: %v\n", err)
		return 2
	}
	return executeVerify(ctx, repo, cfg, output, stdout, stderr)
}

func executeVerify(ctx context.Context, repo releasetrust.Repository, cfg Config, output string, stdout, stderr io.Writer) int {
	res, err := VerifyFeed(ctx, repo, cfg)
	if err != nil {
		reason, _ := releasetrust.ReasonOf(err)
		out := verifyCLIOutput{
			Verified: false,
			Stale:    releasetrust.IsStale(err),
			Channel:  string(cfg.Channel),
			Reason:   string(reason),
			Error:    err.Error(),
		}
		writeVerifyOutput(stdout, stderr, output, out)
		return 1
	}
	out := verifyCLIOutput{
		Verified:    true,
		Channel:     string(res.Manifest.Channel),
		Version:     res.Manifest.Version,
		Sequence:    res.Manifest.Sequence,
		Kind:        string(res.Manifest.Kind),
		Digest:      string(res.Digest),
		RootVersion: res.RootVersion,
		Warnings:    convertWarnings(res.Warnings),
	}
	writeVerifyOutput(stdout, stderr, output, out)
	return 0
}

func writeVerifyOutput(stdout, stderr io.Writer, format string, out verifyCLIOutput) {
	if format == "json" {
		_ = writeJSON(stdout, out)
		return
	}
	if !out.Verified {
		_, _ = fmt.Fprintf(stderr, "refused (%s): %s\n", out.Reason, out.Error)
		return
	}
	_, _ = fmt.Fprintf(stdout, "verified channel=%s version=%s sequence=%d kind=%s digest=%s rootVersion=%d\n",
		out.Channel, out.Version, out.Sequence, out.Kind, out.Digest, out.RootVersion)
}

func runRenderCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	var ff feedFlags
	var cf chartFlags
	var rf renderFlags
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ff.bind(fs, getenv)
	cf.bind(fs, getenv)
	rf.bind(fs, getenv)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	objects, code := verifyAndRenderForCLI(ctx, "render", ff, cf, rf, stderr)
	if code != 0 {
		return code
	}
	_, _ = io.WriteString(stdout, FormatRenderedYAML(objects))
	return 0
}

func runDiffCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	var ff feedFlags
	var cf chartFlags
	var rf renderFlags
	var kf k8sFlags
	var namespace, installConfigName, output string
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ff.bind(fs, getenv)
	cf.bind(fs, getenv)
	rf.bind(fs, getenv)
	kf.bind(fs, getenv)
	fs.StringVar(&namespace, "namespace", envOr(getenv, "VERIFIER_NAMESPACE", defaultNamespace), "namespace containing install-config ConfigMap")
	fs.StringVar(&installConfigName, "install-config-name", envOr(getenv, "VERIFIER_INSTALL_CONFIG_NAME", installconfig.ConfigMapName), "ConfigMap name in namespace holding install facts")
	fs.StringVar(&output, "output", "text", "output format (text|json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if output != "text" && output != "json" {
		_, _ = fmt.Fprintf(stderr, "release-verifier diff: unsupported output %q\n", output)
		return 2
	}
	return executeDiffCommand(ctx, ff, cf, rf, kf, namespace, installConfigName, output, stdout, stderr)
}

func executeDiffCommand(
	ctx context.Context,
	ff feedFlags,
	cf chartFlags,
	rf renderFlags,
	kf k8sFlags,
	namespace, installConfigName, output string,
	stdout, stderr io.Writer,
) int {
	client, err := buildK8sClient(kf)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier diff: %v\n", err)
		return 1
	}
	ic, err := loadDiffInstallConfig(ctx, client, namespace, installConfigName, rf.installConfigFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier diff: %v\n", err)
		return 1
	}
	objects, code := verifyAndRenderWithConfig(ctx, "diff", ff, cf, rf, ic, stderr)
	if code != 0 {
		return code
	}
	return runDiffWithClient(ctx, client, objects, output, stdout, stderr)
}

func loadDiffInstallConfig(ctx context.Context, client *k8sclient.Client, namespace, cmName, filePath string) (*installconfig.Config, error) {
	if strings.TrimSpace(filePath) != "" {
		return nil, nil
	}
	cmName = strings.TrimSpace(cmName)
	if cmName == "" {
		return nil, errors.New("install-config-name or install-config-file is required")
	}
	ic, err := installconfig.NewK8sReader(client, namespace, cmName).Read(ctx)
	if err != nil {
		return nil, err
	}
	return &ic, nil
}

func runDiffWithClient(ctx context.Context, client *k8sclient.Client, objects []RenderedObject, output string, stdout, stderr io.Writer) int {
	diff, err := DiffObjects(ctx, NewK8sClusterReader(client), objects, DiffOptions{})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier diff: %v\n", err)
		return 1
	}
	if output == "json" {
		_ = writeJSON(stdout, diff)
		return 0
	}
	writeDiffText(stdout, diff)
	return 0
}

func writeDiffText(w io.Writer, diff DiffStatus) {
	_, _ = fmt.Fprintf(w, "rendered=%d created=%d modified=%d unchanged=%d adoptable=%d drifted=%d\n",
		diff.RenderedCount, diff.CreatedCount, diff.ModifiedCount, diff.UnchangedCount, diff.AdoptableCount, diff.DriftedCount)
	for _, obj := range diff.Objects {
		_, _ = fmt.Fprintf(w, "  %s %s/%s (%s/%s)\n", obj.Kind, obj.Namespace, obj.Name, obj.Action, obj.Adoption)
		for _, ch := range obj.Changes {
			_, _ = fmt.Fprintf(w, "    %s: live=%q desired=%q\n", ch.Path, ch.Live, ch.Desired)
		}
	}
}

type approveFlags struct {
	k8s       k8sFlags
	namespace string
	version   string
	skipSoak  bool
	reason    string
	soak      time.Duration
	output    string
}

type approveCLIOutput struct {
	Name            string `json:"name"`
	Namespace       string `json:"namespace"`
	Version         string `json:"version"`
	Digest          string `json:"digest"`
	SkipSoak        bool   `json:"skipSoak"`
	Reason          string `json:"reason,omitempty"`
	FirstVerifiedAt string `json:"firstVerifiedAt,omitempty"`
	SoakEndsAt      string `json:"soakEndsAt,omitempty"`
	SoakRemaining   string `json:"soakRemaining"`
	Held            bool   `json:"held,omitempty"`
	HoldReason      string `json:"holdReason,omitempty"`
}

func runApproveCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	f, err := parseApproveFlags(args, getenv, stderr)
	if err != nil {
		return 2
	}
	return executeApprove(ctx, f, getenv, stdout, stderr)
}

func parseApproveFlags(args []string, getenv func(string) string, stderr io.Writer) (approveFlags, error) {
	var f approveFlags
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f.k8s.bind(fs, getenv)
	fs.StringVar(&f.namespace, "namespace", envOr(getenv, "VERIFIER_NAMESPACE", defaultNamespace), "namespace containing Release and ReleaseApproval CRs")
	fs.BoolVar(&f.skipSoak, "skip-soak", false, "bypass the soak window for this release")
	fs.StringVar(&f.reason, "reason", "", "optional reason for approving the release")
	fs.DurationVar(&f.soak, "soak", DefaultApprovalSoak, "soak window duration used to report time remaining")
	fs.StringVar(&f.output, "output", "text", "output format (text|json)")
	pos, err := parseInterleavedFlags(fs, args)
	if err != nil {
		return approveFlags{}, err
	}
	if err := validateApproveFlags(&f, pos); err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier approve: %v\n", err)
		return approveFlags{}, err
	}
	return f, nil
}

func validateApproveFlags(f *approveFlags, pos []string) error {
	if len(pos) != 1 {
		return errors.New("expected exactly one <version> argument")
	}
	f.version = strings.TrimSpace(pos[0])
	if f.version == "" {
		return errors.New("<version> must be non-empty")
	}
	if f.soak < 0 {
		return errors.New("--soak must be non-negative")
	}
	if f.output != "text" && f.output != "json" {
		return fmt.Errorf("unsupported output %q", f.output)
	}
	return nil
}

func parseInterleavedFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var positionals []string
	rest := args
	for len(rest) > 0 {
		if rest[0] == "--" {
			return append(positionals, rest[1:]...), nil
		}
		if err := fs.Parse(rest); err != nil {
			return nil, err
		}
		remaining := fs.Args()
		if len(remaining) == 0 {
			break
		}
		if terminatedByDoubleDash(fs, rest, remaining) {
			return append(positionals, remaining...), nil
		}
		positionals = append(positionals, remaining[0])
		rest = remaining[1:]
	}
	return positionals, nil
}

type boolFlag interface {
	IsBoolFlag() bool
}

func terminatedByDoubleDash(fs *flag.FlagSet, rest, remaining []string) bool {
	consumed := len(rest) - len(remaining)
	if consumed == 0 || rest[consumed-1] != "--" {
		return false
	}
	return consumed < 2 || !isValueFlag(fs, rest[consumed-2])
}

func isValueFlag(fs *flag.FlagSet, arg string) bool {
	if !isFlagArg(arg) || strings.Contains(arg, "=") {
		return false
	}
	f := fs.Lookup(strings.TrimLeft(arg, "-"))
	if f == nil {
		return false
	}
	bf, ok := f.Value.(boolFlag)
	return !ok || !bf.IsBoolFlag()
}

func isFlagArg(arg string) bool {
	return len(arg) > 1 && arg[0] == '-'
}

func executeApprove(ctx context.Context, f approveFlags, getenv func(string) string, stdout, stderr io.Writer) int {
	client, err := buildAdminK8sClient(f.k8s, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier approve: %v\n", err)
		return 1
	}
	res, err := ApproveRelease(
		ctx,
		NewK8sReleaseStore(client, f.namespace),
		NewK8sReleaseApprovalStore(client, f.namespace),
		ApproveOptions{
			Version:  f.version,
			SkipSoak: f.skipSoak,
			Reason:   f.reason,
			Soak:     f.soak,
			SoakSet:  true,
		},
	)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier approve: %v\n", err)
		return 1
	}
	if err := writeApproveOutput(stdout, stderr, f.output, res); err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier approve: %v\n", err)
		return 1
	}
	return 0
}

func writeApproveOutput(stdout, stderr io.Writer, format string, res ApproveResult) error {
	if res.Held {
		_, _ = fmt.Fprintf(stderr, "warning: release %s has an active hold (%s); approval does not override an active hold\n",
			res.Approval.Spec.Version, res.HoldReason)
	}
	if format == "json" {
		return writeJSON(stdout, buildApproveCLIOutput(res))
	}
	writeApproveText(stdout, res)
	return nil
}

func buildApproveCLIOutput(res ApproveResult) approveCLIOutput {
	return approveCLIOutput{
		Name:            res.Approval.Metadata.Name,
		Namespace:       res.Approval.Metadata.Namespace,
		Version:         res.Approval.Spec.Version,
		Digest:          res.Approval.Spec.Digest,
		SkipSoak:        res.Approval.Spec.SkipSoak,
		Reason:          res.Approval.Spec.Reason,
		FirstVerifiedAt: res.FirstVerifiedAt,
		SoakEndsAt:      res.SoakEndsAt,
		SoakRemaining:   formatSoakRemaining(res),
		Held:            res.Held,
		HoldReason:      res.HoldReason,
	}
}

func writeApproveText(w io.Writer, res ApproveResult) {
	soakText := formatSoakRemaining(res)
	if res.Approval.Spec.SkipSoak && res.SoakKnown {
		soakText += " (skipped)"
	}
	line := fmt.Sprintf("approved version=%s name=%s digest=%s skipSoak=%t soakRemaining=%s",
		res.Approval.Spec.Version,
		res.Approval.Metadata.Name,
		res.Approval.Spec.Digest,
		res.Approval.Spec.SkipSoak,
		soakText,
	)
	if res.Approval.Spec.Reason != "" {
		line += fmt.Sprintf(" reason=%q", res.Approval.Spec.Reason)
	}
	_, _ = fmt.Fprintln(w, line)
}

func formatSoakRemaining(res ApproveResult) string {
	if !res.SoakKnown {
		return "unknown"
	}
	return res.SoakRemaining.String()
}

func verifyAndRenderForCLI(
	ctx context.Context,
	cmd string,
	ff feedFlags,
	cf chartFlags,
	rf renderFlags,
	stderr io.Writer,
) ([]RenderedObject, int) {
	return verifyAndRenderWithConfig(ctx, cmd, ff, cf, rf, nil, stderr)
}

func verifyAndRenderWithConfig(
	ctx context.Context,
	cmd string,
	ff feedFlags,
	cf chartFlags,
	rf renderFlags,
	overrideConfig *installconfig.Config,
	stderr io.Writer,
) ([]RenderedObject, int) {
	repo, cfg, err := loadFeedConfig(ff)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier %s: %v\n", cmd, err)
		return nil, 2
	}
	renderOpts, err := buildRenderOptions(rf)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier %s: %v\n", cmd, err)
		return nil, 2
	}
	if overrideConfig != nil {
		renderOpts.InstallConfig = overrideConfig
	}
	charts, err := openChartSource(cf, repo)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier %s: %v\n", cmd, err)
		return nil, 2
	}
	return runVerifyAndRender(ctx, cmd, repo, cfg, charts, renderOpts, stderr)
}

func runVerifyAndRender(
	ctx context.Context,
	cmd string,
	repo releasetrust.Repository,
	cfg Config,
	charts ChartSource,
	opts RenderOptions,
	stderr io.Writer,
) ([]RenderedObject, int) {
	res, err := VerifyFeed(ctx, repo, cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier %s: %v\n", cmd, err)
		return nil, 1
	}
	objects, err := RenderManifest(ctx, res.Manifest, charts, opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-verifier %s: %v\n", cmd, err)
		return nil, 1
	}
	return objects, 0
}

func loadFeedConfig(f feedFlags) (releasetrust.Repository, Config, error) {
	repo, err := openFeedRepository(f.feedURL, f.feedDir)
	if err != nil {
		return nil, Config{}, err
	}
	if f.pinnedRoot == "" {
		return nil, Config{}, errors.New("--pinned-root or VERIFIER_PINNED_ROOT is required")
	}
	pinnedRoot, err := os.ReadFile(f.pinnedRoot)
	if err != nil {
		return nil, Config{}, fmt.Errorf("read pinned root: %w", err)
	}
	ch, err := release.ParseChannel(f.channel)
	if err != nil {
		return nil, Config{}, err
	}
	return repo, Config{
		PinnedRoot:  pinnedRoot,
		MinSequence: f.minSequence,
		Channel:     ch,
	}, nil
}

func openFeedRepository(feedURL, feedDir string) (releasetrust.Repository, error) {
	if feedDir != "" {
		return releasetrust.NewFSRepository(os.DirFS(feedDir)), nil
	}
	if feedURL == "" {
		return nil, errors.New("--feed-url, --feed-dir, or VERIFIER_FEED_URL is required")
	}
	return releasetrust.NewHTTPRepository(feedURL, nil)
}

func openChartSource(f chartFlags, feedRepo releasetrust.Repository) (ChartSource, error) {
	if f.chartDir != "" {
		return NewDirChartSource(f.chartDir), nil
	}
	if f.chartBaseURL != "" {
		chartRepo, err := releasetrust.NewHTTPRepository(f.chartBaseURL, nil)
		if err != nil {
			return nil, err
		}
		return NewRepoChartSource(chartRepo, f.chartPrefix), nil
	}
	return NewRepoChartSource(feedRepo, f.chartPrefix), nil
}

func buildDaemonRenderOptions(f renderFlags, updaterNamespace string) (RenderOptions, error) {
	renderOpts, err := buildRenderOptions(f)
	if err != nil {
		return RenderOptions{}, err
	}
	if err := ValidateNamespaceMapExcludesUpdater(renderOpts.NamespaceMap, updaterNamespace); err != nil {
		return RenderOptions{}, err
	}
	return renderOpts, nil
}

func ValidateNamespaceMapExcludesUpdater(nsMap map[string]string, updaterNamespace string) error {
	updaterNS := strings.TrimSpace(updaterNamespace)
	if updaterNS == "" {
		return nil
	}
	for _, role := range requiredNamespaceRoles {
		if strings.TrimSpace(nsMap[role]) == updaterNS {
			return fmt.Errorf("%w: role %q cannot map to updater namespace %q", ErrInvalidNamespaceMap, role, updaterNS)
		}
	}
	return nil
}

func buildRenderOptions(f renderFlags) (RenderOptions, error) {
	defaults, compVals, err := loadValuesFile(f.valuesFile)
	if err != nil {
		return RenderOptions{}, err
	}
	ic, err := loadOptionalInstallConfigFile(f.installConfigFile)
	if err != nil {
		return RenderOptions{}, err
	}
	nsMap, err := parseNamespaceMap(f.namespaceMap)
	if err != nil {
		return RenderOptions{}, err
	}
	if err := ValidateNamespaceMap(nsMap); err != nil {
		return RenderOptions{}, err
	}
	return RenderOptions{
		DefaultValues:   defaults,
		ComponentValues: compVals,
		InstallConfig:   ic,
		ImageRegistry:   f.imageRegistry,
		NamespaceMap:    nsMap,
		KubeVersion:     f.kubeVersion,
	}, nil
}

func loadOptionalInstallConfigFile(path string) (*installconfig.Config, error) {
	if path == "" {
		return nil, nil
	}
	ic, err := installconfig.LoadFile(path)
	if err != nil {
		return nil, err
	}
	return &ic, nil
}

func loadValuesFile(path string) (map[string]any, map[string]map[string]any, error) {
	if path == "" {
		return nil, nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read values file: %w", err)
	}
	var parsed any
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return nil, nil, fmt.Errorf("parse values file: %w", err)
	}
	doc, ok, err := normalizeDocument(parsed)
	if err != nil || !ok {
		return nil, nil, err
	}
	return splitValuesDocument(doc), extractComponentValues(doc), nil
}

func splitValuesDocument(doc map[string]any) map[string]any {
	if _, hasComponents := doc["components"]; hasComponents {
		return mapValue(doc, "defaults")
	}
	return doc
}

func extractComponentValues(doc map[string]any) map[string]map[string]any {
	comps := mapValue(doc, "components")
	if len(comps) == 0 {
		return nil
	}
	out := make(map[string]map[string]any, len(comps))
	for k, v := range comps {
		if m, ok := v.(map[string]any); ok {
			out[k] = m
		}
	}
	return out
}

func parseNamespaceMap(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	out := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		src, dst, err := parseNamespaceMappingEntry(entry)
		if err != nil {
			return nil, err
		}
		if _, dup := out[src]; dup {
			return nil, fmt.Errorf("duplicate namespace mapping for role %q", src)
		}
		out[src] = dst
	}
	return out, nil
}

func parseNamespaceMappingEntry(entry string) (string, string, error) {
	src, dst, ok := strings.Cut(strings.TrimSpace(entry), "=")
	src = strings.TrimSpace(src)
	dst = strings.TrimSpace(dst)
	if !ok || src == "" || dst == "" {
		return "", "", fmt.Errorf("invalid namespace mapping %q (expected src=dst)", entry)
	}
	return src, dst, nil
}

func buildK8sClient(f k8sFlags) (*k8sclient.Client, error) {
	if f.apiServer != "" {
		return k8sclient.NewFromFiles(f.apiServer, f.tokenFile, f.caFile)
	}
	if f.kubeconfig != "" || f.context != "" {
		return buildKubeconfigClient(f.kubeconfig, f.context)
	}
	return k8sclient.New()
}

func buildAdminK8sClient(f k8sFlags, getenv func(string) string) (*k8sclient.Client, error) {
	if f.apiServer != "" {
		return k8sclient.NewFromFiles(f.apiServer, f.tokenFile, f.caFile)
	}
	kubeconfigPath := resolveKubeconfigPath(f.kubeconfig, getenv)
	if kubeconfigPath == "" {
		return nil, errors.New("--kubeconfig, KUBECONFIG, or ~/.kube/config is required")
	}
	return buildKubeconfigClient(kubeconfigPath, f.context)
}

func resolveKubeconfigPath(explicit string, getenv func(string) string) string {
	if explicit != "" {
		return explicit
	}
	if home := strings.TrimSpace(getenv("HOME")); home != "" {
		return filepath.Join(home, ".kube", "config")
	}
	return ""
}

func buildKubeconfigClient(kubeconfigPath, contextName string) (*k8sclient.Client, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfigPath != "" {
		rules = &clientcmd.ClientConfigLoadingRules{
			Precedence: filepath.SplitList(kubeconfigPath),
		}
	}
	rawCfg, err := rules.Load()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: contextName}
	rc, err := clientcmd.NewNonInteractiveClientConfig(*rawCfg, contextName, overrides, rules).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	return k8sClientFromRESTConfig(rc)
}

func k8sClientFromRESTConfig(rc *rest.Config) (*k8sclient.Client, error) {
	httpClient, err := rest.HTTPClientFor(rc)
	if err != nil {
		return nil, fmt.Errorf("build kubeconfig http client: %w", err)
	}
	httpClient.Timeout = 15 * time.Second
	base, _, err := rest.DefaultServerUrlFor(rc)
	if err != nil {
		return nil, fmt.Errorf("resolve kubeconfig server URL: %w", err)
	}
	return k8sclient.NewWithBaseURL(strings.TrimSuffix(base.String(), "/"), "", httpClient), nil
}

func StartHealthServer(ctx context.Context, addr string, ready func() bool) (func(), error) {
	probes := NewHTTPHandler(nil, ready)
	mux := http.NewServeMux()
	mux.Handle("/healthz", probes)
	mux.Handle("/readyz", probes)
	srv, err := startHTTPServer(ctx, addr, mux)
	if err != nil {
		return nil, err
	}
	return func() { shutdownHTTPServer(srv) }, nil
}

func startMetricsServer(ctx context.Context, addr string, m *Metrics, ready func() bool) (*http.Server, error) {
	return startHTTPServer(ctx, addr, NewHTTPHandler(m, ready))
}

func startHTTPServer(ctx context.Context, addr string, handler http.Handler) (*http.Server, error) {
	if addr == "" {
		return nil, nil
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen metrics %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: httpHeaderTimeout,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, nil
}

func shutdownHTTPServer(srv *http.Server) {
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), httpShutdownPeriod)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func envOr(getenv func(string) string, key, fallback string) string {
	if val := strings.TrimSpace(getenv(key)); val != "" {
		return val
	}
	return fallback
}

func envInt64(getenv func(string) string, key string, fallback int64) int64 {
	if raw := strings.TrimSpace(getenv(key)); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return n
		}
	}
	return fallback
}

func envDuration(getenv func(string) string, key string, fallback time.Duration) time.Duration {
	if raw := strings.TrimSpace(getenv(key)); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil {
			return d
		}
	}
	return fallback
}
