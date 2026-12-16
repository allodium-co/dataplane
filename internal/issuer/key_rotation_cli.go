package issuer

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/allodium-co/dataplane/internal/signing"
)

type rotateKeyFlags struct {
	namespace     string
	secretName    string
	activeKeyFile string
	publishWait   time.Duration
	retireWait    time.Duration
	maxKeyAge     time.Duration
	force         bool
	caFile        string
	tokenFile     string
}

func InitSigningKeyMain(ctx context.Context, args []string, getenv func(string) string) int {
	return runInitSigningKeyWithBuilder(ctx, args, getenv, newInClusterSecretsClient)
}

func runInitSigningKeyWithBuilder(ctx context.Context, args []string, getenv func(string) string, buildStore secretStoreBuilder) int {
	fs := flag.NewFlagSet("init-signing-key", flag.ContinueOnError)
	ns := fs.String("namespace", envOrDefault(getenv, "ISSUER_NAMESPACE", ""), "namespace for the issuer signing key Secret")
	secretName := fs.String("secret", envOrDefault(getenv, "ISSUER_SIGNING_KEY_SECRET", DefaultSigningKeySecretName), "Secret name holding the issuer signing key ring")
	activeFile := fs.String("active-key-file", envOrDefault(getenv, "ISSUER_SIGNING_KEY_FILE", signing.DefaultActiveKeyFile), "Secret data key holding active private PEM")
	adoptSecret := fs.String("adopt-secret", LegacySigningKeySecretName, "optional legacy Secret name to adopt verbatim on first upgrade")
	caFile := fs.String("ca-file", defaultKubeAPICAFile, "Kubernetes API CA file")
	tokenFile := fs.String("token-file", defaultKubeAPITokenFile, "Kubernetes API token file")
	if err := fs.Parse(args); err != nil {
		slog.Error("issuer: init-signing-key: invalid flags", "err", err)
		return 2
	}
	if *secretName != DefaultSigningKeySecretName {
		slog.Error("issuer: init-signing-key: refusing to write the signing key to any other Secret", "secret", *secretName, "only_accepted", DefaultSigningKeySecretName)
		return 2
	}
	client, err := buildStore(getenv, *caFile, *tokenFile)
	if err != nil {
		slog.Error("issuer: init-signing-key: kube client", "err", err)
		return 1
	}
	return runInitSigningKeyWithStore(ctx, client, SigningKeyManagerConfig{
		Namespace:     *ns,
		SecretName:    *secretName,
		ActiveKeyFile: *activeFile,
		AdoptSecret:   *adoptSecret,
		Logger:        slog.Default(),
	})
}

func runInitSigningKeyWithStore(ctx context.Context, store SecretStore, cfg SigningKeyManagerConfig) int {
	mgr, err := NewSigningKeyManager(store, cfg)
	if err != nil {
		slog.Error("issuer: init-signing-key: config", "err", err)
		return 2
	}
	res, err := mgr.Ensure(ctx)
	if err != nil {
		slog.Error("issuer: init-signing-key: failed", "err", err)
		return 1
	}
	slog.Info("issuer: init-signing-key: ready",
		"namespace", cfg.Namespace,
		"secret", cfg.SecretName,
		"action", res.Action,
		"changed", res.Changed,
		"active_kid", res.State.ActiveKID,
	)
	return 0
}

func RunRotateKeyCLI(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	return runRotateKeyCLIWithBuilder(ctx, args, getenv, stdout, stderr, newInClusterSecretsClient)
}

type secretStoreBuilder func(getenv func(string) string, caFile, tokenFile string) (SecretStore, error)

func runRotateKeyCLIWithBuilder(
	ctx context.Context,
	args []string,
	getenv func(string) string,
	stdout, stderr io.Writer,
	buildStore secretStoreBuilder,
) int {
	if strings.EqualFold(strings.TrimSpace(getenv("ISSUER_SIGNING_KEY_MANAGED")), "false") {
		_, _ = fmt.Fprintln(stderr, "issuer rotate-key: signing key is externally managed (signingKey.existingSecret); rotate it in your external Secret following the module documentation")
		return 2
	}
	if len(args) == 0 {
		_, _ = fmt.Fprintf(stderr, "issuer rotate-key: missing action (usage: issuer rotate-key <%s> [flags])\n", strings.Join(rotateKeyActionNames(), "|"))
		return 2
	}
	action := args[0]
	flags, code := parseRotateKeyFlags(action, args[1:], getenv, stderr)
	if code != 0 {
		return code
	}
	store, err := buildStore(getenv, flags.caFile, flags.tokenFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "issuer rotate-key %s: %v\n", action, err)
		return 1
	}
	return executeRotateKeyAction(ctx, action, flags, store, stdout, stderr)
}

func parseRotateKeyFlags(action string, args []string, getenv func(string) string, stderr io.Writer) (rotateKeyFlags, int) {
	fs := flag.NewFlagSet("rotate-key "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f rotateKeyFlags
	fs.StringVar(&f.namespace, "namespace", envOrDefault(getenv, "ISSUER_NAMESPACE", ""), "namespace holding the signing key Secret")
	fs.StringVar(&f.secretName, "secret", envOrDefault(getenv, "ISSUER_SIGNING_KEY_SECRET", DefaultSigningKeySecretName), "Secret name holding the signing key ring")
	fs.StringVar(&f.activeKeyFile, "active-key-file", envOrDefault(getenv, "ISSUER_SIGNING_KEY_FILE", signing.DefaultActiveKeyFile), "Secret data key holding active private PEM")
	fs.DurationVar(&f.publishWait, "publish-wait", DefaultPublishWait, "wait after publishing next.pub.pem before switching active.pem")
	fs.DurationVar(&f.retireWait, "retire-wait", DefaultRetireWait, "wait after switching active.pem before retiring previous.pub.pem")
	fs.DurationVar(&f.maxKeyAge, "max-age", DefaultMaxKeyAge, "maximum active key age before advance starts a rotation")
	fs.BoolVar(&f.force, "force", false, "bypass publish-wait or retire-wait deadlines")
	fs.StringVar(&f.caFile, "ca-file", defaultKubeAPICAFile, "Kubernetes API CA file")
	fs.StringVar(&f.tokenFile, "token-file", defaultKubeAPITokenFile, "Kubernetes API token file")
	if err := fs.Parse(args); err != nil {
		return rotateKeyFlags{}, 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "issuer rotate-key %s: unexpected positional arguments\n", action)
		return rotateKeyFlags{}, 2
	}
	return f, 0
}

func executeRotateKeyAction(
	ctx context.Context,
	action string,
	f rotateKeyFlags,
	store SecretStore,
	stdout, stderr io.Writer,
) int {
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	mgr, err := NewSigningKeyManager(store, SigningKeyManagerConfig{
		Namespace:     f.namespace,
		SecretName:    f.secretName,
		ActiveKeyFile: f.activeKeyFile,
		Logger:        logger,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "issuer rotate-key %s: %v\n", action, err)
		return 2
	}
	res, err := dispatchRotateKeyAction(ctx, mgr, action, f)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "issuer rotate-key %s: %v\n", action, err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		_, _ = fmt.Fprintf(stderr, "issuer rotate-key %s: encode output: %v\n", action, err)
		return 1
	}
	return 0
}

type rotateKeyAction struct {
	name string
	run  func(ctx context.Context, mgr *SigningKeyManager, opts KeyRotationOptions) (any, error)
}

var rotateKeyActions = []rotateKeyAction{
	{"status", func(ctx context.Context, mgr *SigningKeyManager, _ KeyRotationOptions) (any, error) {
		return mgr.Status(ctx)
	}},
	{"publish", func(ctx context.Context, mgr *SigningKeyManager, opts KeyRotationOptions) (any, error) {
		return mgr.Publish(ctx, opts.PublishWait)
	}},
	{"switch", func(ctx context.Context, mgr *SigningKeyManager, opts KeyRotationOptions) (any, error) {
		return mgr.Switch(ctx, opts.RetireWait, opts.Force)
	}},
	{"retire", func(ctx context.Context, mgr *SigningKeyManager, opts KeyRotationOptions) (any, error) {
		return mgr.Retire(ctx, opts.Force)
	}},
	{"advance", func(ctx context.Context, mgr *SigningKeyManager, opts KeyRotationOptions) (any, error) {
		return mgr.Advance(ctx, opts)
	}},
	{"run", func(ctx context.Context, mgr *SigningKeyManager, opts KeyRotationOptions) (any, error) {
		return mgr.Run(ctx, opts)
	}},
}

func rotateKeyActionNames() []string {
	names := make([]string, 0, len(rotateKeyActions))
	for _, a := range rotateKeyActions {
		names = append(names, a.name)
	}
	return names
}

func dispatchRotateKeyAction(ctx context.Context, mgr *SigningKeyManager, action string, f rotateKeyFlags) (any, error) {
	opts := KeyRotationOptions{
		PublishWait: f.publishWait,
		RetireWait:  f.retireWait,
		MaxKeyAge:   f.maxKeyAge,
		Force:       f.force,
	}
	for _, a := range rotateKeyActions {
		if a.name == action {
			return a.run(ctx, mgr, opts)
		}
	}
	names := rotateKeyActionNames()
	last := len(names) - 1
	return nil, fmt.Errorf("unknown action %q (want %s, or %s)", action, strings.Join(names[:last], ", "), names[last])
}

func newInClusterSecretsClient(getenv func(string) string, caFile, tokenFile string) (SecretStore, error) {
	apiServer, err := inClusterAPIServer(getenv)
	if err != nil {
		return nil, err
	}
	return NewKubeSecretsClient(KubeSecretsConfig{
		APIServer: apiServer,
		CAFile:    caFile,
		TokenFile: tokenFile,
	})
}
