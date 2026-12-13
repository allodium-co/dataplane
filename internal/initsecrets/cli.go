package initsecrets

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2

	defaultServiceAccountCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	defaultServiceAccountTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // G101: Kubernetes projected service account token path
)

const usageText = `usage: init-secrets <command> [flags]

commands:
  random  create a random alphanumeric Secret if absent, optionally adopting a legacy Secret
  tls     create or renew a self-signed CA + leaf TLS Secret if absent or expiring
`

func Main(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usageText)
		return exitUsage
	}
	switch args[0] {
	case "random":
		return randomCommand(ctx, args[1:], getenv, stderr)
	case "tls":
		return tlsCommand(ctx, args[1:], getenv, stderr)
	case "-h", "-help", "--help", "help":
		_, _ = io.WriteString(stderr, usageText)
		return exitOK
	default:
		_, _ = io.WriteString(stderr, usageText)
		return exitUsage
	}
}

func randomCommand(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	fs := newFlagSet("random", stderr)
	ns := fs.String("namespace", "", "namespace for the Secret")
	secret := fs.String("secret", "", "target Secret name")
	key := fs.String("key", "", "Secret data key name")
	length := fs.Int("length", 32, "length of generated alphanumeric value")
	adopt := fs.String("adopt-secret", "", "optional legacy Secret name to adopt verbatim")
	managedBy := fs.String("managed-by", defaultManagedBy, "app.kubernetes.io/managed-by label value")
	caFile := fs.String("ca-file", defaultServiceAccountCAFile, "Kubernetes API CA bundle path")
	tokenFile := fs.String("token-file", defaultServiceAccountTokenFile, "Kubernetes service account token path")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	cfg := RandomConfig{
		Namespace:   strings.TrimSpace(*ns),
		SecretName:  strings.TrimSpace(*secret),
		Key:         strings.TrimSpace(*key),
		Length:      *length,
		AdoptSecret: strings.TrimSpace(*adopt),
		ManagedBy:   strings.TrimSpace(*managedBy),
	}
	return runWithClient(getenv, *caFile, *tokenFile, "random", func(c *Client) (string, error) {
		return EnsureRandomSecret(ctx, c, cfg)
	})
}

func tlsCommand(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	fs := newFlagSet("tls", stderr)
	ns := fs.String("namespace", "", "namespace for the Secret")
	secret := fs.String("secret", "", "target TLS Secret name")
	adopt := fs.String("adopt-secret", "", "optional legacy TLS Secret name to adopt verbatim")
	caCN := fs.String("ca-cn", "", "CA certificate CommonName")
	leafCN := fs.String("leaf-cn", "", "leaf certificate CommonName")
	dnsNames := fs.String("dns-names", "", "comma-separated DNS SANs for the leaf certificate")
	validDays := fs.Int("valid-days", 3650, "certificate lifetime in days")
	renewBeforeDays := fs.Int("renew-before-days", 365, "renew when fewer than this many days remain")
	restartDeploy := fs.String("restart-deployment", "", "optional Deployment name to annotate when rotating")
	managedBy := fs.String("managed-by", defaultManagedBy, "app.kubernetes.io/managed-by label value")
	caFile := fs.String("ca-file", defaultServiceAccountCAFile, "Kubernetes API CA bundle path")
	tokenFile := fs.String("token-file", defaultServiceAccountTokenFile, "Kubernetes service account token path")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	cfg := TLSConfig{
		Namespace:         strings.TrimSpace(*ns),
		SecretName:        strings.TrimSpace(*secret),
		AdoptSecret:       strings.TrimSpace(*adopt),
		CACommonName:      strings.TrimSpace(*caCN),
		LeafCommonName:    strings.TrimSpace(*leafCN),
		DNSNames:          splitCSV(*dnsNames),
		ValidDays:         *validDays,
		RenewBeforeDays:   *renewBeforeDays,
		RestartDeployment: strings.TrimSpace(*restartDeploy),
		ManagedBy:         strings.TrimSpace(*managedBy),
	}
	return runWithClient(getenv, *caFile, *tokenFile, "tls", func(c *Client) (string, error) {
		return EnsureTLSSecret(ctx, c, cfg)
	})
}

func runWithClient(getenv func(string) string, caFile, tokenFile, cmd string, fn func(*Client) (string, error)) int {
	apiServer, err := InClusterAPIServer(getenv)
	if err != nil {
		slog.Error("init-secrets: "+cmd+" failed", "error", err.Error())
		return exitFailed
	}
	client, err := NewClient(KubeClientConfig{
		APIServer: apiServer,
		CAFile:    caFile,
		TokenFile: tokenFile,
	})
	if err != nil {
		slog.Error("init-secrets: "+cmd+" failed", "error", err.Error())
		return exitFailed
	}
	action, err := fn(client)
	if err != nil {
		slog.Error("init-secrets: "+cmd+" failed", "error", err.Error())
		return exitFailed
	}
	slog.Info("init-secrets: "+cmd+" done", "action", action)
	return exitOK
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK, true
	case err != nil:
		return exitUsage, true
	case fs.NArg() > 0:
		_, _ = fmt.Fprintf(fs.Output(), "unexpected arguments: %q\n", fs.Args())
		return exitUsage, true
	}
	return exitOK, false
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
