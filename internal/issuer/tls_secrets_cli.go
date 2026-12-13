package issuer

import (
	"context"
	"flag"
	"log/slog"
	"strings"
)

func InitJWKSTLSMain(ctx context.Context, args []string, getenv func(string) string) int {
	fs := flag.NewFlagSet("init-jwks-tls", flag.ContinueOnError)
	ns := fs.String("namespace", envOrDefault(getenv, "ISSUER_NAMESPACE", ""), "namespace for the JWKS TLS Secret")
	secretName := fs.String("secret", DefaultJWKSTLSSecretName, "Secret name holding the JWKS TLS material")
	adoptSecret := fs.String("adopt-secret", LegacyJWKSTLSSecretName, "optional legacy Secret name to adopt verbatim on upgrade")
	serviceName := fs.String("service", DefaultJWKSServiceName, "internal JWKS Service name for certificate SANs")
	mirrorNS := fs.String("mirror-namespaces", "", "comma-separated namespaces to mirror the public CA certificate into")
	caSecretName := fs.String("ca-secret", DefaultJWKSCASecretName, "Secret name for the mirrored public CA certificate")
	caFile := fs.String("ca-file", defaultKubeAPICAFile, "Kubernetes API CA file")
	tokenFile := fs.String("token-file", defaultKubeAPITokenFile, "Kubernetes API token file")
	if err := fs.Parse(args); err != nil {
		slog.Error("issuer: init-jwks-tls: invalid flags", "err", err)
		return 2
	}
	client, err := newInClusterInitSecretStore(getenv, *caFile, *tokenFile)
	if err != nil {
		slog.Error("issuer: init-jwks-tls: kube client", "err", err)
		return 1
	}
	return runInitJWKSTLSWithStore(ctx, client, TLSSecretInitConfig{
		Namespace:        *ns,
		SecretName:       *secretName,
		AdoptSecret:      *adoptSecret,
		ServiceName:      *serviceName,
		CACommonName:     DefaultJWKSCACommonName,
		Labels:           map[string]string{"app.kubernetes.io/name": "allodium-issuer", "app.kubernetes.io/component": "issuer"},
		MirrorNamespaces: splitCSV(*mirrorNS),
		CASecretName:     *caSecretName,
	})
}

func runInitJWKSTLSWithStore(ctx context.Context, store InitSecretStore, cfg TLSSecretInitConfig) int {
	res, err := EnsureTLSSecret(ctx, store, cfg)
	if err != nil {
		slog.Error("issuer: init-jwks-tls: failed", "err", err)
		return 1
	}
	slog.Info("issuer: init-jwks-tls: ready",
		"namespace", cfg.Namespace,
		"secret", cfg.SecretName,
		"action", res.Action,
		"mirrored", res.Mirrored,
		"mirror_kept", res.MirrorKept,
		"mirror_synced", res.MirrorSynced,
	)
	return 0
}

func InitValkeySecretsMain(ctx context.Context, args []string, getenv func(string) string) int {
	fs := flag.NewFlagSet("init-valkey-secrets", flag.ContinueOnError)
	ns := fs.String("namespace", envOrDefault(getenv, "ISSUER_NAMESPACE", ""), "namespace for the issuer Valkey Secrets")
	passwordSecret := fs.String("password-secret", "", "Secret name for the generated Valkey password (empty skips password init)")
	adoptPassword := fs.String("adopt-password-secret", LegacyValkeyPasswordSecretName, "optional legacy Valkey password Secret name to adopt verbatim on upgrade")
	tlsSecret := fs.String("tls-secret", DefaultValkeyTLSSecretName, "Secret name holding the Valkey TLS material")
	adoptTLS := fs.String("adopt-tls-secret", LegacyValkeyTLSSecretName, "optional legacy Valkey TLS Secret name to adopt verbatim on upgrade")
	serviceName := fs.String("service", DefaultValkeyServiceName, "internal Valkey Service name for certificate SANs")
	caFile := fs.String("ca-file", defaultKubeAPICAFile, "Kubernetes API CA file")
	tokenFile := fs.String("token-file", defaultKubeAPITokenFile, "Kubernetes API token file")
	if err := fs.Parse(args); err != nil {
		slog.Error("issuer: init-valkey-secrets: invalid flags", "err", err)
		return 2
	}
	client, err := newInClusterInitSecretStore(getenv, *caFile, *tokenFile)
	if err != nil {
		slog.Error("issuer: init-valkey-secrets: kube client", "err", err)
		return 1
	}
	return runInitValkeySecretsWithStore(ctx, client, ValkeySecretsInitConfig{
		Namespace:           *ns,
		PasswordSecretName:  *passwordSecret,
		AdoptPasswordSecret: *adoptPassword,
		TLSSecretName:       *tlsSecret,
		AdoptTLSSecret:      *adoptTLS,
		ServiceName:         *serviceName,
		CACommonName:        DefaultValkeyCACommonName,
	})
}

func runInitValkeySecretsWithStore(ctx context.Context, store InitSecretStore, cfg ValkeySecretsInitConfig) int {
	res, err := EnsureValkeySecrets(ctx, store, cfg)
	if err != nil {
		slog.Error("issuer: init-valkey-secrets: failed", "err", err)
		return 1
	}
	slog.Info("issuer: init-valkey-secrets: ready",
		"namespace", cfg.Namespace,
		"password_secret", cfg.PasswordSecretName,
		"password_action", res.PasswordAction,
		"tls_secret", cfg.TLSSecretName,
		"tls_action", res.TLSAction,
	)
	return 0
}

func newInClusterInitSecretStore(getenv func(string) string, caFile, tokenFile string) (InitSecretStore, error) {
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

func splitCSV(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}
