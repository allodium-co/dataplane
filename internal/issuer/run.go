package issuer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	defaultSigningKeyDir  = "/etc/issuer/signing-key"
	defaultJWKSTLSDir     = "/etc/issuer/jwks-tls"
	defaultMappingFile    = "/etc/issuer/mapping/mapping.json"
	defaultPublicAddr     = ":8080"
	defaultJWKSAddr       = ":8443"
	defaultHealthAddr     = ":8081"
	defaultReloadInterval = 15 * time.Second
	shutdownGrace         = 15 * time.Second
	readHeaderTimeout     = 10 * time.Second
)

type Config struct {
	IssuerURL       string
	WorkspaceOrigin string
	SigningKeyDir   string
	SigningKeyFile  string
	JWKSTLSDir      string
	MappingFile     string
	PublicAddr      string
	JWKSAddr        string
	HealthAddr      string
	ReloadInterval  time.Duration
}

func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{
		IssuerURL:       strings.TrimSpace(getenv("ISSUER_URL")),
		WorkspaceOrigin: strings.TrimSpace(getenv("ISSUER_WORKSPACE_ORIGIN")),
		SigningKeyDir:   envOrDefault(getenv, "ISSUER_SIGNING_KEY_DIR", defaultSigningKeyDir),
		SigningKeyFile:  envOrDefault(getenv, "ISSUER_SIGNING_KEY_FILE", signing.DefaultActiveKeyFile),
		JWKSTLSDir:      envOrDefault(getenv, "ISSUER_JWKS_TLS_DIR", defaultJWKSTLSDir),
		MappingFile:     envOrDefault(getenv, "ISSUER_MAPPING_FILE", defaultMappingFile),
		PublicAddr:      envOrDefault(getenv, "ISSUER_PUBLIC_ADDR", defaultPublicAddr),
		JWKSAddr:        envOrDefault(getenv, "ISSUER_JWKS_ADDR", defaultJWKSAddr),
		HealthAddr:      envOrDefault(getenv, "ISSUER_HEALTH_ADDR", defaultHealthAddr),
		ReloadInterval:  defaultReloadInterval,
	}
	if raw := strings.TrimSpace(getenv("ISSUER_KEY_RELOAD_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("issuer: invalid ISSUER_KEY_RELOAD_INTERVAL %q", raw)
		}
		cfg.ReloadInterval = d
	}
	if err := validateConfig(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func envOrDefault(getenv func(string) string, key, fallback string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return fallback
}

func validateConfig(cfg Config) error {
	if err := validateHTTPSOrigin("ISSUER_URL", cfg.IssuerURL, false); err != nil {
		return err
	}
	return validateHTTPSOrigin("ISSUER_WORKSPACE_ORIGIN", cfg.WorkspaceOrigin, true)
}

func validateHTTPSOrigin(name, raw string, allowLocalhostHTTP bool) error {
	if raw == "" {
		return fmt.Errorf("issuer: %s is required", name)
	}
	u, err := url.Parse(raw)
	if err != nil || !isBareOrigin(u) {
		return fmt.Errorf("issuer: %s must be scheme://host[:port] with no path, query or fragment", name)
	}
	if !allowedOriginScheme(u, allowLocalhostHTTP) {
		return fmt.Errorf("issuer: %s must use https", name)
	}
	return nil
}

func isBareOrigin(u *url.URL) bool {
	if u.Host == "" || u.User != nil {
		return false
	}
	return u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func allowedOriginScheme(u *url.URL, allowLocalhostHTTP bool) bool {
	if u.Scheme == "https" {
		return true
	}
	return allowLocalhostHTTP && u.Scheme == "http" && isLocalhost(u.Hostname())
}

func isLocalhost(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

type mappingReloader interface {
	Reload() (bool, error)
}

type Runtime struct {
	KeyRing         *signing.FileKeyRing
	Mapping         MappingStore
	Metrics         *Metrics
	PublicAddr      string
	JWKSAddr        string
	HealthAddr      string
	publicLn        net.Listener
	jwksLn          net.Listener
	healthLn        net.Listener
	publicServer    *http.Server
	jwksServer      *http.Server
	healthServer    *http.Server
	mappingReloader mappingReloader
	reloadEvery     time.Duration
	logger          *slog.Logger
}

func NewRuntime(ctx context.Context, cfg Config, mapping MappingStore, logger *slog.Logger) (*Runtime, error) {
	if logger == nil {
		logger = slog.Default()
	}
	metrics := NewMetrics(0)
	store, mapReloader, err := resolveMappingStore(cfg, mapping, metrics, logger)
	if err != nil {
		return nil, err
	}
	ring, err := loadRing(cfg, metrics, logger)
	if err != nil {
		return nil, err
	}
	reloader, err := NewCertReloader(cfg.JWKSTLSDir, logger)
	if err != nil {
		return nil, err
	}
	return bindRuntime(ctx, cfg, ring, store, mapReloader, metrics, reloader, logger)
}

func resolveMappingStore(cfg Config, mapping MappingStore, metrics *Metrics, logger *slog.Logger) (MappingStore, mappingReloader, error) {
	if mapping != nil {
		r, _ := mapping.(mappingReloader)
		return mapping, r, nil
	}
	store, err := LoadFileMappingStore(cfg.MappingFile, func(c MappingChange) {
		metrics.RecordMappingReload()
		logger.Info("issuer: idp mapping reloaded",
			"groups", c.Groups,
			"role_bindings_by_group", c.RoleBindingsByGroup,
			"role_bindings_by_subject", c.RoleBindingsBySubject,
			"catalog_admin_subjects", c.CatalogAdminSubjects,
			"service_accounts", c.ServiceAccounts,
		)
	})
	if err != nil {
		return nil, nil, err
	}
	return store, store, nil
}

func loadRing(cfg Config, metrics *Metrics, logger *slog.Logger) (*signing.FileKeyRing, error) {
	ring, err := signing.LoadFileKeyRing(cfg.SigningKeyDir, cfg.SigningKeyFile, func(c signing.KeySetChange) {
		metrics.RecordKeySetChange(len(c.PublishedKIDs), time.Now())
		logger.Info("issuer: signing key set changed",
			"active_kid", c.ActiveKID,
			"published_kids", c.PublishedKIDs,
			"added_kids", c.AddedKIDs,
			"removed_kids", c.RemovedKIDs,
		)
	})
	if err != nil {
		return nil, err
	}
	metrics.publishedKeys.Store(int64(len(ring.PublicJWKS().Keys)))
	return ring, nil
}

func bindRuntime(
	ctx context.Context,
	cfg Config,
	ring *signing.FileKeyRing,
	mapping MappingStore,
	mapReloader mappingReloader,
	metrics *Metrics,
	reloader *CertReloader,
	logger *slog.Logger,
) (*Runtime, error) {
	pubLn, jwksLn, healthLn, err := listenAll(ctx, cfg.PublicAddr, cfg.JWKSAddr, cfg.HealthAddr)
	if err != nil {
		return nil, err
	}
	ready := func() bool {
		return ring.KeyID() != "" && reloader.Loaded()
	}
	return &Runtime{
		KeyRing:         ring,
		Mapping:         mapping,
		Metrics:         metrics,
		PublicAddr:      pubLn.Addr().String(),
		JWKSAddr:        jwksLn.Addr().String(),
		HealthAddr:      healthLn.Addr().String(),
		publicLn:        pubLn,
		jwksLn:          jwksLn,
		healthLn:        healthLn,
		mappingReloader: mapReloader,
		publicServer: &http.Server{
			Handler:           NewPublicHandler(PublicConfig{IssuerURL: cfg.IssuerURL, WorkspaceOrigin: cfg.WorkspaceOrigin}),
			ReadHeaderTimeout: readHeaderTimeout,
		},
		jwksServer: &http.Server{
			Handler:           NewJWKSHandler(ring),
			ReadHeaderTimeout: readHeaderTimeout,
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: reloader.GetCertificate,
			},
		},
		healthServer: &http.Server{
			Handler:           NewHealthHandler(ready, metrics),
			ReadHeaderTimeout: readHeaderTimeout,
		},
		reloadEvery: cfg.ReloadInterval,
		logger:      logger,
	}, nil
}

func listenAll(ctx context.Context, pubAddr, jwksAddr, healthAddr string) (pub, jwks, health net.Listener, err error) {
	var lc net.ListenConfig
	pub, err = lc.Listen(ctx, "tcp", pubAddr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issuer: listen public: %w", err)
	}
	jwks, err = lc.Listen(ctx, "tcp", jwksAddr)
	if err != nil {
		_ = pub.Close()
		return nil, nil, nil, fmt.Errorf("issuer: listen jwks: %w", err)
	}
	health, err = lc.Listen(ctx, "tcp", healthAddr)
	if err != nil {
		_ = pub.Close()
		_ = jwks.Close()
		return nil, nil, nil, fmt.Errorf("issuer: listen health: %w", err)
	}
	return pub, jwks, health, nil
}

func (rt *Runtime) Serve(ctx context.Context) error {
	rt.logger.Info("issuer: serving",
		"public_addr", rt.PublicAddr,
		"jwks_addr", rt.JWKSAddr,
		"health_addr", rt.HealthAddr,
		"active_kid", rt.KeyRing.KeyID(),
	)
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return serveHTTP(gctx, rt.publicServer, rt.publicLn, false) })
	g.Go(func() error { return serveHTTP(gctx, rt.jwksServer, rt.jwksLn, true) })
	g.Go(func() error { return serveHTTP(gctx, rt.healthServer, rt.healthLn, false) })
	g.Go(func() error {
		rt.reloadLoop(gctx)
		return nil
	})
	return g.Wait()
}

func serveHTTP(ctx context.Context, srv *http.Server, ln net.Listener, useTLS bool) error {
	errCh := make(chan error, 1)
	go func() {
		if useTLS {
			errCh <- srv.ServeTLS(ln, "", "")
			return
		}
		errCh <- srv.Serve(ln)
	}()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (rt *Runtime) reloadLoop(ctx context.Context) {
	if rt.reloadEvery <= 0 {
		<-ctx.Done()
		return
	}
	ticker := time.NewTicker(rt.reloadEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rt.reloadOnce()
		}
	}
}

func (rt *Runtime) reloadOnce() {
	if _, err := rt.KeyRing.Reload(); err != nil {
		rt.Metrics.RecordReloadError()
		rt.logger.Error("issuer: signing key reload failed", "err", err)
	}
	if rt.mappingReloader != nil {
		if _, err := rt.mappingReloader.Reload(); err != nil {
			rt.Metrics.RecordMappingReloadError()
			rt.logger.Error("issuer: idp mapping reload failed", "err", err)
		}
	}
}

func Main(ctx context.Context, getenv func(string) string) int {
	cfg, err := ConfigFromEnv(getenv)
	if err != nil {
		slog.Error("issuer: configuration error", "err", err)
		return 2
	}
	rt, err := NewRuntime(ctx, cfg, nil, slog.Default())
	if err != nil {
		slog.Error("issuer: startup failed", "err", err)
		return 1
	}
	if err := rt.Serve(ctx); err != nil {
		slog.Error("issuer: server error", "err", err)
		return 1
	}
	return 0
}
