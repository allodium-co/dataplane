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
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/replay"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls"
	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	defaultSigningKeyDir  = "/etc/issuer/signing-key"
	defaultJWKSTLSDir     = "/etc/issuer/jwks-tls"
	defaultMappingFile    = "/etc/issuer/mapping/mapping.json"
	defaultPublicAddr     = ":8080"
	defaultJWKSAddr       = ":8443"
	defaultHealthAddr     = ":8081"
	defaultAdminAddr      = "127.0.0.1:8082"
	defaultReloadInterval      = 15 * time.Second
	defaultArmInterval         = 5 * time.Second
	defaultValkeyProbeInterval = 5 * time.Second
	readySignTimeout           = time.Second
	replayKeyPrefix            = "issuer:dpop:"
	shutdownGrace              = 15 * time.Second
	readHeaderTimeout          = 10 * time.Second
)

type MachineTokenConfig struct {
	Audience       string
	ServiceAccount string
	APIServer      string
	APICAFile      string
	APITokenFile   string
	Authenticator  MachineAuthenticator
}

func (c MachineTokenConfig) Enabled() bool {
	return c.Authenticator != nil || (c.Audience != "" && c.ServiceAccount != "")
}

type Config struct {
	IssuerURL           string
	WorkspaceOrigin     string
	WorkspaceID         string
	ToolsDomain         string
	InternalTokenURL    string
	SigningKeyDir       string
	SigningKeyFile      string
	JWKSTLSDir          string
	MappingFile         string
	ServiceAccountsFile string
	PublicAddr          string
	JWKSAddr            string
	HealthAddr          string
	AdminAddr           string
	Namespace           string
	PodName             string
	K8sAPIServer        string
	K8sCAFile           string
	K8sTokenFile        string
	EventRecorder       EventRecorder
	ReloadInterval      time.Duration
	ShutdownDelay       time.Duration
	ValkeyAddr          string
	ValkeyPassword      string
	ValkeyCAFile        string
	ValkeyDial          valkeytls.Dial
	IdP                 IdPConfig
	Machine             MachineTokenConfig
	ProofMaxAge         time.Duration
	ProofMaxFuture      time.Duration
	ProofsPerSubject    int
	Now                 func() time.Time
}

func ConfigFromEnv(getenv func(string) string) (Config, error) {
	apiServer, _ := inClusterAPIServer(getenv)
	cfg := Config{
		IssuerURL:           strings.TrimSpace(getenv("ISSUER_URL")),
		WorkspaceOrigin:     strings.TrimSpace(getenv("ISSUER_WORKSPACE_ORIGIN")),
		WorkspaceID:         strings.TrimSpace(getenv("ISSUER_WORKSPACE_ID")),
		ToolsDomain:         strings.TrimSpace(getenv("ISSUER_TOOLS_DOMAIN")),
		InternalTokenURL:    strings.TrimSpace(getenv("ISSUER_INTERNAL_TOKEN_URL")),
		SigningKeyDir:       envOrDefault(getenv, "ISSUER_SIGNING_KEY_DIR", defaultSigningKeyDir),
		SigningKeyFile:      envOrDefault(getenv, "ISSUER_SIGNING_KEY_FILE", signing.DefaultActiveKeyFile),
		JWKSTLSDir:          envOrDefault(getenv, "ISSUER_JWKS_TLS_DIR", defaultJWKSTLSDir),
		MappingFile:         envOrDefault(getenv, "ISSUER_MAPPING_FILE", defaultMappingFile),
		ServiceAccountsFile: strings.TrimSpace(getenv("ISSUER_SERVICE_ACCOUNTS_FILE")),
		PublicAddr:          envOrDefault(getenv, "ISSUER_PUBLIC_ADDR", defaultPublicAddr),
		JWKSAddr:            envOrDefault(getenv, "ISSUER_JWKS_ADDR", defaultJWKSAddr),
		HealthAddr:          envOrDefault(getenv, "ISSUER_HEALTH_ADDR", defaultHealthAddr),
		AdminAddr:           envOrDefault(getenv, "ISSUER_ADMIN_ADDR", defaultAdminAddr),
		Namespace:           strings.TrimSpace(getenv("ISSUER_NAMESPACE")),
		PodName:             strings.TrimSpace(getenv("ISSUER_POD_NAME")),
		K8sAPIServer:        apiServer,
		K8sCAFile:           strings.TrimSpace(getenv("ISSUER_K8S_CA_FILE")),
		K8sTokenFile:        strings.TrimSpace(getenv("ISSUER_K8S_TOKEN_FILE")),
		ReloadInterval:      defaultReloadInterval,
		ValkeyAddr:          strings.TrimSpace(getenv("ISSUER_VALKEY_ADDR")),
		ValkeyPassword:      getenv("ISSUER_VALKEY_PASSWORD"),
		ValkeyCAFile:        strings.TrimSpace(getenv("ISSUER_VALKEY_CA_FILE")),
		IdP:                 idpConfigFromEnv(getenv),
		Machine:             machineConfigFromEnv(getenv),
	}
	if err := parseOptionalEnvDurations(&cfg, getenv); err != nil {
		return Config{}, err
	}
	if err := validateConfig(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func machineConfigFromEnv(getenv func(string) string) MachineTokenConfig {
	aud := strings.TrimSpace(getenv("ISSUER_MACHINE_AUDIENCE"))
	sa := strings.TrimSpace(getenv("ISSUER_MACHINE_SERVICE_ACCOUNT"))
	if aud == "" && sa == "" {
		return MachineTokenConfig{}
	}
	apiServer, _ := inClusterAPIServer(getenv)
	return MachineTokenConfig{
		Audience:       aud,
		ServiceAccount: sa,
		APIServer:      apiServer,
		APICAFile:      defaultKubeAPICAFile,
		APITokenFile:   defaultKubeAPITokenFile,
	}
}

func idpConfigFromEnv(getenv func(string) string) IdPConfig {
	return IdPConfig{
		Issuer:        strings.TrimSpace(getenv("ISSUER_IDP_ISSUER")),
		ClientID:      strings.TrimSpace(getenv("ISSUER_IDP_CLIENT_ID")),
		ClientSecret:  getenv("ISSUER_IDP_CLIENT_SECRET"),
		CAFile:        strings.TrimSpace(getenv("ISSUER_IDP_CA_FILE")),
		ProxyURL:      strings.TrimSpace(getenv("ISSUER_IDP_PROXY_URL")),
		Preset:        strings.TrimSpace(getenv("ISSUER_IDP_PRESET")),
		HostedDomain:  strings.TrimSpace(getenv("ISSUER_IDP_HOSTED_DOMAIN")),
		SubjectClaim:  strings.TrimSpace(getenv("ISSUER_IDP_SUBJECT_CLAIM")),
		UsernameClaim: strings.TrimSpace(getenv("ISSUER_IDP_USERNAME_CLAIM")),
		GroupsClaim:   strings.TrimSpace(getenv("ISSUER_IDP_GROUPS_CLAIM")),
		Scopes:        strings.TrimSpace(getenv("ISSUER_IDP_SCOPES")),
	}
}

func parseOptionalEnvDurations(cfg *Config, getenv func(string) string) error {
	if err := parsePositiveDuration(getenv, "ISSUER_KEY_RELOAD_INTERVAL", &cfg.ReloadInterval); err != nil {
		return err
	}
	if err := parseNonNegativeDuration(getenv, "ISSUER_SHUTDOWN_DELAY", &cfg.ShutdownDelay); err != nil {
		return err
	}
	if err := parsePositiveDuration(getenv, "ISSUER_PROOF_MAX_AGE", &cfg.ProofMaxAge); err != nil {
		return err
	}
	if err := parsePositiveDuration(getenv, "ISSUER_PROOF_MAX_FUTURE", &cfg.ProofMaxFuture); err != nil {
		return err
	}
	if raw := strings.TrimSpace(getenv("ISSUER_PROOFS_PER_SUBJECT")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return fmt.Errorf("issuer: invalid ISSUER_PROOFS_PER_SUBJECT %q", raw)
		}
		cfg.ProofsPerSubject = n
	}
	return nil
}

func parsePositiveDuration(getenv func(string) string, key string, dst *time.Duration) error {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return fmt.Errorf("issuer: invalid %s %q", key, raw)
	}
	*dst = d
	return nil
}

func parseNonNegativeDuration(getenv func(string) string, key string, dst *time.Duration) error {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return fmt.Errorf("issuer: invalid %s %q", key, raw)
	}
	*dst = d
	return nil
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
	if err := validateHTTPSOrigin("ISSUER_WORKSPACE_ORIGIN", cfg.WorkspaceOrigin, true); err != nil {
		return err
	}
	if err := validateKernelOAuthConfig(cfg.ToolsDomain, cfg.InternalTokenURL); err != nil {
		return err
	}
	if cfg.AdminAddr != "" && !isLoopbackListenAddr(cfg.AdminAddr) {
		return fmt.Errorf("issuer: ISSUER_ADMIN_ADDR %q must bind a loopback address", cfg.AdminAddr)
	}
	if err := cfg.IdP.Validate(); err != nil {
		return err
	}
	if err := validateIdPDependencies(cfg); err != nil {
		return err
	}
	return validateMachineConfig(cfg)
}

var issuerServiceAccountUserPattern = regexp.MustCompile(`^system:serviceaccount:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?:[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

func validateMachineConfig(cfg Config) error {
	m := cfg.Machine
	if m.Authenticator == nil && m.Audience == "" && m.ServiceAccount == "" {
		return nil
	}
	if !tokenclaims.ValidAudience(tokenclaims.Audience(cfg.WorkspaceID)) {
		return errors.New("issuer: valid ISSUER_WORKSPACE_ID is required when machine tokens are enabled")
	}
	if m.Authenticator != nil {
		return nil
	}
	return validateMachineKubeConfig(m)
}

func validateMachineKubeConfig(m MachineTokenConfig) error {
	if m.Audience == "" || m.ServiceAccount == "" {
		return errors.New("issuer: ISSUER_MACHINE_AUDIENCE and ISSUER_MACHINE_SERVICE_ACCOUNT must be set together")
	}
	if !issuerServiceAccountUserPattern.MatchString(m.ServiceAccount) {
		return fmt.Errorf("issuer: invalid ISSUER_MACHINE_SERVICE_ACCOUNT %q", m.ServiceAccount)
	}
	if m.APIServer == "" {
		return errors.New("issuer: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are required when machine tokens are enabled")
	}
	return nil
}

func validateIdPDependencies(cfg Config) error {
	if !cfg.IdP.Enabled() {
		return nil
	}
	if !tokenclaims.ValidAudience(tokenclaims.Audience(cfg.WorkspaceID)) {
		return errors.New("issuer: valid ISSUER_WORKSPACE_ID is required when ISSUER_IDP_ISSUER is set")
	}
	if cfg.ValkeyAddr == "" {
		return errors.New("issuer: ISSUER_VALKEY_ADDR is required when ISSUER_IDP_ISSUER is set")
	}
	if cfg.ValkeyCAFile == "" && cfg.ValkeyDial == nil {
		return errors.New("issuer: ISSUER_VALKEY_CA_FILE is required when ISSUER_VALKEY_ADDR is set")
	}
	return nil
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

type serviceAccountReloader interface {
	Reload() (bool, error)
}

type Runtime struct {
	KeyRing                *signing.FileKeyRing
	Mapping                MappingStore
	ServiceAccounts        ServiceAccountStore
	Metrics                *Metrics
	SessionStore           *SessionStore
	ReplayStore            *replay.Store
	OAuth                  *OAuthService
	Machine                *MachineTokenService
	PublicAddr             string
	JWKSAddr               string
	HealthAddr             string
	AdminAddr              string
	publicLn               net.Listener
	jwksLn                 net.Listener
	healthLn               net.Listener
	adminLn                net.Listener
	publicServer           *http.Server
	jwksServer             *http.Server
	healthServer           *http.Server
	adminServer            *http.Server
	mappingReloader        mappingReloader
	serviceAccountReloader serviceAccountReloader
	rotationObserver       *RotationStateObserver
	reloadEvery            time.Duration
	shutdownDelay          time.Duration
	replayTTL              time.Duration
	draining               atomic.Bool
	logger                 *slog.Logger
}

func NewRuntime(ctx context.Context, cfg Config, mapping MappingStore, logger *slog.Logger) (*Runtime, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	metrics := NewMetrics(0)
	store, mapReloader, err := resolveMappingStore(cfg, mapping, metrics, logger)
	if err != nil {
		return nil, err
	}
	saStore, saReloader, err := resolveServiceAccountStore(cfg, metrics, logger)
	if err != nil {
		return nil, err
	}
	ring, rotObserver, err := loadSigningMaterial(cfg, metrics, logger)
	if err != nil {
		return nil, err
	}
	reloader, err := NewCertReloader(cfg.JWKSTLSDir, logger)
	if err != nil {
		return nil, err
	}
	return initRuntimeServices(ctx, cfg, ring, rotObserver, store, mapReloader, saStore, saReloader, metrics, reloader, logger)
}

func loadSigningMaterial(cfg Config, metrics *Metrics, logger *slog.Logger) (*signing.FileKeyRing, *RotationStateObserver, error) {
	ring, err := loadRing(cfg, metrics, logger)
	if err != nil {
		return nil, nil, err
	}
	rotObserver, err := loadRotationObserver(cfg, metrics, logger)
	if err != nil {
		return nil, nil, err
	}
	return ring, rotObserver, nil
}

func loadRotationObserver(cfg Config, metrics *Metrics, logger *slog.Logger) (*RotationStateObserver, error) {
	obs, initial, err := LoadRotationStateObserver(cfg.SigningKeyDir, func(state KeyRotationState) {
		metrics.RecordRotationState(state)
		logger.Warn("issuer: signing key rotation state updated",
			"step", string(state.LastStep),
			"phase", string(state.Phase),
			"active_kid", state.ActiveKID,
			"next_kid", state.NextKID,
			"previous_kid", state.PreviousKID,
			"at", state.LastStepAt,
		)
	})
	if err != nil {
		return nil, err
	}
	if initial != nil {
		metrics.RecordRotationState(*initial)
	}
	return obs, nil
}

func resolveServiceAccountStore(cfg Config, metrics *Metrics, logger *slog.Logger) (ServiceAccountStore, serviceAccountReloader, error) {
	if cfg.ServiceAccountsFile == "" {
		return DenyAllServiceAccountStore{}, nil, nil
	}
	store, err := LoadFileServiceAccountStore(cfg.ServiceAccountsFile, func(c ServiceAccountChange) {
		metrics.RecordServiceAccountsReload()
		logger.Info("issuer: service accounts reloaded", "accounts", c.Accounts)
	})
	if err != nil {
		return nil, nil, err
	}
	return store, store, nil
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

func initRuntimeServices(
	ctx context.Context,
	cfg Config,
	ring *signing.FileKeyRing,
	rotObserver *RotationStateObserver,
	mapping MappingStore,
	mapReloader mappingReloader,
	saStore ServiceAccountStore,
	saReloader serviceAccountReloader,
	metrics *Metrics,
	reloader *CertReloader,
	logger *slog.Logger,
) (*Runtime, error) {
	sessionStore, replayStore := buildValkeyStores(cfg)
	oauthSvc, err := buildOAuthService(cfg, ring, mapping, metrics, sessionStore, replayStore, logger)
	if err != nil {
		closeStores(sessionStore, replayStore)
		return nil, err
	}
	machineSvc, err := buildMachineTokenService(cfg, ring, mapping, saStore, logger)
	if err != nil {
		closeStores(sessionStore, replayStore)
		return nil, err
	}
	rt, err := bindRuntime(ctx, cfg, ring, rotObserver, mapping, mapReloader, saStore, saReloader, metrics, reloader, sessionStore, replayStore, oauthSvc, machineSvc, logger)
	if err != nil {
		closeStores(sessionStore, replayStore)
		return nil, err
	}
	return rt, nil
}

func buildMachineTokenService(
	cfg Config,
	ring *signing.FileKeyRing,
	mapping MappingStore,
	saStore ServiceAccountStore,
	logger *slog.Logger,
) (*MachineTokenService, error) {
	if !cfg.Machine.Enabled() {
		return nil, nil
	}
	auth := cfg.Machine.Authenticator
	if auth == nil {
		reviewer := NewKubeTokenReviewer(KubeReviewerConfig{
			APIServer:      cfg.Machine.APIServer,
			CAFile:         cfg.Machine.APICAFile,
			TokenFile:      cfg.Machine.APITokenFile,
			Audience:       cfg.Machine.Audience,
			ServiceAccount: cfg.Machine.ServiceAccount,
		})
		auth = NewCachedMachineAuthenticator(reviewer, cfg.Now, logger)
	}
	return NewMachineTokenService(MachineTokenServiceConfig{
		IssuerURL:   cfg.IssuerURL,
		WorkspaceID: cfg.WorkspaceID,
	}, ring, mapping, saStore, auth, cfg.Now, logger)
}

func buildValkeyStores(cfg Config) (*SessionStore, *replay.Store) {
	if cfg.ValkeyAddr == "" {
		return nil, nil
	}
	dial := cfg.ValkeyDial
	if dial == nil && cfg.ValkeyCAFile != "" {
		dial = valkeytls.NewDialer(cfg.ValkeyCAFile)
	}
	return NewSessionStore(cfg.ValkeyAddr, cfg.ValkeyPassword, dial),
		replay.New(cfg.ValkeyAddr, cfg.ValkeyPassword, replayKeyPrefix, dial)
}

func closeStores(sessionStore *SessionStore, replayStore *replay.Store) {
	if sessionStore != nil {
		_ = sessionStore.Close()
	}
	if replayStore != nil {
		_ = replayStore.Close()
	}
}

func buildOAuthService(
	cfg Config,
	ring *signing.FileKeyRing,
	mapping MappingStore,
	metrics *Metrics,
	sessionStore *SessionStore,
	replayStore *replay.Store,
	logger *slog.Logger,
) (*OAuthService, error) {
	if !oauthServiceEnabled(cfg, sessionStore, replayStore) {
		return nil, nil
	}
	upstream, err := buildUpstreamClient(cfg)
	if err != nil {
		return nil, err
	}
	auditor := NewBreakGlassAuditor(logger, metrics, resolveEventRecorder(cfg)).WithRefusalEventWindow(DefaultRefusalEventInterval, cfg.Now)
	if sessionStore != nil {
		auditor.WithRefusalEventLimiter(sessionStore)
	}
	return NewOAuthService(OAuthConfig{
		IssuerURL:        cfg.IssuerURL,
		WorkspaceOrigin:  cfg.WorkspaceOrigin,
		WorkspaceID:      cfg.WorkspaceID,
		ToolsDomain:      cfg.ToolsDomain,
		InternalTokenURL: cfg.InternalTokenURL,
		ProofMaxAge:      cfg.ProofMaxAge,
		ProofMaxFuture:   cfg.ProofMaxFuture,
		ProofsPerSubject: cfg.ProofsPerSubject,
		Auditor:          auditor,
		Metrics:          metrics,
	}, ring, mapping, sessionStore, replayStore, upstream, cfg.Now, logger)
}

func oauthServiceEnabled(cfg Config, sessionStore *SessionStore, replayStore *replay.Store) bool {
	if cfg.IdP.Enabled() {
		return true
	}
	return sessionStore != nil && replayStore != nil && tokenclaims.ValidAudience(tokenclaims.Audience(cfg.WorkspaceID))
}

func buildUpstreamClient(cfg Config) (UpstreamAuthenticator, error) {
	if !cfg.IdP.Enabled() {
		return nil, nil
	}
	return NewUpstreamOIDCClient(cfg.IdP, cfg.Now)
}

func resolveEventRecorder(cfg Config) EventRecorder {
	if cfg.EventRecorder != nil {
		return cfg.EventRecorder
	}
	if cfg.K8sAPIServer == "" || cfg.Namespace == "" {
		return nil
	}
	return NewK8sEventRecorder(K8sEventConfig{
		APIServer: cfg.K8sAPIServer,
		CAFile:    cfg.K8sCAFile,
		TokenFile: cfg.K8sTokenFile,
		Namespace: cfg.Namespace,
		PodName:   cfg.PodName,
	}, cfg.Now)
}

func loadRing(cfg Config, metrics *Metrics, logger *slog.Logger) (*signing.FileKeyRing, error) {
	ring, err := signing.LoadFileKeyRing(cfg.SigningKeyDir, cfg.SigningKeyFile, func(c signing.KeySetChange) {
		metrics.RecordKeySetChange(len(c.PublishedKIDs), time.Now())
		logger.Warn("issuer: signing key set changed",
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
	rotObserver *RotationStateObserver,
	mapping MappingStore,
	mapReloader mappingReloader,
	saStore ServiceAccountStore,
	saReloader serviceAccountReloader,
	metrics *Metrics,
	reloader *CertReloader,
	sessionStore *SessionStore,
	replayStore *replay.Store,
	oauthSvc *OAuthService,
	machineSvc *MachineTokenService,
	logger *slog.Logger,
) (*Runtime, error) {
	adminAddr := cfg.AdminAddr
	if adminAddr == "" {
		adminAddr = "127.0.0.1:0"
	}
	pubLn, jwksLn, healthLn, adminLn, err := listenAll(ctx, cfg.PublicAddr, cfg.JWKSAddr, cfg.HealthAddr, adminAddr)
	if err != nil {
		return nil, err
	}
	oauthCfg := applyOAuthDefaults(OAuthConfig{
		ProofMaxAge:    cfg.ProofMaxAge,
		ProofMaxFuture: cfg.ProofMaxFuture,
	})
	var machineHandler http.Handler
	if machineSvc != nil {
		machineHandler = machineSvc
	}
	rt := &Runtime{
		KeyRing:                ring,
		Mapping:                mapping,
		ServiceAccounts:        saStore,
		Metrics:                metrics,
		SessionStore:           sessionStore,
		ReplayStore:            replayStore,
		OAuth:                  oauthSvc,
		Machine:                machineSvc,
		PublicAddr:             pubLn.Addr().String(),
		JWKSAddr:               jwksLn.Addr().String(),
		HealthAddr:             healthLn.Addr().String(),
		AdminAddr:              adminLn.Addr().String(),
		publicLn:               pubLn,
		jwksLn:                 jwksLn,
		healthLn:               healthLn,
		adminLn:                adminLn,
		mappingReloader:        mapReloader,
		serviceAccountReloader: saReloader,
		rotationObserver:       rotObserver,
		reloadEvery:            cfg.ReloadInterval,
		shutdownDelay:          cfg.ShutdownDelay,
		replayTTL:              oauthCfg.ProofMaxAge + oauthCfg.ProofMaxFuture,
		logger:                 logger,
	}
	ready := NewReadinessCheck(ring, reloader, saStore, &rt.draining)
	rt.publicServer = &http.Server{
		Handler: withDrainCloseHeader(&rt.draining, NewPublicHandler(PublicConfig{
			IssuerURL:       cfg.IssuerURL,
			WorkspaceOrigin: cfg.WorkspaceOrigin,
			OAuth:           oauthSvc,
		})),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	rt.jwksServer = &http.Server{
		Handler:           withDrainCloseHeader(&rt.draining, NewInternalHandler(ring, oauthSvc, machineHandler)),
		ReadHeaderTimeout: readHeaderTimeout,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.GetCertificate,
		},
	}
	rt.healthServer = &http.Server{
		Handler:           NewHealthHandler(ready, metrics),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	rt.adminServer = &http.Server{
		Handler:           NewAdminHandler(oauthSvc),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	rt.probeValkeyOnce(ctx)
	return rt, nil
}

type loadedChecker interface {
	Loaded() bool
}

func NewReadinessCheck(ring signing.Signer, reloader *CertReloader, saStore ServiceAccountStore, draining *atomic.Bool) func(context.Context) bool {
	return func(ctx context.Context) bool {
		if draining != nil && draining.Load() {
			return false
		}
		if !canSignReady(ctx, ring) {
			return false
		}
		if reloader == nil || !reloader.Loaded() {
			return false
		}
		return serviceAccountsReady(saStore)
	}
}

func canSignReady(ctx context.Context, signer signing.Signer) bool {
	if signer == nil || signer.KeyID() == "" {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, readySignTimeout)
	defer cancel()
	tok, err := signer.SignJWT(probeCtx, map[string]any{"probe": "readyz"})
	return err == nil && tok != ""
}

func serviceAccountsReady(store ServiceAccountStore) bool {
	if store == nil {
		return false
	}
	if loader, ok := store.(loadedChecker); ok {
		return loader.Loaded()
	}
	return true
}

func listenAll(ctx context.Context, pubAddr, jwksAddr, healthAddr, adminAddr string) (pub, jwks, health, admin net.Listener, err error) {
	specs := []struct {
		name string
		addr string
	}{
		{"public", pubAddr},
		{"jwks", jwksAddr},
		{"health", healthAddr},
		{"admin", adminAddr},
	}
	var lc net.ListenConfig
	lns := make([]net.Listener, 0, len(specs))
	for _, s := range specs {
		ln, lErr := lc.Listen(ctx, "tcp", s.addr)
		if lErr != nil {
			for _, open := range lns {
				_ = open.Close()
			}
			return nil, nil, nil, nil, fmt.Errorf("issuer: listen %s: %w", s.name, lErr)
		}
		lns = append(lns, ln)
	}
	return lns[0], lns[1], lns[2], lns[3], nil
}

func (rt *Runtime) Serve(ctx context.Context) error {
	defer closeStores(rt.SessionStore, rt.ReplayStore)
	rt.logger.Info("issuer: serving",
		"public_addr", rt.PublicAddr,
		"jwks_addr", rt.JWKSAddr,
		"health_addr", rt.HealthAddr,
		"admin_addr", rt.AdminAddr,
		"active_kid", rt.KeyRing.KeyID(),
	)
	srvCtx, cancelSrv := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelSrv()
	go rt.coordinateDrain(ctx, srvCtx, cancelSrv)
	g, gctx := errgroup.WithContext(srvCtx)
	g.Go(func() error { return serveHTTP(gctx, rt.publicServer, rt.publicLn, false) })
	g.Go(func() error { return serveHTTP(gctx, rt.jwksServer, rt.jwksLn, true) })
	g.Go(func() error { return serveHTTP(gctx, rt.healthServer, rt.healthLn, false) })
	g.Go(func() error { return serveHTTP(gctx, rt.adminServer, rt.adminLn, false) })
	g.Go(func() error {
		rt.reloadLoop(gctx)
		return nil
	})
	if rt.SessionStore != nil {
		g.Go(func() error {
			rt.valkeyProbeLoop(gctx)
			return nil
		})
	}
	if rt.ReplayStore != nil {
		g.Go(func() error {
			rt.armLoop(gctx)
			return nil
		})
	}
	return g.Wait()
}

func (rt *Runtime) coordinateDrain(parentCtx, srvCtx context.Context, cancelSrv context.CancelFunc) {
	select {
	case <-parentCtx.Done():
	case <-srvCtx.Done():
		return
	}
	rt.draining.Store(true)
	if rt.shutdownDelay > 0 {
		timer := time.NewTimer(rt.shutdownDelay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-srvCtx.Done():
		}
	}
	cancelSrv()
}

func (rt *Runtime) valkeyProbeLoop(ctx context.Context) {
	rt.probeValkeyOnce(ctx)
	ticker := time.NewTicker(defaultValkeyProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rt.probeValkeyOnce(ctx)
		}
	}
}

func (rt *Runtime) probeValkeyOnce(ctx context.Context) {
	if rt.SessionStore == nil || rt.Metrics == nil {
		return
	}
	rt.Metrics.SetValkeyUp(rt.SessionStore.CheckReady(ctx) == nil)
}

func (rt *Runtime) armLoop(ctx context.Context) {
	rt.armOnce(ctx)
	ticker := time.NewTicker(defaultArmInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rt.armOnce(ctx)
		}
	}
}

func (rt *Runtime) armOnce(ctx context.Context) {
	if _, err := rt.ReplayStore.Arm(ctx, rt.replayTTL); err != nil && ctx.Err() == nil {
		rt.logger.Warn("issuer: replay store arm failed", "err", err)
	}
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
	rt.reloadSigningMaterial()
	if rt.mappingReloader != nil {
		if _, err := rt.mappingReloader.Reload(); err != nil {
			rt.Metrics.RecordMappingReloadError()
			rt.logger.Error("issuer: idp mapping reload failed", "err", err)
		}
	}
	if rt.serviceAccountReloader != nil {
		if _, err := rt.serviceAccountReloader.Reload(); err != nil {
			rt.Metrics.RecordServiceAccountsReloadError()
			rt.logger.Error("issuer: service accounts reload failed", "err", err)
		}
	}
}

func (rt *Runtime) reloadSigningMaterial() {
	if _, err := rt.KeyRing.Reload(); err != nil {
		rt.Metrics.RecordReloadError()
		rt.logger.Error("issuer: signing key reload failed", "err", err)
	}
	if rt.rotationObserver != nil {
		if _, err := rt.rotationObserver.Reload(); err != nil {
			rt.Metrics.RecordReloadError()
			rt.logger.Error("issuer: signing key rotation state reload failed", "err", err)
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
