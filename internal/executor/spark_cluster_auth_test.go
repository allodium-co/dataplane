package executor

// Tests for the Spark Connect gRPC auth wiring. A TenantSpec-identity-
// configured agent fronts the Spark Connect port with an Envoy jwt_authn sidecar
// (rebinding Spark to an internal loopback port); an agent with no identity
// renders the legacy no-auth config (gRPC exposed directly); and the fail-closed
// policy refuses to create an unauthenticated Spark Connect endpoint (with zero
// k8s calls) when auth is required. The identity source is the same
// TrinoJWT*/TenantSpec.identity.* data — one identity model across both engines.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

func sparkAuthCfg() Config {
	return Config{
		Namespace:                   "allodium-dataplane-compute",
		TenantID:                    "tenant-a",
		SparkImage:                  "spark:test",
		SparkServiceAccount:         "spark-sa",
		SparkExecutorServiceAccount: "spark-executor",
		SparkExecutorPriorityClass:  "allodium-spark-executor",
		TrinoJWTIssuer:              "https://kc/realms/tenant-a",
		TrinoJWTAudience:            "spark-tenant-a",
		TrinoJWTJWKS:                `{"keys":[` + authTestJWK + `]}`,
		S3CredentialsSecret:         testS3Creds,
		SparkEnabled:                true,
		SparkS3CredentialsSecret:    testSparkS3Creds,
		CatalogCredentialsSecret:    testCatalogCreds,
	}
}

func scPodSpec(t *testing.T, dep map[string]any) map[string]any {
	t.Helper()
	return dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
}

func scContainers(t *testing.T, dep map[string]any) []map[string]any {
	t.Helper()
	return scPodSpec(t, dep)["containers"].([]map[string]any)
}

func containerByName(containers []map[string]any, name string) map[string]any {
	for _, c := range containers {
		if c["name"] == name {
			return c
		}
	}
	return nil
}

func TestResolveSparkClusterAuth_Configured(t *testing.T) {
	e := newTestExecutor(sparkAuthCfg())
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		t.Fatal(err)
	}
	if !auth.enabled {
		t.Fatal("expected auth enabled when identity is configured")
	}
	if auth.spark.ListenPort != sparkConnectPort || auth.spark.UpstreamPort != sparkConnectInternalPort {
		t.Errorf("unexpected ports: listen=%d upstream=%d", auth.spark.ListenPort, auth.spark.UpstreamPort)
	}
}

func TestResolveSparkClusterAuth_Unconfigured(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "ns", SparkImage: "spark:test"})
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		t.Fatal(err)
	}
	if auth.enabled {
		t.Fatal("expected auth disabled when no identity configured")
	}
}

// TestBuildScConfigMap_EnvoyConfigWired verifies the auth path materialises the
// Envoy bootstrap and rebinds Spark Connect to the internal loopback port.
func TestBuildScConfigMap_EnvoyConfigWired(t *testing.T) {
	e := newTestExecutor(sparkAuthCfg())
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		t.Fatal(err)
	}
	c := domain.SparkClusterSpec{ID: "abc12345"}
	cm := e.buildScConfigMap(c, scShortName(c.ID)+"-conf", auth)
	data := cm["data"].(map[string]string)

	if !strings.Contains(data["spark-defaults.conf"], "spark.connect.grpc.binding.port=15003") {
		t.Errorf("spark-defaults.conf must rebind Spark Connect to the internal port:\n%s", data["spark-defaults.conf"])
	}
	envoy := data[sparkEnvoyConfigKey]
	if envoy == "" {
		t.Fatal("expected envoy.json in ConfigMap data")
	}
	var boot map[string]any
	if err := json.Unmarshal([]byte(envoy), &boot); err != nil {
		t.Fatalf("envoy.json is not valid JSON: %v", err)
	}
	for _, want := range []string{"jwt_authn", "https://kc/realms/tenant-a", "spark-tenant-a"} {
		if !strings.Contains(envoy, want) {
			t.Errorf("envoy.json missing %q", want)
		}
	}
}

// TestBuildScConfigMap_NoAuthWhenUnconfigured verifies the legacy path: no Envoy
// config and no rebind — Spark Connect comes up exactly as before.
func TestBuildScConfigMap_NoAuthWhenUnconfigured(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "ns", SparkImage: "spark:test"})
	c := domain.SparkClusterSpec{ID: "abc12345"}
	cm := e.buildScConfigMap(c, scShortName(c.ID)+"-conf", sparkClusterAuth{})
	data := cm["data"].(map[string]string)
	if _, ok := data[sparkEnvoyConfigKey]; ok {
		t.Error("no-auth path must not emit an envoy.json key")
	}
	if strings.Contains(data["spark-defaults.conf"], "spark.connect.grpc.binding.port") {
		t.Errorf("no-auth path must not rebind the Spark Connect port:\n%s", data["spark-defaults.conf"])
	}
}

// TestBuildScDeployment_AuthProxySidecar verifies the auth path adds the Envoy
// sidecar owning the exposed "grpc" port, rebinds the Spark container to the
// internal port, and mounts the Envoy config.
func TestBuildScDeployment_AuthProxySidecar(t *testing.T) {
	e := newTestExecutor(sparkAuthCfg())
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		t.Fatal(err)
	}
	c := domain.SparkClusterSpec{ID: "abc12345"}
	pre := scShortName(c.ID)
	dep := e.buildScDeployment(c, pre, pre+"-conf", auth)
	containers := scContainers(t, dep)

	proxy := containerByName(containers, "auth-proxy")
	if proxy == nil {
		t.Fatal("expected an auth-proxy sidecar container when auth is enabled")
	}
	proxyPort := proxy["ports"].([]map[string]any)[0]
	if proxyPort["name"] != "grpc" || proxyPort["containerPort"] != sparkConnectPort {
		t.Errorf("auth-proxy must own the exposed grpc port: %v", proxyPort)
	}
	spark := containerByName(containers, pre)
	sparkPort := spark["ports"].([]map[string]any)[0]
	if sparkPort["name"] == "grpc" {
		t.Error("spark container must not keep the exposed 'grpc' port name under auth")
	}
	if sparkPort["containerPort"] != sparkConnectInternalPort {
		t.Errorf("spark container must bind the internal port %d, got %v", sparkConnectInternalPort, sparkPort["containerPort"])
	}
	// The Spark container's own readiness/liveness probes must target the
	// sidecar-exposed port (sparkConnectPort), never the auth-conditional
	// internal port (sparkConnectInternalPort) — that internal port is exactly
	// what the compute umbrella's spark-connect-internal-port NetworkPolicy
	// blocks from cross-pod ingress, and
	// kubelet-sourced probe traffic crosses that same boundary under
	// policy-enforcing CNIs. Probing sparkConnectPort instead relies on the pod's
	// shared network namespace: it only succeeds once the auth-proxy sidecar is
	// actually listening, so it doubles as "is the auth-enforced path up".
	readiness := spark["readinessProbe"].(map[string]any)["tcpSocket"].(map[string]any)
	if readiness["port"] != sparkConnectPort {
		t.Errorf("spark container readinessProbe must target sparkConnectPort (%d), got %v", sparkConnectPort, readiness["port"])
	}
	liveness := spark["livenessProbe"].(map[string]any)["tcpSocket"].(map[string]any)
	if liveness["port"] != sparkConnectPort {
		t.Errorf("spark container livenessProbe must target sparkConnectPort (%d), got %v", sparkConnectPort, liveness["port"])
	}
	// Envoy runs without hot restart: its abstract unix sockets are reachable
	// from the driver's code, which could stop the sidecar or take its listen
	// socket through them.
	if args, _ := proxy["args"].([]string); !slices.Contains(args, "--disable-hot-restart") {
		t.Errorf("auth-proxy must run Envoy with --disable-hot-restart: %v", proxy["args"])
	}
	mounts := proxy["volumeMounts"].([]map[string]any)
	if mounts[0]["mountPath"] != sparkEnvoyConfigPath || mounts[0]["subPath"] != sparkEnvoyConfigKey {
		t.Errorf("auth-proxy must mount the Envoy config at %s: %v", sparkEnvoyConfigPath, mounts[0])
	}
	proxyLimits := proxy["resources"].(map[string]any)["limits"].(map[string]any)
	if proxyLimits["cpu"] != "200m" {
		t.Errorf("auth-proxy CPU limit = %v, want 200m", proxyLimits["cpu"])
	}
}

// TestBuildScDeployment_NoSidecarWhenUnconfigured verifies the legacy path keeps a
// single container that directly exposes the "grpc" port (unchanged rendering).
func TestBuildScDeployment_NoSidecarWhenUnconfigured(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "ns", SparkImage: "spark:test", SparkServiceAccount: "spark-sa"})
	c := domain.SparkClusterSpec{ID: "abc12345"}
	pre := scShortName(c.ID)
	dep := e.buildScDeployment(c, pre, pre+"-conf", sparkClusterAuth{})
	containers := scContainers(t, dep)
	if len(containers) != 1 {
		t.Fatalf("no-auth path must render exactly one container, got %d", len(containers))
	}
	port := containers[0]["ports"].([]map[string]any)[0]
	if port["name"] != "grpc" || port["containerPort"] != sparkConnectPort {
		t.Errorf("no-auth spark container must expose the grpc port directly: %v", port)
	}
}

// TestEnsureSparkClusterRunning_FailClosed_NoK8sCalls verifies that when
// RequireSparkClusterAuth is set but no identity is configured, cluster creation
// is refused before any k8s call — mirroring the T2/T9 zero-k8s-on-reject rule.
func TestEnsureSparkClusterRunning_FailClosed_NoK8sCalls(t *testing.T) {
	fake := &recordingK8s{}
	cfg := Config{Namespace: "ns", SparkEnabled: true, SparkImage: "spark:test", RequireSparkClusterAuth: true}
	e := newWithClient(cfg, fake)

	err := admitted(e).EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
	if err == nil || !strings.Contains(err.Error(), "auth required") {
		t.Fatalf("expected fail-closed auth error, got %v", err)
	}
	if len(fake.posts) != 0 || len(fake.deletes) != 0 || len(fake.patches) != 0 {
		t.Errorf("fail-closed must produce zero k8s calls: posts=%v deletes=%v patches=%v", fake.posts, fake.deletes, fake.patches)
	}
}

// TestEnsureSparkClusterRunning_AuthConfigured_Succeeds is the happy path: a valid
// same-tenant identity lets the Spark cluster be created with the auth sidecar.
func TestEnsureSparkClusterRunning_AuthConfigured_Succeeds(t *testing.T) {
	fake := &recordingK8s{}
	e := admitted(newWithClient(sparkAuthCfg(), fake))
	if err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1", TenantID: "tenant-a"}); err != nil {
		t.Fatalf("configured-auth spark cluster should be created: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("expected k8s POSTs to create the spark cluster")
	}
}

// sparkAuthURICfg is sparkAuthCfg with a live JWKS URI instead of static keys,
// the shape every jwks_uri install delivers.
func sparkAuthURICfg() Config {
	cfg := sparkAuthCfg()
	cfg.TrinoJWTJWKS = ""
	cfg.TrinoJWTJWKSURI = authTestJWKSURI
	return cfg
}

// envoyProvider parses an Envoy bootstrap and returns its jwt_authn provider.
func envoyProvider(t *testing.T, envoyConfig string) map[string]any {
	t.Helper()
	var boot map[string]any
	if err := json.Unmarshal([]byte(envoyConfig), &boot); err != nil {
		t.Fatalf("envoy.json is not valid JSON: %v", err)
	}
	hcm := boot["static_resources"].(map[string]any)["listeners"].([]any)[0].(map[string]any)["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	return hcm["http_filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)["providers"].(map[string]any)["tenant"].(map[string]any)
}

// TestEnsureSparkClusterRunning_URIOnly_RequireAuth_Succeeds verifies a
// URI-only identity (jwks_uri set, no static jwks) counts as configured for
// Spark: with RequireSparkClusterAuth on, the cluster is created rather than
// refused, and the sidecar fetches keys live (remote_jwks) instead of inlining
// them.
func TestEnsureSparkClusterRunning_URIOnly_RequireAuth_Succeeds(t *testing.T) {
	cfg := sparkAuthURICfg()
	cfg.RequireSparkClusterAuth = true
	fake := &recordingK8s{}
	e := admitted(newWithClient(cfg, fake))
	if err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1", TenantID: "tenant-a"}); err != nil {
		t.Fatalf("URI-only identity must satisfy RequireSparkClusterAuth: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("expected k8s POSTs to create the spark cluster")
	}

	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		t.Fatal(err)
	}
	if !auth.enabled {
		t.Fatal("expected Spark auth enabled for a URI-only identity")
	}
	provider := envoyProvider(t, auth.spark.EnvoyConfig)
	remote, ok := provider["remote_jwks"].(map[string]any)
	if !ok {
		t.Fatalf("expected remote_jwks in the jwt_authn provider: %v", provider)
	}
	if uri := remote["http_uri"].(map[string]any)["uri"]; uri != authTestJWKSURI {
		t.Errorf("remote_jwks uri = %v, want %s", uri, authTestJWKSURI)
	}
	if _, ok := provider["local_jwks"]; ok {
		t.Error("URI-only identity must not render local_jwks")
	}
}

// TestResolveSparkClusterAuth_PartialIdentityRejected verifies an identity
// with a key source but no audience fails rather than starting an
// unauthenticated or unpinned endpoint, as resolveWarehouseAuth does.
func TestResolveSparkClusterAuth_PartialIdentityRejected(t *testing.T) {
	cfg := sparkAuthURICfg()
	cfg.TrinoJWTAudience = ""
	if _, err := newTestExecutor(cfg).resolveSparkClusterAuth(); err == nil || !strings.Contains(err.Error(), "audience is required") {
		t.Fatalf("expected audience error, got %v", err)
	}
}

// TestBuildScDeployment_JWKSCABundle verifies the auth-proxy's JWKS fetch
// trusts the Envoy image's system roots plus the control-plane CA bundle
// exactly when the sidecar fetches JWKS live and a CA Secret is configured: an
// init container on the auth-proxy's image merges them into an emptyDir the
// auth-proxy mounts read-only, and Envoy's trusted_ca names the merged file.
// None of it appears in static mode or without a Secret, and the Spark
// container never sees any of it. Without a Secret the fetch trusts the
// Envoy image's system bundle directly.
func TestBuildScDeployment_JWKSCABundle(t *testing.T) {
	const merged = sparkJWKSCADir + "/" + jwksCAMergedFile
	withCA := func(cfg Config, name, key string) Config {
		cfg.TrinoJWTJWKSCASecretName = name
		cfg.TrinoJWTJWKSCASecretKey = key
		return cfg
	}
	both := sparkAuthCfg()
	both.TrinoJWTJWKSURI = authTestJWKSURI
	pinnedProxy := withCA(sparkAuthURICfg(), "cp-ca", "ca.crt")
	pinnedProxy.SparkAuthProxyImage = "registry.example.com/envoy:mirrored"
	tests := []struct {
		name      string
		cfg       Config
		wantName  string
		wantKey   string // "" means no init container, volume or mount
		wantTrust string // trusted_ca filename; "" means no fetch cluster (static mode)
	}{
		{name: "uri mode with secret and key", cfg: withCA(sparkAuthURICfg(), "cp-ca", "bundle.pem"), wantName: "cp-ca", wantKey: "bundle.pem", wantTrust: merged},
		{name: "uri mode with secret defaults key", cfg: withCA(sparkAuthURICfg(), "cp-ca", ""), wantName: "cp-ca", wantKey: defaultJWKSCASecretKey, wantTrust: merged},
		{name: "uri wins over static jwks", cfg: withCA(both, "cp-ca", "ca.crt"), wantName: "cp-ca", wantKey: "ca.crt", wantTrust: merged},
		{name: "overridden auth-proxy image", cfg: pinnedProxy, wantName: "cp-ca", wantKey: "ca.crt", wantTrust: merged},
		{name: "uri mode without secret", cfg: sparkAuthURICfg(), wantTrust: imageSystemBundle},
		{name: "uri mode key without secret", cfg: withCA(sparkAuthURICfg(), "", "bundle.pem"), wantTrust: imageSystemBundle},
		{name: "static mode with secret", cfg: withCA(sparkAuthCfg(), "cp-ca", "ca.crt")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestExecutor(tt.cfg)
			auth, err := e.resolveSparkClusterAuth()
			if err != nil {
				t.Fatal(err)
			}
			c := domain.SparkClusterSpec{ID: "abc12345"}
			pre := scShortName(c.ID)
			dep := e.buildScDeployment(c, pre, pre+"-conf", auth)
			podSpec := scPodSpec(t, dep)
			if tt.wantTrust == "" {
				if strings.Contains(auth.spark.EnvoyConfig, "trusted_ca") {
					t.Error("static mode must not render a JWKS fetch cluster")
				}
			} else if !strings.Contains(auth.spark.EnvoyConfig, `"filename": "`+tt.wantTrust+`"`) {
				t.Errorf("envoy.json must trust %s:\n%s", tt.wantTrust, auth.spark.EnvoyConfig)
			}

			if tt.wantKey == "" {
				assertNoJWKSCATrust(t, podSpec)
				return
			}
			assertJWKSCATrust(t, podSpec, "auth-proxy", sparkJWKSCADir, tt.wantName, tt.wantKey)
			if img := podSpec["initContainers"].([]map[string]any)[0]["image"]; img != e.sparkAuthProxyImage() {
				t.Errorf("init container image = %v, want the auth-proxy image %q", img, e.sparkAuthProxyImage())
			}
			if m := findNamed(containerByName(scContainers(t, dep), pre)["volumeMounts"].([]map[string]any), jwksCAMergedVolumeName); m != nil {
				t.Errorf("the Spark container must never mount the trust file: %v", m)
			}
		})
	}
}

// TestBuildScDeployment_NoCAWhenAuthOff verifies a configured CA Secret alone
// changes nothing on the legacy no-auth path.
func TestBuildScDeployment_NoCAWhenAuthOff(t *testing.T) {
	cfg := Config{Namespace: "ns", SparkImage: "spark:test", TrinoJWTJWKSCASecretName: "cp-ca"}
	e := newTestExecutor(cfg)
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		t.Fatal(err)
	}
	c := domain.SparkClusterSpec{ID: "abc12345"}
	pre := scShortName(c.ID)
	dep := e.buildScDeployment(c, pre, pre+"-conf", auth)
	assertNoJWKSCATrust(t, scPodSpec(t, dep))
}

// TestSparkAuthProxyImage_DefaultAndOverride verifies the sidecar image falls back
// to the pinned default and honours an override.
func TestSparkAuthProxyImage_DefaultAndOverride(t *testing.T) {
	if img := newTestExecutor(Config{}).sparkAuthProxyImage(); img != defaultSparkAuthProxyImage {
		t.Errorf("expected default image %q, got %q", defaultSparkAuthProxyImage, img)
	}
	custom := "registry.example.com/envoy:pinned"
	if img := newTestExecutor(Config{SparkAuthProxyImage: custom}).sparkAuthProxyImage(); img != custom {
		t.Errorf("expected override image %q, got %q", custom, img)
	}
	if !strings.Contains(defaultSparkAuthProxyImage, "@sha256:") {
		t.Errorf("default Spark auth proxy image %q must be pinned by digest", defaultSparkAuthProxyImage)
	}
}
