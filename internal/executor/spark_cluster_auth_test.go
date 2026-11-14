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
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

func sparkAuthCfg() Config {
	return Config{
		Namespace:           "allodium-dataplane-compute",
		TenantID:            "tenant-a",
		SparkImage:          "spark:test",
		SparkServiceAccount: "spark-sa",
		TrinoJWTIssuer:      "https://kc/realms/tenant-a",
		TrinoJWTAudience:    "spark-tenant-a",
		TrinoJWTJWKS:        `{"keys":[` + authTestJWK + `]}`,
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
	// The sidecar owns the "grpc" port the Service targets, on the exposed port.
	proxyPort := proxy["ports"].([]map[string]any)[0]
	if proxyPort["name"] != "grpc" || proxyPort["containerPort"] != sparkConnectPort {
		t.Errorf("auth-proxy must own the exposed grpc port: %v", proxyPort)
	}
	// The Spark container must be rebound off the "grpc" name to the internal port.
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
	// The Envoy config must be mounted into the sidecar.
	mounts := proxy["volumeMounts"].([]map[string]any)
	if mounts[0]["mountPath"] != sparkEnvoyConfigPath || mounts[0]["subPath"] != sparkEnvoyConfigKey {
		t.Errorf("auth-proxy must mount the Envoy config at %s: %v", sparkEnvoyConfigPath, mounts[0])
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
	cfg := Config{Namespace: "ns", SparkImage: "spark:test", RequireSparkClusterAuth: true}
	e := newWithClient(cfg, fake)

	err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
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
	e := newWithClient(sparkAuthCfg(), fake)
	if err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1", TenantID: "tenant-a"}); err != nil {
		t.Fatalf("configured-auth spark cluster should be created: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("expected k8s POSTs to create the spark cluster")
	}
}

// TestResolveSparkClusterAuth_URIOnly_Unconfigured verifies that a URI-only identity
// (TRINO_JWT_JWKS_URI set, no static TRINO_JWT_JWKS) leaves Spark Connect auth
// disabled — Envoy's local_jwks cannot use a live endpoint, so no sidecar is wired.
func TestResolveSparkClusterAuth_URIOnly_Unconfigured(t *testing.T) {
	cfg := Config{
		Namespace:        "ns",
		TenantID:         "tenant-a",
		SparkImage:       "spark:test",
		TrinoJWTIssuer:   "https://kc/realms/tenant-a",
		TrinoJWTAudience: "spark-tenant-a",
		TrinoJWTJWKSURI:  authTestJWKSURI,
	}
	e := newTestExecutor(cfg)
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		t.Fatal(err)
	}
	if auth.enabled {
		t.Error("Spark auth must be disabled when only a JWKS URI is configured (no embedded static keys)")
	}
}

// TestResolveSparkClusterAuth_URIOnly_FailClosed verifies that when
// RequireSparkClusterAuth is true and only a JWKS URI is configured (no embedded
// static keys), Spark cluster creation is refused — same fail-closed guarantee as
// when no identity is configured at all.
func TestResolveSparkClusterAuth_URIOnly_FailClosed(t *testing.T) {
	cfg := Config{
		Namespace:               "ns",
		TenantID:                "tenant-a",
		SparkImage:              "spark:test",
		TrinoJWTIssuer:          "https://kc/realms/tenant-a",
		TrinoJWTAudience:        "spark-tenant-a",
		TrinoJWTJWKSURI:         authTestJWKSURI,
		RequireSparkClusterAuth: true,
	}
	e := newTestExecutor(cfg)
	_, err := e.resolveSparkClusterAuth()
	if err == nil || !strings.Contains(err.Error(), "auth required") {
		t.Fatalf("expected fail-closed auth error, got %v", err)
	}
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
}
