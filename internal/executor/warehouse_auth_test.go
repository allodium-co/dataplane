package executor

// Tests for query-path JWT auth wiring: a TenantSpec-identity-configured agent
// renders the correct Trino JWT authenticator config into the warehouse
// ConfigMap and mounts the JWKS file; an agent with no identity renders the
// legacy no-auth config; and the fail-closed policy refuses to create an
// unauthenticated warehouse (with zero k8s calls) when auth is required.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

const authTestJWK = `{"kty":"RSA","use":"sig","kid":"k1","alg":"RS256","n":"abc","e":"AQAB"}`

func authCfg(tenantID string) Config {
	return Config{
		Namespace:        "allodium-dataplane-compute",
		TenantID:         tenantID,
		TrinoImage:       "trino:test",
		SparkImage:       "spark:test",
		TrinoJWTIssuer:   "https://kc/realms/" + tenantID,
		TrinoJWTAudience: "trino-" + tenantID,
		TrinoJWTJWKS:     `{"keys":[` + authTestJWK + `]}`,
	}
}

// configMapData extracts the ConfigMap "data" map from a built resource.
func configMapData(t *testing.T, cm map[string]any) map[string]string {
	t.Helper()
	raw, ok := cm["data"].(map[string]string)
	if !ok {
		t.Fatalf("configmap data is not map[string]string: %T", cm["data"])
	}
	return raw
}

func TestBuildWhConfigMap_JWTAuthWired(t *testing.T) {
	e := newTestExecutor(authCfg("tenant-a"))
	auth, err := e.resolveWarehouseAuth("wh-abc12345")
	if err != nil {
		t.Fatal(err)
	}
	if !auth.enabled {
		t.Fatal("expected auth enabled when identity is configured")
	}
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
	cm := e.buildWhConfigMap(spec, whShortName(spec.ID), "cm", auth)
	data := configMapData(t, cm)

	cfg := data["config.properties"]
	for _, want := range []string{
		"http-server.authentication.type=JWT",
		"http-server.authentication.jwt.key-file=" + jwtKeyFilePath,
		"http-server.authentication.jwt.required-issuer=https://kc/realms/tenant-a",
		"http-server.authentication.jwt.required-audience=trino-tenant-a",
		"internal-communication.shared-secret=",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config.properties missing %q:\n%s", want, cfg)
		}
	}

	// The JWKS document must be present as a data key and be a valid key set.
	jwks := data[jwksConfigKey]
	if jwks == "" {
		t.Fatal("expected jwks.json in ConfigMap data")
	}
	var parsed struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(jwks), &parsed); err != nil || len(parsed.Keys) != 1 {
		t.Fatalf("jwks.json is not a valid single-key JWKS: err=%v\n%s", err, jwks)
	}
}

func TestBuildWhCoordDeployment_MountsJWKS(t *testing.T) {
	e := newTestExecutor(authCfg("tenant-a"))
	auth, err := e.resolveWarehouseAuth("wh-abc12345")
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
	dep := e.buildWhCoordDeployment(spec, whShortName(spec.ID), "cm", auth)

	// Walk into spec.template.spec.containers[0].volumeMounts and assert the JWKS
	// file is mounted at the key-file path.
	mounts := coordVolumeMounts(t, dep)
	found := false
	for _, m := range mounts {
		if m["mountPath"] == jwtKeyFilePath && m["subPath"] == jwksConfigKey {
			found = true
		}
	}
	if !found {
		t.Errorf("coordinator deployment does not mount JWKS at %s: %v", jwtKeyFilePath, mounts)
	}
}

func coordVolumeMounts(t *testing.T, dep map[string]any) []map[string]any {
	t.Helper()
	spec := dep["spec"].(map[string]any)
	tmpl := spec["template"].(map[string]any)
	podSpec := tmpl["spec"].(map[string]any)
	containers := podSpec["containers"].([]map[string]any)
	return containers[0]["volumeMounts"].([]map[string]any)
}

// TestBuildWhConfigMap_NoAuthWhenUnconfigured verifies the legacy path: an agent
// with no identity renders no JWT auth properties and no jwks file — Trino comes
// up exactly as before (backward compatible for dev clusters).
func TestBuildWhConfigMap_NoAuthWhenUnconfigured(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "ns", TenantID: "tenant-a", TrinoImage: "trino:test"})
	auth, err := e.resolveWarehouseAuth("wh-abc12345")
	if err != nil {
		t.Fatal(err)
	}
	if auth.enabled {
		t.Fatal("expected auth disabled when no identity configured")
	}
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
	data := configMapData(t, e.buildWhConfigMap(spec, whShortName(spec.ID), "cm", auth))
	if strings.Contains(data["config.properties"], "authentication") {
		t.Errorf("no-auth path must not emit authentication config:\n%s", data["config.properties"])
	}
	if _, ok := data[jwksConfigKey]; ok {
		t.Error("no-auth path must not emit a jwks.json key")
	}
}

// TestEnsureWarehouseRunning_FailClosed_NoK8sCalls verifies that when
// RequireWarehouseAuth is set but no identity is configured, warehouse creation
// is refused before any k8s call — mirroring the T2/T9 zero-k8s-on-reject rule.
func TestEnsureWarehouseRunning_FailClosed_NoK8sCalls(t *testing.T) {
	fake := &recordingK8s{}
	cfg := Config{Namespace: "ns", TenantID: "tenant-a", TrinoImage: "trino:test", RequireWarehouseAuth: true}
	e := newWithClient(cfg, fake)

	spec := domain.WarehouseSpec{ID: "wh-1", Name: "w", Profile: "s", HeapSizeGb: 2, TenantID: "tenant-a"}
	err := e.EnsureWarehouseRunning(context.Background(), spec)
	if err == nil || !strings.Contains(err.Error(), "auth required") {
		t.Fatalf("expected fail-closed auth error, got %v", err)
	}
	if len(fake.posts) != 0 || len(fake.deletes) != 0 || len(fake.patches) != 0 {
		t.Errorf("fail-closed must produce zero k8s calls: posts=%v deletes=%v patches=%v", fake.posts, fake.deletes, fake.patches)
	}
}

// TestEnsureWarehouseRunning_AuthConfigured_Succeeds is the happy path: a valid
// same-tenant identity lets the warehouse be created (with JWT auth wired in).
func TestEnsureWarehouseRunning_AuthConfigured_Succeeds(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(authCfg("tenant-a"), fake)
	spec := domain.WarehouseSpec{ID: "wh-1", Name: "w", Profile: "s", HeapSizeGb: 2, TenantID: "tenant-a"}
	if err := e.EnsureWarehouseRunning(context.Background(), spec); err != nil {
		t.Fatalf("configured-auth warehouse should be created: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("expected k8s POSTs to create the warehouse")
	}
}

// TestResolveWarehouseAuth_BareKeyArray verifies the JWKS input can be a bare
// key array (not only a full {"keys":[…]} document).
func TestResolveWarehouseAuth_BareKeyArray(t *testing.T) {
	cfg := authCfg("tenant-a")
	cfg.TrinoJWTJWKS = `[` + authTestJWK + `]`
	e := newTestExecutor(cfg)
	auth, err := e.resolveWarehouseAuth("wh-1")
	if err != nil {
		t.Fatal(err)
	}
	if !auth.enabled || auth.trino.JWKSFile == "" {
		t.Error("bare key array should still produce enabled auth with a JWKS file")
	}
}

// TestInternalSharedSecret_StableAndScoped verifies the internal secret is
// deterministic (no ConfigMap churn across reconciles) and differs per warehouse.
func TestInternalSharedSecret_StableAndScoped(t *testing.T) {
	a1 := internalSharedSecret("t", "wh-1")
	a2 := internalSharedSecret("t", "wh-1")
	b := internalSharedSecret("t", "wh-2")
	if a1 != a2 {
		t.Error("shared secret must be stable across calls")
	}
	if a1 == b {
		t.Error("shared secret must differ per warehouse")
	}
}
