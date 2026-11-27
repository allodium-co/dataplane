package executor

// Tests for query-path JWT auth wiring: a TenantSpec-identity-configured agent
// renders the correct Trino JWT authenticator config into the warehouse
// ConfigMap and mounts one PEM file per signing key; an agent with no identity renders the
// legacy no-auth config; and the fail-closed policy refuses to create an
// unauthenticated warehouse (with zero k8s calls) when auth is required.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

const authTestJWK = `{"kty":"RSA","use":"sig","kid":"k1","alg":"RS256","n":"abc","e":"AQAB"}`

const authTestJWKSURI = "https://kc/realms/tenant-a/protocol/openid-connect/certs"

func authCfg() Config {
	return Config{
		Namespace:        "allodium-dataplane-compute",
		TenantID:         "tenant-a",
		TrinoImage:       "trino:test",
		SparkImage:       "spark:test",
		TrinoJWTIssuer:   "https://kc/realms/tenant-a",
		TrinoJWTAudience: "trino-tenant-a",
		TrinoJWTJWKS:     `{"keys":[` + authTestJWK + `]}`,

		S3CredentialsSecret: testS3Creds,

		CatalogCredentialsSecret: testCatalogCreds,
	}
}

// authURICfg returns a Config with a live JWKS URI instead of embedded static keys.
// Mirrors authCfg but wires TRINO_JWT_JWKS_URI rather than TRINO_JWT_JWKS.
func authURICfg() Config {
	return Config{
		Namespace:        "allodium-dataplane-compute",
		TenantID:         "tenant-a",
		TrinoImage:       "trino:test",
		SparkImage:       "spark:test",
		TrinoJWTIssuer:   "https://kc/realms/tenant-a",
		TrinoJWTAudience: "trino-tenant-a",
		TrinoJWTJWKSURI:  authTestJWKSURI,

		S3CredentialsSecret: testS3Creds,

		CatalogCredentialsSecret: testCatalogCreds,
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
	e := newTestExecutor(authCfg())
	auth, err := e.resolveWarehouseAuth()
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
		"http-server.authentication.jwt.key-file=/etc/trino/jwt/${KID}.pem\n",
		"http-server.authentication.jwt.required-issuer=https://kc/realms/tenant-a",
		"http-server.authentication.jwt.required-audience=trino-tenant-a",
		"internal-communication.shared-secret=",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config.properties missing %q:\n%s", want, cfg)
		}
	}

	// The signing key must be present as `<kid>.pem` holding a PKIX public key —
	// never the JWKS document, which Trino misreads as an HMAC secret (ALL-170).
	if !strings.HasPrefix(data["k1.pem"], "-----BEGIN PUBLIC KEY-----\n") {
		t.Fatalf("expected k1.pem PUBLIC KEY in ConfigMap data, got %q", data["k1.pem"])
	}
	if _, ok := data["jwks.json"]; ok {
		t.Error("static mode must not emit a jwks.json key")
	}
}

// TestBuildWhResources_RealmJWKS_PerKidPEM mirrors the live Keycloak realm JWKS
// (one RS256 sig key, one RSA-OAEP enc key, multiple sig keys out of order):
// only signing keys are rendered, each as its own ConfigMap key and coordinator
// mount under /etc/trino/jwt, in sorted order.
func TestBuildWhResources_RealmJWKS_PerKidPEM(t *testing.T) {
	cfg := authCfg()
	cfg.TrinoJWTJWKS = `{"keys":[` +
		`{"kty":"RSA","use":"sig","kid":"zz-sig","alg":"RS256","n":"abc","e":"AQAB","x5c":["x"]},` +
		`{"kty":"RSA","use":"enc","kid":"enc-1","alg":"RSA-OAEP","n":"abc","e":"AQAB","x5c":["x"]},` +
		`{"kty":"RSA","kid":"aa-sig","n":"abd","e":"AQAB"}]}`
	e := newTestExecutor(cfg)
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
	data := configMapData(t, e.buildWhConfigMap(spec, whShortName(spec.ID), "cm", auth))
	var pemKeys []string
	for k := range data {
		if strings.HasSuffix(k, ".pem") {
			pemKeys = append(pemKeys, k)
		}
	}
	if len(pemKeys) != 2 || data["aa-sig.pem"] == "" || data["zz-sig.pem"] == "" {
		t.Errorf("want ConfigMap keys aa-sig.pem and zz-sig.pem only (enc skipped), got %v", pemKeys)
	}

	var got []string
	for _, m := range coordVolumeMounts(t, e.buildWhCoordDeployment(spec, whShortName(spec.ID), "cm", auth)) {
		if strings.HasPrefix(m["mountPath"].(string), jwtKeyDir+"/") {
			got = append(got, m["mountPath"].(string)+"<-"+m["subPath"].(string))
		}
	}
	want := []string{"/etc/trino/jwt/aa-sig.pem<-aa-sig.pem", "/etc/trino/jwt/zz-sig.pem<-zz-sig.pem"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("coordinator key mounts = %v, want %v", got, want)
	}
}

// TestResolveWarehouseAuth_UnusableStaticJWKSFails verifies a static JWKS that
// cannot be turned into per-kid PEM files (here: the only key is an enc key)
// fails the warehouse instead of rendering a config that authenticates nobody.
func TestResolveWarehouseAuth_UnusableStaticJWKSFails(t *testing.T) {
	cfg := authCfg()
	cfg.TrinoJWTJWKS = `{"keys":[{"kty":"RSA","use":"enc","kid":"enc-1","n":"abc","e":"AQAB"}]}`
	if _, err := newTestExecutor(cfg).resolveWarehouseAuth(); err == nil || !strings.Contains(err.Error(), "no signing keys") {
		t.Fatalf("expected a no-signing-keys error, got %v", err)
	}
}

func TestBuildWhCoordDeployment_MountsJWKS(t *testing.T) {
	e := newTestExecutor(authCfg())
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
	dep := e.buildWhCoordDeployment(spec, whShortName(spec.ID), "cm", auth)

	// Walk into spec.template.spec.containers[0].volumeMounts and assert the
	// signing key's PEM file is mounted where key-file's ${KID} resolves it.
	mounts := coordVolumeMounts(t, dep)
	found := false
	for _, m := range mounts {
		if m["mountPath"] == jwtKeyDir+"/k1.pem" && m["subPath"] == "k1.pem" {
			found = true
		}
	}
	if !found {
		t.Errorf("coordinator deployment does not mount k1.pem under %s: %v", jwtKeyDir, mounts)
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
// with no identity renders no JWT auth properties and no key files — Trino comes
// up exactly as before (backward compatible for dev clusters).
func TestBuildWhConfigMap_NoAuthWhenUnconfigured(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "ns", TenantID: "tenant-a", TrinoImage: "trino:test"})
	auth, err := e.resolveWarehouseAuth()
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
	for k := range data {
		if strings.HasSuffix(k, ".pem") || k == "jwks.json" {
			t.Errorf("no-auth path must not emit key file %q", k)
		}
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
	e := newWithClient(authCfg(), fake)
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
	cfg := authCfg()
	cfg.TrinoJWTJWKS = `[` + authTestJWK + `]`
	e := newTestExecutor(cfg)
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	if !auth.enabled || len(auth.trino.KeyFiles) != 1 {
		t.Error("bare key array should still produce enabled auth with a key file")
	}
}

// TestBuildWhConfigMap_InternalSecretNotEmbedded verifies the internal shared
// secret is referenced via Trino env substitution and its actual value never
// appears in the (world-readable) ConfigMap — it lives only in the k8s Secret.
func TestBuildWhConfigMap_InternalSecretNotEmbedded(t *testing.T) {
	e := newTestExecutor(authCfg())
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: "static", WorkerHeapSizeGb: 2}
	data := configMapData(t, e.buildWhConfigMap(spec, whShortName(spec.ID), "cm", auth))

	want := "internal-communication.shared-secret=${ENV:" + internalSecretEnvVar + "}"
	for _, key := range []string{"config.properties", "worker-config.properties"} {
		if !strings.Contains(data[key], want) {
			t.Errorf("%s must reference the secret via env substitution:\n%s", key, data[key])
		}
	}
	// No ConfigMap value may contain a raw 64-hex-char secret literal.
	for k, v := range data {
		if hexSecretRE.MatchString(v) {
			t.Errorf("ConfigMap key %q appears to embed a raw secret value: %s", k, v)
		}
	}
}

// hexSecretRE matches a standalone 64-char lowercase hex string (the shape of a
// generated internal shared secret) so tests can assert it is never rendered
// into a ConfigMap.
var hexSecretRE = regexp.MustCompile(`(?:^|[^0-9a-f])[0-9a-f]{64}(?:[^0-9a-f]|$)`)

// TestGenerateInternalSharedSecret_Entropy verifies the secret carries real
// entropy: it is 64 hex chars and two draws differ.
func TestGenerateInternalSharedSecret_Entropy(t *testing.T) {
	a, err := generateInternalSharedSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, err := generateInternalSharedSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 64 {
		t.Errorf("expected 64 hex chars, got %d: %q", len(a), a)
	}
	if a == b {
		t.Error("two generated secrets must differ (real entropy)")
	}
	if _, err := hex.DecodeString(a); err != nil {
		t.Errorf("secret must be valid hex: %v", err)
	}
}

// TestEnsureInternalSecret_CreatesWhenAbsent verifies a missing Secret is created
// (POST) with a random value carried in stringData.
func TestEnsureInternalSecret_CreatesWhenAbsent(t *testing.T) {
	fake := &secretFake{getStatus: http.StatusNotFound}
	e := newWithClient(authCfg(), fake)
	if err := e.ensureInternalSecret(context.Background(), "wh-abc12345", "trino-abc12345"); err != nil {
		t.Fatal(err)
	}
	if len(fake.postBodies) != 1 {
		t.Fatalf("expected exactly one secret POST, got %d", len(fake.postBodies))
	}
	var sec struct {
		Kind       string            `json:"kind"`
		StringData map[string]string `json:"stringData"`
	}
	if err := json.Unmarshal(fake.postBodies[0], &sec); err != nil {
		t.Fatal(err)
	}
	if sec.Kind != "Secret" {
		t.Errorf("expected a Secret, got %q", sec.Kind)
	}
	if v := sec.StringData[internalSecretDataKey]; len(v) != 64 {
		t.Errorf("secret value must be 64-hex entropy, got %q", v)
	}
}

// TestEnsureInternalSecret_ReusesExisting verifies an already-present Secret is
// left untouched (no POST/rotation) so running Trino nodes never lose quorum.
func TestEnsureInternalSecret_ReusesExisting(t *testing.T) {
	fake := &secretFake{getStatus: http.StatusOK}
	e := newWithClient(authCfg(), fake)
	if err := e.ensureInternalSecret(context.Background(), "wh-abc12345", "trino-abc12345"); err != nil {
		t.Fatal(err)
	}
	if len(fake.postBodies) != 0 {
		t.Errorf("existing secret must not be rewritten/rotated, got %d POSTs", len(fake.postBodies))
	}
}

// TestEnsureInternalSecret_GetError verifies a GET transport error propagates
// without attempting to create the secret.
func TestEnsureInternalSecret_GetError(t *testing.T) {
	boom := errors.New("get boom")
	fake := &fakeK8s{getDefault: fakeGetResp{err: boom}}
	e := newWithClient(authCfg(), fake)
	err := e.ensureInternalSecret(context.Background(), "wh-abc12345", "trino-abc12345")
	if !errors.Is(err, boom) {
		t.Errorf("expected the GET error to propagate, got %v", err)
	}
	if len(fake.posts) != 0 {
		t.Errorf("a GET error must not attempt to create the secret, got posts=%v", fake.posts)
	}
}

// TestEnsureInternalSecret_GetOtherStatus verifies a GET status that is
// neither 200 nor 404 (e.g. 500, 403) is surfaced as an error rather than
// treated as "absent, go create it".
func TestEnsureInternalSecret_GetOtherStatus(t *testing.T) {
	fake := &fakeK8s{getDefault: fakeGetResp{status: http.StatusInternalServerError}}
	e := newWithClient(authCfg(), fake)
	err := e.ensureInternalSecret(context.Background(), "wh-abc12345", "trino-abc12345")
	if err == nil {
		t.Fatal("expected an error for a non-200/404 GET status")
	}
	if len(fake.posts) != 0 {
		t.Errorf("a non-200/404 GET status must not attempt to create the secret, got posts=%v", fake.posts)
	}
}

// TestCreateInternalSecret_ConflictMeansExistingValueWins verifies a 409 on
// the create POST (a concurrent reconcile raced us) is treated as success —
// the value the other reconcile wrote wins, not an error.
func TestCreateInternalSecret_ConflictMeansExistingValueWins(t *testing.T) {
	fake := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}, postDefault: http.StatusConflict}
	e := newWithClient(authCfg(), fake)
	if err := e.ensureInternalSecret(context.Background(), "wh-abc12345", "trino-abc12345"); err != nil {
		t.Errorf("a 409 on create must be treated as success (existing value wins), got %v", err)
	}
}

// TestCreateInternalSecret_PostErrorStatus verifies a >=400, non-409 create
// POST status is surfaced as an error.
func TestCreateInternalSecret_PostErrorStatus(t *testing.T) {
	fake := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}, postDefault: http.StatusInternalServerError}
	e := newWithClient(authCfg(), fake)
	err := e.ensureInternalSecret(context.Background(), "wh-abc12345", "trino-abc12345")
	if err == nil {
		t.Fatal("expected an error for a >=400 create POST status")
	}
}

// TestCreateInternalSecret_PostError verifies a create POST transport error
// propagates.
func TestCreateInternalSecret_PostError(t *testing.T) {
	boom := errors.New("post boom")
	fake := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}, postErr: boom}
	e := newWithClient(authCfg(), fake)
	err := e.ensureInternalSecret(context.Background(), "wh-abc12345", "trino-abc12345")
	if !errors.Is(err, boom) {
		t.Errorf("expected the create POST's transport error to propagate, got %v", err)
	}
}

// TestBuildWhInternalSecret_EntropyPerWarehouse verifies each warehouse gets an
// independent secret — recomputation from warehouse-id is impossible.
func TestBuildWhInternalSecret_EntropyPerWarehouse(t *testing.T) {
	fake := &secretFake{getStatus: http.StatusNotFound}
	e := newWithClient(authCfg(), fake)
	if err := e.ensureInternalSecret(context.Background(), "wh-1", "trino-1"); err != nil {
		t.Fatal(err)
	}
	if err := e.ensureInternalSecret(context.Background(), "wh-2", "trino-2"); err != nil {
		t.Fatal(err)
	}
	if len(fake.postBodies) != 2 {
		t.Fatalf("expected two secret POSTs, got %d", len(fake.postBodies))
	}
	extract := func(b []byte) string {
		var s struct {
			StringData map[string]string `json:"stringData"`
		}
		_ = json.Unmarshal(b, &s)
		return s.StringData[internalSecretDataKey]
	}
	if extract(fake.postBodies[0]) == extract(fake.postBodies[1]) {
		t.Error("distinct warehouses must get distinct secret values")
	}
}

// TestBuildWhDeployments_InjectSecretEnv verifies both the coordinator and worker
// deployments inject the internal secret env var from the per-warehouse Secret.
func TestBuildWhDeployments_InjectSecretEnv(t *testing.T) {
	e := newTestExecutor(authCfg())
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: "static", WorkerHeapSizeGb: 2}
	pre := whShortName(spec.ID)
	for _, dep := range []map[string]any{
		e.buildWhCoordDeployment(spec, pre, "cm", auth),
		e.buildWhWorkerDeployment(spec, pre, "cm", auth),
	} {
		if !hasInternalSecretEnv(t, dep, pre) {
			t.Errorf("deployment missing %s env from secret %s", internalSecretEnvVar, whSecretName(pre))
		}
	}
}

func hasInternalSecretEnv(t *testing.T, dep map[string]any, pre string) bool {
	t.Helper()
	spec := dep["spec"].(map[string]any)
	tmpl := spec["template"].(map[string]any)
	podSpec := tmpl["spec"].(map[string]any)
	container := podSpec["containers"].([]map[string]any)[0]
	env, ok := container["env"].([]map[string]any)
	if !ok {
		return false
	}
	for _, ev := range env {
		if ev["name"] != internalSecretEnvVar {
			continue
		}
		vf, _ := ev["valueFrom"].(map[string]any)
		skr, _ := vf["secretKeyRef"].(map[string]any)
		if skr["name"] == whSecretName(pre) && skr["key"] == internalSecretDataKey {
			return true
		}
	}
	return false
}

// secretFake is a k8sAPI fake specialised for the internal-secret flow: GET
// returns a fixed status, POST records bodies.
type secretFake struct {
	getStatus  int
	postBodies [][]byte
}

func (f *secretFake) Get(context.Context, string) ([]byte, int, error) {
	return nil, f.getStatus, nil
}
func (f *secretFake) Post(_ context.Context, _ string, body []byte) (int, error) {
	f.postBodies = append(f.postBodies, body)
	return http.StatusCreated, nil
}
func (f *secretFake) Delete(context.Context, string) error        { return nil }
func (f *secretFake) Patch(context.Context, string, []byte) error { return nil }

// --- JWKS URI mode tests ---

// TestResolveWarehouseAuth_JWKSURI verifies that a live JWKS URI wires Trino auth
// with the URI as the key-file value (no embedded file).
func TestResolveWarehouseAuth_JWKSURI(t *testing.T) {
	e := newTestExecutor(authURICfg())
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	if !auth.enabled {
		t.Fatal("expected auth enabled when JWKS URI is configured")
	}
	if auth.trino.Properties["http-server.authentication.jwt.key-file"] != authTestJWKSURI {
		t.Errorf("key-file = %q, want URI %q",
			auth.trino.Properties["http-server.authentication.jwt.key-file"], authTestJWKSURI)
	}
	if len(auth.trino.KeyFiles) != 0 {
		t.Error("URI mode must not produce embedded key files")
	}
	if auth.trino.KeyDir != "" {
		t.Error("URI mode must not set a KeyDir (nothing to mount)")
	}
}

// TestBuildWhConfigMap_JWTAuthWired_JWKSURI verifies the URI mode renders the JWT
// config.properties lines with the live URI as key-file, and does NOT add a
// key file to the ConfigMap (no file to mount).
func TestBuildWhConfigMap_JWTAuthWired_JWKSURI(t *testing.T) {
	e := newTestExecutor(authURICfg())
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
	cm := e.buildWhConfigMap(spec, whShortName(spec.ID), "cm", auth)
	data := configMapData(t, cm)

	cfg := data["config.properties"]
	for _, want := range []string{
		"http-server.authentication.type=JWT",
		"http-server.authentication.jwt.key-file=" + authTestJWKSURI,
		"http-server.authentication.jwt.required-issuer=https://kc/realms/tenant-a",
		"http-server.authentication.jwt.required-audience=trino-tenant-a",
		"internal-communication.shared-secret=",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config.properties missing %q:\n%s", want, cfg)
		}
	}
	// URI mode must NOT emit static key files in the ConfigMap — Trino fetches live.
	for k := range data {
		if strings.HasSuffix(k, ".pem") || k == "jwks.json" {
			t.Errorf("URI mode must not embed key file %q in the ConfigMap", k)
		}
	}
}

// TestBuildWhCoordDeployment_NoMountInURIMode verifies that a live JWKS URI does
// not add a volume mount for the JWKS file (there is no file to mount), but still
// injects the internal shared secret env var.
func TestBuildWhCoordDeployment_NoMountInURIMode(t *testing.T) {
	e := newTestExecutor(authURICfg())
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
	dep := e.buildWhCoordDeployment(spec, whShortName(spec.ID), "cm", auth)

	mounts := coordVolumeMounts(t, dep)
	for _, m := range mounts {
		if strings.HasPrefix(m["mountPath"].(string), jwtKeyDir+"/") {
			t.Errorf("URI mode must not mount anything under %s — no static key file exists: %v", jwtKeyDir, m)
		}
	}
	// The internal shared secret must still be injected (required whenever any auth
	// type is enabled on Trino, URI mode included).
	pre := whShortName(spec.ID)
	if !hasInternalSecretEnv(t, dep, pre) {
		t.Errorf("coordinator deployment missing %s env even in URI mode", internalSecretEnvVar)
	}
}

// TestEnsureWarehouseRunning_URIMode_Succeeds verifies the happy path for URI mode:
// a valid URI-based identity lets the warehouse be created.
func TestEnsureWarehouseRunning_URIMode_Succeeds(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(authURICfg(), fake)
	spec := domain.WarehouseSpec{ID: "wh-1", Name: "w", Profile: "s", HeapSizeGb: 2, TenantID: "tenant-a"}
	if err := e.EnsureWarehouseRunning(context.Background(), spec); err != nil {
		t.Fatalf("URI-mode warehouse should be created: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("expected k8s POSTs to create the warehouse")
	}
}

// --- JWKS fetch CA bundle tests ---

// podSpecOf returns spec.template.spec of a built Deployment.
func podSpecOf(t *testing.T, dep map[string]any) map[string]any {
	t.Helper()
	spec := dep["spec"].(map[string]any)
	tmpl := spec["template"].(map[string]any)
	return tmpl["spec"].(map[string]any)
}

// findJWKSCA returns the volume or mount in list named jwksCAVolumeName, or nil.
func findJWKSCA(list []map[string]any) map[string]any {
	for _, m := range list {
		if m["name"] == jwksCAVolumeName {
			return m
		}
	}
	return nil
}

// TestBuildWhCoordDeployment_JWKSCABundle verifies the control-plane CA bundle
// reaches the coordinator exactly when Trino fetches JWKS live and a CA Secret
// is configured: the Secret volume (one key only), its read-only mount and the
// trust-store property appear together, and never in static mode, without a
// Secret, or on workers.
func TestBuildWhCoordDeployment_JWKSCABundle(t *testing.T) {
	const property = "jwk.http-client.trust-store-path"
	withCA := func(cfg Config, name, key string) Config {
		cfg.TrinoJWTJWKSCASecretName = name
		cfg.TrinoJWTJWKSCASecretKey = key
		return cfg
	}
	tests := []struct {
		name     string
		cfg      Config
		wantKey  string // "" means no volume, mount or property
		wantName string
	}{
		{name: "uri mode with secret and key", cfg: withCA(authURICfg(), "cp-ca", "bundle.pem"), wantName: "cp-ca", wantKey: "bundle.pem"},
		{name: "uri mode with secret defaults key", cfg: withCA(authURICfg(), "cp-ca", ""), wantName: "cp-ca", wantKey: defaultJWKSCASecretKey},
		{name: "uri mode without secret", cfg: authURICfg()},
		{name: "uri mode key without secret", cfg: withCA(authURICfg(), "", "bundle.pem")},
		{name: "static mode with secret", cfg: withCA(authCfg(), "cp-ca", "ca.crt")},
		{name: "auth off with secret", cfg: withCA(Config{Namespace: "ns", TrinoImage: "trino:test"}, "cp-ca", "ca.crt")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestExecutor(tt.cfg)
			auth, err := e.resolveWarehouseAuth()
			if err != nil {
				t.Fatal(err)
			}
			spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: "static", WorkerHeapSizeGb: 2}
			pre := whShortName(spec.ID)
			coord := e.buildWhCoordDeployment(spec, pre, "cm", auth)
			podSpec := podSpecOf(t, coord)
			volume := findJWKSCA(podSpec["volumes"].([]map[string]any))
			mount := findJWKSCA(coordVolumeMounts(t, coord))
			cfgProps := configMapData(t, e.buildWhConfigMap(spec, pre, "cm", auth))["config.properties"]

			if tt.wantKey == "" {
				if volume != nil || mount != nil {
					t.Errorf("expected no CA volume/mount, got volume=%v mount=%v", volume, mount)
				}
				if strings.Contains(cfgProps, property) {
					t.Errorf("config.properties must not set %s:\n%s", property, cfgProps)
				}
				return
			}

			if volume == nil {
				t.Fatalf("coordinator missing %s volume", jwksCAVolumeName)
			}
			secret := volume["secret"].(map[string]any)
			if secret["secretName"] != tt.wantName {
				t.Errorf("secretName = %v, want %q", secret["secretName"], tt.wantName)
			}
			items := secret["items"].([]map[string]any)
			if len(items) != 1 || items[0]["key"] != tt.wantKey || items[0]["path"] != tt.wantKey {
				t.Errorf("volume must project exactly key %q, got items %v", tt.wantKey, items)
			}
			if mount == nil || mount["mountPath"] != jwksCADir || mount["readOnly"] != true {
				t.Errorf("want read-only mount at %s, got %v", jwksCADir, mount)
			}
			wantLine := property + "=" + jwksCADir + "/" + tt.wantKey + "\n"
			if !strings.Contains(cfgProps, wantLine) {
				t.Errorf("config.properties missing %q:\n%s", wantLine, cfgProps)
			}

			// Only the coordinator authenticates users, so workers never get it.
			worker := e.buildWhWorkerDeployment(spec, pre, "cm", auth)
			if findJWKSCA(podSpecOf(t, worker)["volumes"].([]map[string]any)) != nil ||
				findJWKSCA(coordVolumeMounts(t, worker)) != nil {
				t.Error("worker deployment must not mount the JWKS CA bundle")
			}
			workerProps := configMapData(t, e.buildWhConfigMap(spec, pre, "cm", auth))["worker-config.properties"]
			if strings.Contains(workerProps, property) {
				t.Errorf("worker-config.properties must not set %s:\n%s", property, workerProps)
			}
		})
	}
}

// TestBuildWhCoordDeployment_RoleLabel verifies the coordinator pod carries
// role=coordinator (the label a NetworkPolicy selects it by) while the
// Deployment selector keeps its original, immutable shape.
func TestBuildWhCoordDeployment_RoleLabel(t *testing.T) {
	for name, cfg := range map[string]Config{
		"auth off":    {Namespace: "ns", TrinoImage: "trino:test"},
		"static jwks": authCfg(),
		"jwks uri":    authURICfg(),
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestExecutor(cfg)
			auth, err := e.resolveWarehouseAuth()
			if err != nil {
				t.Fatal(err)
			}
			spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
			dep := e.buildWhCoordDeployment(spec, whShortName(spec.ID), "cm", auth)
			depSpec := dep["spec"].(map[string]any)
			podLabels := depSpec["template"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]string)
			if podLabels["role"] != "coordinator" || podLabels["app"] != appLabel || podLabels["warehouse-id"] != spec.ID {
				t.Errorf("coordinator pod labels = %v, want role=coordinator app=%s warehouse-id=%s", podLabels, appLabel, spec.ID)
			}
			selector := depSpec["selector"].(map[string]any)["matchLabels"].(map[string]string)
			want := map[string]string{"app": appLabel, "warehouse-id": spec.ID}
			if len(selector) != len(want) || selector["app"] != want["app"] || selector["warehouse-id"] != want["warehouse-id"] {
				t.Errorf("coordinator selector = %v, want unchanged %v", selector, want)
			}
		})
	}
}
