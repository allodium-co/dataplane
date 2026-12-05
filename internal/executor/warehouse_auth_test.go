package executor

// Tests for query-path JWT auth wiring: a TenantSpec-identity-configured agent
// renders the correct Trino JWT authenticator config into the warehouse
// ConfigMap and mounts one PEM file per signing key; an agent with no identity renders the
// legacy no-auth config; and the fail-closed policy refuses to create an
// unauthenticated warehouse (with zero k8s calls) when auth is required.

import (
	"context"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
		TrinoInternalSecret:      testTrinoInternalSecret,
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
		TrinoInternalSecret:      testTrinoInternalSecret,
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

// TestBuildWhDeployments_InjectSecretEnv verifies both the coordinator and worker
// deployments inject the internal secret env var from the configured Secret.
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
		if !hasInternalSecretEnv(t, dep) {
			t.Errorf("deployment missing %s env from secret %s", internalSecretEnvVar, testTrinoInternalSecret.Name)
		}
	}
}

// hasInternalSecretEnv reports whether dep's container reads
// internalSecretEnvVar from testTrinoInternalSecret's name and key.
func hasInternalSecretEnv(t *testing.T, dep map[string]any) bool {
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
		if skr["name"] == testTrinoInternalSecret.Name && skr["key"] == testTrinoInternalSecret.Key {
			return true
		}
	}
	return false
}

// TestWarehouseLifecycle_AuthOn_NoSecretRequests pins that the agent needs no
// access to Secrets to run an authenticated warehouse: starting and stopping
// one sends no request to any Secret path, and the coordinator and workers
// read the internal shared secret from the configured Secret and key.
func TestWarehouseLifecycle_AuthOn_NoSecretRequests(t *testing.T) {
	for name, cfg := range map[string]Config{"static jwks": authCfg(), "jwks uri": authURICfg()} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}, postDefault: http.StatusCreated}
			e := newWithClient(cfg, fake)
			spec := domain.WarehouseSpec{
				ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, TenantID: "tenant-a",
				WorkerMode: "static", WorkerHeapSizeGb: 2, WorkerMaxReplicas: 2,
			}
			if err := e.EnsureWarehouseRunning(context.Background(), spec); err != nil {
				t.Fatalf("EnsureWarehouseRunning: %v", err)
			}
			if err := e.EnsureWarehouseStopped(context.Background(), spec.ID); err != nil {
				t.Fatalf("EnsureWarehouseStopped: %v", err)
			}

			for verb, paths := range map[string][]string{"GET": fake.gets, "POST": fake.posts, "DELETE": fake.deletes, "PATCH": fake.patches} {
				for _, p := range paths {
					if strings.Contains(p, "/secrets") {
						t.Errorf("%s %s: the agent must make no request to a Secret", verb, p)
					}
				}
			}

			pods := map[string]bool{}
			for i, body := range fake.postBodies {
				if !strings.HasSuffix(fake.posts[i], "/deployments") {
					continue
				}
				dep := postedName(t, body)
				pods[dep] = true
				for _, c := range deploymentContainers(t, body) {
					// The coordinator's OPA sidecar is not a Trino node and
					// gets no env at all.
					if c.Name == whOPAContainerName {
						if len(c.Env) != 0 {
							t.Errorf("%s container %s has env %v, want none", dep, c.Name, c.Env)
						}
						continue
					}
					assertInternalSecretRef(t, dep, c, testTrinoInternalSecret.Name, testTrinoInternalSecret.Key)
				}
			}
			for _, dep := range []string{"trino-wh-abc12", "trino-wh-abc12-worker"} {
				if !pods[dep] {
					t.Errorf("deployment %s not posted; posted %v", dep, pods)
				}
			}
		})
	}
}

// assertInternalSecretRef checks that container c of Deployment dep reads
// internalSecretEnvVar, once, by secretKeyRef to name and key.
func assertInternalSecretRef(t *testing.T, dep string, c podContainer, name, key string) {
	t.Helper()
	want := map[string]any{"secretKeyRef": map[string]any{"name": name, "key": key}}
	var refs []any
	for _, ev := range c.Env {
		if ev["name"] == internalSecretEnvVar {
			refs = append(refs, ev["valueFrom"])
		}
	}
	if len(refs) != 1 || !reflect.DeepEqual(refs[0], want) {
		t.Errorf("%s container %s reads %s from %v, want exactly %v", dep, c.Name, internalSecretEnvVar, refs, want)
	}
}

// TestWarehouse_TrinoInternalSecretRequiredWithAuth pins that an authenticated
// warehouse neither starts nor reads as stale while the internal shared
// secret's Secret is not named, and that nothing reaches the API server then;
// a warehouse with auth off has no use for it and starts without it.
func TestWarehouse_TrinoInternalSecretRequiredWithAuth(t *testing.T) {
	spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, TenantID: "tenant-a", WorkerMode: "static", WorkerHeapSizeGb: 2}
	withoutSecret := func(cfg Config) Config {
		cfg.TrinoInternalSecret = TrinoInternalSecret{Key: "internal-key"}
		return cfg
	}
	calls := map[string]func(e *Executor) error{
		"start": func(e *Executor) error { return e.EnsureWarehouseRunning(context.Background(), spec) },
		"staleness check": func(e *Executor) error {
			_, err := e.WarehouseConfigStale(context.Background(), spec)
			return err
		},
	}
	for cfgName, cfg := range map[string]Config{"static jwks": withoutSecret(authCfg()), "jwks uri": withoutSecret(authURICfg())} {
		for callName, call := range calls {
			t.Run("auth on, "+cfgName+", "+callName, func(t *testing.T) {
				fake := &recordingK8s{}
				err := call(newWithClient(cfg, fake))
				if err == nil || !strings.Contains(err.Error(), "TRINO_INTERNAL_SECRET_NAME") {
					t.Fatalf("want error naming TRINO_INTERNAL_SECRET_NAME, got %v", err)
				}
				if n := len(fake.posts) + len(fake.deletes) + len(fake.patches) + len(fake.gets); n != 0 {
					t.Errorf("rejected config made %d k8s calls: %+v", n, fake)
				}
			})
		}
	}

	t.Run("auth off starts without it", func(t *testing.T) {
		fake := &fakeK8s{postDefault: http.StatusCreated}
		cfg := withoutSecret(testCfg())
		cfg.TenantID = "tenant-a"
		if err := newWithClient(cfg, fake).EnsureWarehouseRunning(context.Background(), spec); err != nil {
			t.Fatalf("auth-off warehouse must start without the internal secret: %v", err)
		}
		var deployments int
		for i, body := range fake.postBodies {
			if !strings.HasSuffix(fake.posts[i], "/deployments") {
				continue
			}
			deployments++
			for _, c := range deploymentContainers(t, body) {
				for _, ev := range c.Env {
					if ev["name"] == internalSecretEnvVar {
						t.Errorf("auth-off container %s reads %s: %v", c.Name, internalSecretEnvVar, ev)
					}
				}
			}
		}
		if deployments != 2 {
			t.Errorf("posted %d deployments, want coordinator and worker", deployments)
		}
	})
}

func TestInternalSecretEnv_DefaultKey(t *testing.T) {
	cases := []struct {
		name    string
		ref     TrinoInternalSecret
		wantKey string
	}{
		{"configured key", TrinoInternalSecret{Name: "trino-internal", Key: "k"}, "k"},
		{"default key", TrinoInternalSecret{Name: "trino-internal"}, "shared-secret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := newTestExecutor(Config{TrinoInternalSecret: tc.ref}).internalSecretEnv()
			want := []map[string]any{secretKeyEnv("TRINO_INTERNAL_SHARED_SECRET", "trino-internal", tc.wantKey)}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("internalSecretEnv() = %v, want %v", got, want)
			}
		})
	}
}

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
	if !hasInternalSecretEnv(t, dep) {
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
	return findNamed(list, jwksCAVolumeName)
}

// findNamed returns the entry in list whose name is name, or nil.
func findNamed(list []map[string]any, name string) map[string]any {
	for _, m := range list {
		if m["name"] == name {
			return m
		}
	}
	return nil
}

// imageSystemBundle is where the Trino and Envoy images both keep their system
// trust bundle. Spelled out rather than taken from the code under test, so a
// changed path fails here.
const imageSystemBundle = "/etc/ssl/certs/ca-certificates.crt"

// assertNoJWKSCATrust fails if the pod carries any part of the merged trust
// file: no init container, neither CA volume, no CA mount on any container.
func assertNoJWKSCATrust(t *testing.T, podSpec map[string]any) {
	t.Helper()
	if inits, ok := podSpec["initContainers"]; ok {
		t.Errorf("expected no initContainers key, got %v", inits)
	}
	volumes := podSpec["volumes"].([]map[string]any)
	for _, name := range []string{jwksCAVolumeName, jwksCAMergedVolumeName} {
		if v := findNamed(volumes, name); v != nil {
			t.Errorf("expected no %s volume, got %v", name, v)
		}
		for _, c := range podSpec["containers"].([]map[string]any) {
			if m := findNamed(c["volumeMounts"].([]map[string]any), name); m != nil {
				t.Errorf("container %v must not mount %s: %v", c["name"], name, m)
			}
		}
	}
}

// assertJWKSCATrust checks the pod builds the trust file consumer reads from
// dir: one init container, on consumer's image, that concatenates the image's
// system bundle and the Secret's one projected key into an in-memory emptyDir;
// the Secret mounted into that init container only; consumer mounting the
// emptyDir read-only.
func assertJWKSCATrust(t *testing.T, podSpec map[string]any, consumer, dir, wantSecret, wantKey string) {
	t.Helper()
	containers := podSpec["containers"].([]map[string]any)
	cons := containerByName(containers, consumer)
	inits, _ := podSpec["initContainers"].([]map[string]any)
	if len(inits) != 1 {
		t.Fatalf("want exactly one init container, got %v", podSpec["initContainers"])
	}
	init := inits[0]
	if init["name"] != jwksCAInitName {
		t.Errorf("init container name = %v, want %s", init["name"], jwksCAInitName)
	}
	if init["image"] != cons["image"] || init["image"] == "" {
		t.Errorf("init container image = %v, want the %s container's %v", init["image"], consumer, cons["image"])
	}
	wantArgs := []string{imageSystemBundle, jwksCASecretDir + "/" + wantKey, dir + "/" + jwksCAMergedFile}
	if !reflect.DeepEqual(init["args"], wantArgs) {
		t.Errorf("init container args = %v, want %v", init["args"], wantArgs)
	}
	if cmd := init["command"].([]string); len(cmd) != 3 || cmd[0] != "sh" || cmd[1] != "-ec" {
		t.Errorf("init container command = %v, want sh -ec <script>", cmd)
	}
	sc := init["securityContext"].(map[string]any)
	if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true ||
		!reflect.DeepEqual(sc["capabilities"], map[string]any{"drop": []string{"ALL"}}) {
		t.Errorf("init container securityContext not restrictive: %v", sc)
	}
	if init["resources"].(map[string]any)["limits"].(map[string]any)["memory"] == nil {
		t.Error("init container must set a memory limit")
	}

	volumes := podSpec["volumes"].([]map[string]any)
	secretVol := findNamed(volumes, jwksCAVolumeName)
	if secretVol == nil {
		t.Fatalf("pod missing %s volume", jwksCAVolumeName)
	}
	secret := secretVol["secret"].(map[string]any)
	if secret["secretName"] != wantSecret {
		t.Errorf("secretName = %v, want %q", secret["secretName"], wantSecret)
	}
	if items := secret["items"].([]map[string]any); len(items) != 1 || items[0]["key"] != wantKey || items[0]["path"] != wantKey {
		t.Errorf("volume must project exactly key %q, got items %v", wantKey, items)
	}
	mergedVol := findNamed(volumes, jwksCAMergedVolumeName)
	if mergedVol == nil || !reflect.DeepEqual(mergedVol["emptyDir"], map[string]any{"medium": "Memory", "sizeLimit": "1Mi"}) {
		t.Errorf("want an in-memory, size-limited %s emptyDir, got %v", jwksCAMergedVolumeName, mergedVol)
	}

	initMounts := init["volumeMounts"].([]map[string]any)
	if m := findNamed(initMounts, jwksCAVolumeName); m == nil || m["mountPath"] != jwksCASecretDir || m["readOnly"] != true {
		t.Errorf("init container must mount the Secret read-only at %s, got %v", jwksCASecretDir, m)
	}
	if m := findNamed(initMounts, jwksCAMergedVolumeName); m == nil || m["mountPath"] != dir || m["readOnly"] == true {
		t.Errorf("init container must mount the emptyDir writable at %s, got %v", dir, m)
	}
	for _, c := range containers {
		if m := findJWKSCA(c["volumeMounts"].([]map[string]any)); m != nil {
			t.Errorf("container %v must not mount the CA Secret: %v", c["name"], m)
		}
	}
	if m := findNamed(cons["volumeMounts"].([]map[string]any), jwksCAMergedVolumeName); m == nil || m["mountPath"] != dir || m["readOnly"] != true {
		t.Errorf("%s must mount the emptyDir read-only at %s, got %v", consumer, dir, m)
	}
}

// TestBuildWhCoordDeployment_JWKSCABundle verifies the coordinator's JWKS
// fetch trusts the Trino image's system roots plus the control-plane CA
// bundle exactly when Trino fetches JWKS live and a CA Secret is configured:
// an init container on the Trino image merges them into an emptyDir the trino
// container mounts read-only, and the trust-store property names the merged
// file. None of it appears in static mode, without a Secret, with auth off, or
// on workers, where the pods render as they always have.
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
		wantKey  string // "" means no init container, volume, mount or property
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
			cfgProps := configMapData(t, e.buildWhConfigMap(spec, pre, "cm", auth))["config.properties"]

			if tt.wantKey == "" {
				assertNoJWKSCATrust(t, podSpec)
				if strings.Contains(cfgProps, property) {
					t.Errorf("config.properties must not set %s:\n%s", property, cfgProps)
				}
				return
			}

			assertJWKSCATrust(t, podSpec, "trino", jwksCADir, tt.wantName, tt.wantKey)
			if img := containerByName(podSpec["initContainers"].([]map[string]any), jwksCAInitName)["image"]; img != tt.cfg.TrinoImage {
				t.Errorf("init container image = %v, want the Trino image %q", img, tt.cfg.TrinoImage)
			}
			wantLine := property + "=" + jwksCADir + "/" + jwksCAMergedFile + "\n"
			if !strings.Contains(cfgProps, wantLine) {
				t.Errorf("config.properties missing %q:\n%s", wantLine, cfgProps)
			}

			// Only the coordinator authenticates users, so workers never get it.
			assertNoJWKSCATrust(t, podSpecOf(t, e.buildWhWorkerDeployment(spec, pre, "cm", auth)))
			workerProps := configMapData(t, e.buildWhConfigMap(spec, pre, "cm", auth))["worker-config.properties"]
			if strings.Contains(workerProps, property) {
				t.Errorf("worker-config.properties must not set %s:\n%s", property, workerProps)
			}
		})
	}
}

// TestJWKSCAMergeScript runs the init container's command against files on
// disk: the trust file is the system bundle, a newline, then the Secret's
// bundle, so neither replaces the other; a missing system bundle fails the
// command instead of leaving a bundle-only trust file; and paths reach the
// script as arguments, so shell metacharacters in them are inert.
func TestJWKSCAMergeScript(t *testing.T) {
	const sys = "-----BEGIN CERTIFICATE-----\nSYSTEM\n-----END CERTIFICATE-----" // no trailing newline
	const bundle = "-----BEGIN CERTIFICATE-----\nPRIVATE\n-----END CERTIFICATE-----\n"
	command := jwksCASecret{name: "cp-ca", key: "ca.crt"}.mergedTrust("img", jwksCADir).initContainer["command"].([]string)
	// Run below with literals, so the shell is the one the pod would run.
	if !reflect.DeepEqual(command, []string{"sh", "-ec", jwksCAMergeScript}) {
		t.Fatalf("init container command = %v, want sh -ec and the merge script", command)
	}
	tests := []struct {
		name      string
		writeSys  bool
		subdir    string
		wantErr   bool
		wantTrust string
	}{
		{name: "system roots then bundle", writeSys: true, subdir: "plain", wantTrust: sys + "\n" + bundle},
		{name: "metacharacters in paths stay inert", writeSys: true, subdir: `a b;$(touch pwned)"'`, wantTrust: sys + "\n" + bundle},
		{name: "missing system bundle fails", writeSys: false, subdir: "plain", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, tt.subdir)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			sysPath, secretPath, mergedPath := filepath.Join(dir, "system.crt"), filepath.Join(dir, "ca.crt"), filepath.Join(dir, "merged.pem")
			if tt.writeSys {
				if err := os.WriteFile(sysPath, []byte(sys), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(secretPath, []byte(bundle), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "sh", "-ec", jwksCAMergeScript, sysPath, secretPath, mergedPath)
			cmd.Dir = root
			out, err := cmd.CombinedOutput()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("want the merge to fail without a system bundle, it succeeded")
				}
				return
			}
			if err != nil {
				t.Fatalf("merge failed: %v\n%s", err, out)
			}
			got, err := os.ReadFile(mergedPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.wantTrust {
				t.Errorf("trust file = %q, want %q", got, tt.wantTrust)
			}
			if _, err := os.Stat(filepath.Join(root, "pwned")); err == nil {
				t.Error("a path was interpreted by the shell")
			}
		})
	}
}

// TestBuildWhCoordDeployment_RoleLabel verifies the coordinator pod carries
// role=coordinator (the label a NetworkPolicy selects it by) and that the
// Deployment selects its pods by it, whatever the auth mode.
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
			want := map[string]string{"app": appLabel, "warehouse-id": spec.ID, "role": "coordinator"}
			if !maps.Equal(selector, want) {
				t.Errorf("coordinator selector = %v, want %v", selector, want)
			}
		})
	}
}
