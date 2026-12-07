package executor

// Tests for the Spark cluster config hash: what it covers and what it leaves
// out, that createSparkClusterResources stamps it on the driver Deployment,
// and that SparkClusterConfigStale compares a live Deployment against it with
// one GET. Also pins the shared configHash encoding the warehouse hash relies
// on, since every running workload's annotation was computed with it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

const scHashTestDepPath = "/apis/apps/v1/namespaces/ns/deployments/spark-sc-abc12"

func scHashTestCfg() Config {
	return Config{
		Namespace:                   "ns",
		SparkImage:                  "spark:test",
		SparkServiceAccount:         "spark-sa",
		SparkExecutorServiceAccount: "spark-executor",
		SparkExecutorPriorityClass:  "allodium-spark-executor",
		S3CredentialsSecret:         testS3Creds,
		SparkEnabled:                true,
		SparkS3CredentialsSecret:    testSparkS3Creds,
		CatalogCredentialsSecret:    testCatalogCreds,
		CatalogName:                 "lakehouse",
	}
}

func scHashTestSpec() domain.SparkClusterSpec {
	return domain.SparkClusterSpec{ID: "sc-abc12345", Name: "etl", ExecutorMemory: "2g"}
}

func mustSparkConfigHash(t *testing.T, cfg Config, spec domain.SparkClusterSpec) string {
	t.Helper()
	e := newTestExecutor(cfg)
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.sparkClusterConfigHash(spec, auth)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestSparkClusterConfigHash(t *testing.T) {
	base := mustSparkConfigHash(t, scHashTestCfg(), scHashTestSpec())

	t.Run("is a hex sha256", func(t *testing.T) {
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(base) {
			t.Errorf("hash = %q, want 64 lowercase hex characters", base)
		}
	})

	t.Run("is deterministic", func(t *testing.T) {
		for name, cfg := range map[string]Config{"auth off": scHashTestCfg(), "auth on": sparkAuthCfg()} {
			a := mustSparkConfigHash(t, cfg, scHashTestSpec())
			b := mustSparkConfigHash(t, cfg, scHashTestSpec())
			if a != b {
				t.Errorf("%s: two renders of the same spec hash differently: %s vs %s", name, a, b)
			}
		}
	})

	t.Run("changes with the rendered config", func(t *testing.T) {
		image := scHashTestCfg()
		image.SparkImage = "spark:other"
		memory := scHashTestSpec()
		memory.ExecutorMemory = "4g"
		// A cluster whose executors were templated without the current
		// PriorityClass gets each new executor refused, so it is recreated.
		priority := scHashTestCfg()
		priority.SparkExecutorPriorityClass = "allodium-spark-executor.other"
		for name, got := range map[string]string{
			"spark image":             mustSparkConfigHash(t, image, scHashTestSpec()),
			"executor memory":         mustSparkConfigHash(t, scHashTestCfg(), memory),
			"executor priority class": mustSparkConfigHash(t, priority, scHashTestSpec()),
			"auth on":                 mustSparkConfigHash(t, sparkAuthCfg(), scHashTestSpec()),
		} {
			if got == base {
				t.Errorf("%s: hash unchanged by a change to the rendered config", name)
			}
		}
	})

	// The auth-proxy embeds the static JWKS in its Envoy bootstrap, which it
	// reads once at startup, so rotated signing keys reach a running cluster
	// only by recreating it.
	t.Run("changes with the static JWKS", func(t *testing.T) {
		rotated := sparkAuthCfg()
		rotated.TrinoJWTJWKS = `{"keys":[{"kty":"RSA","use":"sig","kid":"k2","alg":"RS256","n":"def","e":"AQAB"}]}`
		if mustSparkConfigHash(t, rotated, scHashTestSpec()) == mustSparkConfigHash(t, sparkAuthCfg(), scHashTestSpec()) {
			t.Error("hash unchanged by a rotated static JWKS")
		}
	})

	// A rotated credential must not restart a cluster by itself, and nothing
	// derived from a credential belongs in an annotation. The hashed rendering
	// names the credentials only as env references the driver's shell expands
	// (with its backslashes doubled, see sparkCredentialConf).
	t.Run("leaves the credentials out", func(t *testing.T) {
		for name, cfg := range map[string]Config{"auth off": scHashTestCfg(), "auth on": sparkAuthCfg()} {
			e := newTestExecutor(cfg)
			auth, err := e.resolveSparkClusterAuth()
			if err != nil {
				t.Fatal(err)
			}
			r := e.renderSparkCluster(scHashTestSpec(), auth)
			input, err := json.Marshal([]map[string]any{r.cm, r.svc, r.dep})
			if err != nil {
				t.Fatal(err)
			}
			if m := catalogCredentialLiteral.Find(input); m != nil {
				t.Errorf("%s: the hashed rendering sets a catalog credential to a literal: %q", name, m)
			}
			for _, env := range []string{sparkCatalogCredentialEnv, awsAccessKeyIDEnv, awsSecretAccessKeyEnv} {
				if !strings.Contains(string(input), `"${`+env+`//`) {
					t.Errorf("%s: the hashed rendering does not take %s from the env", name, env)
				}
			}
		}
	})
}

// TestConfigHash_KeepsTheWarehouseEncoding pins that the shared configHash
// hashes a warehouse exactly as the JSON array of its five objects, nil ones
// as null in their positions. Running warehouses carry annotations computed
// that way, so any other encoding would restart every one of them.
func TestConfigHash_KeepsTheWarehouseEncoding(t *testing.T) {
	for _, mode := range []string{"", "static", "keda"} {
		for name, cfg := range map[string]Config{"auth off": hashTestCfg(), "auth on": authCfg()} {
			e := newTestExecutor(cfg)
			auth, err := e.resolveWarehouseAuth()
			if err != nil {
				t.Fatal(err)
			}
			r := e.renderWarehouse(hashTestSpec(mode), auth)
			b, err := json.Marshal([]map[string]any{r.cm, r.svc, r.coord, r.worker, r.scaled})
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(b)
			want := hex.EncodeToString(sum[:])
			if got := mustConfigHash(t, cfg, hashTestSpec(mode)); got != want {
				t.Errorf("%s, mode %q: warehouseConfigHash = %s, want the hash of the five-object array %s", name, mode, got, want)
			}
		}
	}
	nulls, err := configHash(nil, map[string]any{"a": 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(`[null,{"a":1},null]`))
	if want := hex.EncodeToString(sum[:]); nulls != want {
		t.Errorf("configHash(nil, {a:1}, nil) = %s, want the hash of [null,{\"a\":1},null] %s", nulls, want)
	}
}

// TestCreateSparkClusterResources_StampsConfigHash checks the posted
// Deployment carries the hash SparkClusterConfigStale will compare against,
// and that no other posted object carries it.
func TestCreateSparkClusterResources_StampsConfigHash(t *testing.T) {
	for name, cfg := range map[string]Config{"auth off": scHashTestCfg(), "auth on": sparkAuthCfg()} {
		t.Run(name, func(t *testing.T) {
			cfg.Namespace = "ns"
			cfg.TenantID = ""
			fake := &fakeK8s{postDefault: http.StatusCreated}
			if err := admitted(newWithClient(cfg, fake)).EnsureSparkClusterRunning(context.Background(), scHashTestSpec()); err != nil {
				t.Fatal(err)
			}
			want := mustSparkConfigHash(t, cfg, scHashTestSpec())
			var stamped int
			for i, body := range fake.postBodies {
				var obj struct {
					Metadata struct {
						Name        string            `json:"name"`
						Annotations map[string]string `json:"annotations"`
					} `json:"metadata"`
				}
				if err := json.Unmarshal(body, &obj); err != nil {
					t.Fatal(err)
				}
				got, ok := obj.Metadata.Annotations[configHashAnnotation]
				if !ok {
					continue
				}
				stamped++
				if obj.Metadata.Name != "spark-sc-abc12" || !strings.HasSuffix(fake.posts[i], "/deployments") {
					t.Errorf("config hash stamped on %s %s, want only the Deployment", fake.posts[i], obj.Metadata.Name)
				}
				if got != want {
					t.Errorf("stamped hash = %q, want sparkClusterConfigHash %q", got, want)
				}
			}
			if stamped != 1 {
				t.Errorf("%d posted objects carry the config hash, want exactly the Deployment", stamped)
			}
		})
	}
}

func TestSparkClusterConfigStale(t *testing.T) {
	current := mustSparkConfigHash(t, scHashTestCfg(), scHashTestSpec())
	depWith := func(annotations map[string]string) []byte {
		b, err := json.Marshal(map[string]any{"metadata": map[string]any{"name": "spark-sc-abc12", "annotations": annotations}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	otherTenant := scHashTestSpec()
	otherTenant.TenantID = "tenant-b"
	tenantCfg := scHashTestCfg()
	tenantCfg.TenantID = "tenant-a"
	noExecutorSA := scHashTestCfg()
	noExecutorSA.SparkExecutorServiceAccount = ""
	noS3 := scHashTestCfg()
	noS3.SparkS3CredentialsSecret = S3CredentialsSecret{}
	sparkOff := scHashTestCfg()
	sparkOff.SparkEnabled = false
	noCatalogSecret := scHashTestCfg()
	noCatalogSecret.CatalogCredentialsSecret = CatalogCredentialsSecret{}
	requireAuth := scHashTestCfg()
	requireAuth.RequireSparkClusterAuth = true
	newImage := scHashTestCfg()
	newImage.SparkImage = "spark:new"

	cases := []struct {
		name     string
		cfg      Config
		spec     domain.SparkClusterSpec
		resp     fakeGetResp
		want     bool
		wantErr  bool
		wantGets int
	}{
		{name: "matching annotation is current", resp: fakeGetResp{status: http.StatusOK, body: depWith(map[string]string{configHashAnnotation: current})}, wantGets: 1},
		{name: "a different annotation is stale", resp: fakeGetResp{status: http.StatusOK, body: depWith(map[string]string{configHashAnnotation: "0ld"})}, want: true, wantGets: 1},
		{name: "a Deployment from an older image is stale under a new one", cfg: newImage, resp: fakeGetResp{status: http.StatusOK, body: depWith(map[string]string{configHashAnnotation: current})}, want: true, wantGets: 1},
		{name: "other annotations but no hash is stale", resp: fakeGetResp{status: http.StatusOK, body: depWith(map[string]string{"other": "x"})}, want: true, wantGets: 1},
		{name: "no annotations at all is stale", resp: fakeGetResp{status: http.StatusOK, body: []byte(`{"metadata":{"name":"spark-sc-abc12"}}`)}, want: true, wantGets: 1},
		{name: "no Deployment is not stale", resp: fakeGetResp{status: http.StatusNotFound}, wantGets: 1},
		{name: "a GET error is returned", resp: fakeGetResp{err: errors.New("dial tcp: boom")}, wantErr: true, wantGets: 1},
		{name: "an unexpected status is an error", resp: fakeGetResp{status: http.StatusForbidden}, wantErr: true, wantGets: 1},
		{name: "an unparseable body is an error", resp: fakeGetResp{status: http.StatusOK, body: []byte("not json")}, wantErr: true, wantGets: 1},
		{name: "an invalid spec makes no k8s call", spec: domain.SparkClusterSpec{Name: "no-id"}, wantErr: true},
		{name: "another tenant's spec makes no k8s call", cfg: tenantCfg, spec: otherTenant, wantErr: true},
		{name: "required auth with no identity makes no k8s call", cfg: requireAuth, wantErr: true},
		{name: "no executor ServiceAccount makes no k8s call", cfg: noExecutorSA, wantErr: true},
		{name: "no Spark object-store Secret makes no k8s call", cfg: noS3, wantErr: true},
		{name: "Spark switched off makes no k8s call", cfg: sparkOff, wantErr: true},
		{name: "no catalog credentials Secret makes no k8s call", cfg: noCatalogSecret, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			if cfg.Namespace == "" {
				cfg = scHashTestCfg()
			}
			spec := tc.spec
			if spec.ID == "" && spec.Name == "" {
				spec = scHashTestSpec()
			}
			fake := &fakeK8s{getByPath: map[string]fakeGetResp{scHashTestDepPath: tc.resp}, getDefault: fakeGetResp{err: errors.New("unexpected path")}}
			got, err := newWithClient(cfg, fake).SparkClusterConfigStale(context.Background(), spec)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("stale = %v, want %v", got, tc.want)
			}
			if len(fake.gets) != tc.wantGets {
				t.Errorf("gets = %v, want %d", fake.gets, tc.wantGets)
			}
			if len(fake.posts)+len(fake.deletes)+len(fake.patches) != 0 {
				t.Errorf("the check wrote: posts=%v deletes=%v patches=%v", fake.posts, fake.deletes, fake.patches)
			}
		})
	}
}
