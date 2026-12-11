package executor

// Tests for the warehouse config hash: what it covers and what it leaves out,
// that createWarehouseResources stamps it on the coordinator, and that
// WarehouseConfigStale compares a live coordinator against it with one GET.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

const hashTestCoordPath = "/apis/apps/v1/namespaces/ns/deployments/trino-wh-abc12"

func hashTestCfg() Config {
	return Config{Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds}
}

func hashTestSpec(workerMode string) domain.WarehouseSpec {
	s := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: workerMode}
	if workerMode != "" {
		s.WorkerHeapSizeGb = 2
		s.WorkerMaxReplicas = 3
	}
	if workerMode == "keda" {
		s.WorkerMinReplicas = 1
	}
	return s
}

func mustConfigHash(t *testing.T, cfg Config, spec domain.WarehouseSpec) string {
	t.Helper()
	e := newTestExecutor(cfg)
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	h, err := e.warehouseConfigHash(spec, auth)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestWarehouseConfigHash(t *testing.T) {
	base := mustConfigHash(t, hashTestCfg(), hashTestSpec(""))

	t.Run("is a hex sha256", func(t *testing.T) {
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(base) {
			t.Errorf("hash = %q, want 64 lowercase hex characters", base)
		}
	})

	t.Run("is deterministic", func(t *testing.T) {
		for _, mode := range []string{"", "static", "keda"} {
			a := mustConfigHash(t, hashTestCfg(), hashTestSpec(mode))
			b := mustConfigHash(t, hashTestCfg(), hashTestSpec(mode))
			if a != b {
				t.Errorf("mode %q: two renders of the same spec hash differently: %s vs %s", mode, a, b)
			}
		}
		authA := mustConfigHash(t, authCfg(), hashTestSpec("static"))
		authB := mustConfigHash(t, authCfg(), hashTestSpec("static"))
		if authA != authB {
			t.Errorf("auth on: two renders hash differently: %s vs %s", authA, authB)
		}
		bundle := hashTestCfg()
		bundle.TrinoRuleBundle = testRuleBundle
		if a, b := mustConfigHash(t, bundle, hashTestSpec("")), mustConfigHash(t, bundle, hashTestSpec("")); a != b {
			t.Errorf("rule bundle: two renders hash differently: %s vs %s", a, b)
		}
	})

	// Turning the rule bundle on or off, pointing it elsewhere, or running
	// coordinators as another ServiceAccount restarts running warehouses
	// onto the new sidecar config and pod identity.
	t.Run("changes with the rule bundle", func(t *testing.T) {
		with := func(b TrinoRuleBundle) string {
			cfg := hashTestCfg()
			cfg.TrinoRuleBundle = b
			return mustConfigHash(t, cfg, hashTestSpec(""))
		}
		on := with(testRuleBundle)
		otherURL, otherSA := testRuleBundle, testRuleBundle
		otherURL.URL = "http://gateway-rules.other:9196"
		otherSA.ServiceAccount = "other-warehouse"
		for name, got := range map[string]string{
			"off":                   base,
			"other url":             with(otherURL),
			"other service account": with(otherSA),
		} {
			if got == on {
				t.Errorf("%s: hash equals the configured rule bundle's", name)
			}
		}
	})

	t.Run("changes with the rendered config", func(t *testing.T) {
		image := hashTestCfg()
		image.TrinoImage = "trino:other"
		heap := hashTestSpec("")
		heap.HeapSizeGb = 4
		vcpus := hashTestSpec("")
		vcpus.VCPUs = 4
		catalog := hashTestCfg()
		catalog.IcebergRestURL = "http://polaris:8181/api/catalog"
		for name, got := range map[string]string{
			"trino image":       mustConfigHash(t, image, hashTestSpec("")),
			"coordinator heap":  mustConfigHash(t, hashTestCfg(), heap),
			"coordinator vcpus": mustConfigHash(t, hashTestCfg(), vcpus),
			"catalog uri":       mustConfigHash(t, catalog, hashTestSpec("")),
			"auth on":           mustConfigHash(t, authCfg(), hashTestSpec("")),
		} {
			if got == base {
				t.Errorf("%s: hash unchanged by a change to the rendered config", name)
			}
		}
	})

	// A warehouse started in one storage mode is recreated in the other,
	// rather than keeping, or going on without, the static key.
	t.Run("differs between storage modes in every worker mode", func(t *testing.T) {
		for _, mode := range []string{"", "static", "keda"} {
			catalogOnly := mustConfigHash(t, hashTestCfg(), hashTestSpec(mode))
			if mustConfigHash(t, vended(hashTestCfg()), hashTestSpec(mode)) == catalogOnly {
				t.Errorf("mode %q: vended and catalog-only storage hash the same", mode)
			}
		}
	})

	t.Run("differs across worker modes", func(t *testing.T) {
		seen := map[string]string{}
		for _, mode := range []string{"", "static", "keda"} {
			h := mustConfigHash(t, hashTestCfg(), hashTestSpec(mode))
			if prev, ok := seen[h]; ok {
				t.Errorf("modes %q and %q hash the same", prev, mode)
			}
			seen[h] = mode
		}
	})

	// A rotated credential must not restart a warehouse by itself, and nothing
	// derived from a credential belongs in an annotation. The hashed rendering
	// names the credential only as an env reference, so neither can happen.
	t.Run("leaves the catalog credentials out", func(t *testing.T) {
		for _, mode := range []string{"", "static", "keda"} {
			for name, cfg := range map[string]Config{"auth off": hashTestCfg(), "auth on": authCfg()} {
				e := newTestExecutor(cfg)
				auth, err := e.resolveWarehouseAuth()
				if err != nil {
					t.Fatal(err)
				}
				r := e.renderWarehouse(hashTestSpec(mode), auth)
				input, err := json.Marshal([]map[string]any{r.cm, r.svc, r.coord, r.worker, r.scaled})
				if err != nil {
					t.Fatal(err)
				}
				if m := catalogCredentialLiteral.Find(input); m != nil {
					t.Errorf("%s, mode %q: the hashed rendering sets a catalog credential to a literal: %q", name, mode, m)
				}
				if !strings.Contains(string(input), "oauth2.credential=${ENV:"+trinoCatalogCredentialEnv+"}") {
					t.Errorf("%s, mode %q: the hashed rendering does not take the catalog credential from the env", name, mode)
				}
			}
		}
	})

	t.Run("stamping does not change the rendering or the hash", func(t *testing.T) {
		e := newTestExecutor(hashTestCfg())
		r := e.renderWarehouse(hashTestSpec(""), warehouseAuth{})
		before, err := json.Marshal(r.coord)
		if err != nil {
			t.Fatal(err)
		}
		stamped := withConfigHash(r.coord, base)
		after, err := json.Marshal(r.coord)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Errorf("withConfigHash mutated the deployment it was given:\nbefore: %s\nafter:  %s", before, after)
		}
		md := stamped["metadata"].(map[string]any)
		if got := md["annotations"].(map[string]string)[configHashAnnotation]; got != base {
			t.Errorf("stamped annotation = %q, want %q", got, base)
		}
		delete(md, "annotations")
		if !reflect.DeepEqual(stamped, r.coord) {
			t.Error("the stamped deployment differs from the original by more than the annotation")
		}
		if again := mustConfigHash(t, hashTestCfg(), hashTestSpec("")); again != base {
			t.Errorf("hash changed after stamping: %s vs %s", again, base)
		}
	})
}

// TestCreateWarehouseResources_StampsConfigHash checks the posted coordinator
// carries the hash WarehouseConfigStale will compare against, and that no
// other posted object carries it.
func TestCreateWarehouseResources_StampsConfigHash(t *testing.T) {
	for _, mode := range []string{"", "static", "keda"} {
		t.Run("mode "+mode, func(t *testing.T) {
			fake := &fakeK8s{postDefault: http.StatusCreated}
			e := newWithClient(hashTestCfg(), fake)
			spec := hashTestSpec(mode)
			if err := e.createWarehouseResources(context.Background(), spec, warehouseAuth{}); err != nil {
				t.Fatal(err)
			}
			want := mustConfigHash(t, hashTestCfg(), spec)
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
				if obj.Metadata.Name != "trino-wh-abc12" || !strings.HasSuffix(fake.posts[i], "/deployments") {
					t.Errorf("config hash stamped on %s %s, want only the coordinator", fake.posts[i], obj.Metadata.Name)
				}
				if got != want {
					t.Errorf("stamped hash = %q, want warehouseConfigHash %q", got, want)
				}
			}
			if stamped != 1 {
				t.Errorf("%d posted objects carry the config hash, want exactly the coordinator", stamped)
			}
		})
	}
}

func TestWarehouseConfigStale(t *testing.T) {
	current := mustConfigHash(t, hashTestCfg(), hashTestSpec(""))
	coordWith := func(annotations map[string]string) []byte {
		b, err := json.Marshal(map[string]any{"metadata": map[string]any{"name": "trino-wh-abc12", "annotations": annotations}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	invalid := hashTestSpec("")
	invalid.HeapSizeGb = 0
	otherTenant := hashTestSpec("")
	otherTenant.TenantID = "tenant-b"
	tenantCfg := hashTestCfg()
	tenantCfg.TenantID = "tenant-a"
	noS3 := hashTestCfg()
	noS3.S3CredentialsSecret = S3CredentialsSecret{}
	vendedNoS3 := vended(noS3)
	vendedCurrent := mustConfigHash(t, vendedNoS3, hashTestSpec(""))
	renamedCatalogSecret := hashTestCfg()
	renamedCatalogSecret.CatalogCredentialsSecret.Name = "other-catalog-credentials"
	noCatalogSecret := hashTestCfg()
	noCatalogSecret.CatalogCredentialsSecret = CatalogCredentialsSecret{}
	workerMatching := workerMatchingSelectorHash(t)

	cases := []struct {
		name     string
		cfg      Config
		spec     domain.WarehouseSpec
		resp     fakeGetResp
		want     bool
		wantErr  bool
		wantGets int
	}{
		{name: "matching annotation is current", resp: fakeGetResp{status: http.StatusOK, body: coordWith(map[string]string{configHashAnnotation: current})}, wantGets: 1},
		{name: "a different annotation is stale", resp: fakeGetResp{status: http.StatusOK, body: coordWith(map[string]string{configHashAnnotation: "0ld"})}, want: true, wantGets: 1},
		{name: "other annotations but no hash is stale", resp: fakeGetResp{status: http.StatusOK, body: coordWith(map[string]string{"other": "x"})}, want: true, wantGets: 1},
		{name: "no annotations at all is stale", resp: fakeGetResp{status: http.StatusOK, body: []byte(`{"metadata":{"name":"trino-wh-abc12"}}`)}, want: true, wantGets: 1},
		{name: "no coordinator is not stale", resp: fakeGetResp{status: http.StatusNotFound}, wantGets: 1},
		{name: "a GET error is returned", resp: fakeGetResp{err: errors.New("dial tcp: boom")}, wantErr: true, wantGets: 1},
		{name: "an unexpected status is an error", resp: fakeGetResp{status: http.StatusForbidden}, wantErr: true, wantGets: 1},
		{name: "an unparseable body is an error", resp: fakeGetResp{status: http.StatusOK, body: []byte("not json")}, wantErr: true, wantGets: 1},
		{name: "an invalid spec makes no k8s call", spec: invalid, wantErr: true},
		{name: "another tenant's spec makes no k8s call", cfg: tenantCfg, spec: otherTenant, wantErr: true},
		{name: "no object-store Secret makes no k8s call", cfg: noS3, wantErr: true},
		{name: "no catalog credentials Secret makes no k8s call", cfg: noCatalogSecret, wantErr: true},
		{name: "a coordinator referencing another catalog credentials Secret is stale", cfg: renamedCatalogSecret, resp: fakeGetResp{status: http.StatusOK, body: coordWith(map[string]string{configHashAnnotation: current})}, want: true, wantGets: 1},
		{name: "vended credentials need no object-store Secret", cfg: vendedNoS3, resp: fakeGetResp{status: http.StatusOK, body: coordWith(map[string]string{configHashAnnotation: vendedCurrent})}, wantGets: 1},
		{name: "a coordinator whose selector also matches the workers is stale", resp: fakeGetResp{status: http.StatusOK, body: coordWith(map[string]string{configHashAnnotation: workerMatching})}, want: true, wantGets: 1},
		{name: "a catalog-only coordinator is stale under vended credentials", cfg: vendedNoS3, resp: fakeGetResp{status: http.StatusOK, body: coordWith(map[string]string{configHashAnnotation: current})}, want: true, wantGets: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			if cfg.Namespace == "" {
				cfg = hashTestCfg()
			}
			spec := tc.spec
			if spec.ID == "" {
				spec = hashTestSpec("")
			}
			fake := &fakeK8s{getByPath: map[string]fakeGetResp{hashTestCoordPath: tc.resp}, getDefault: fakeGetResp{err: errors.New("unexpected path")}}
			got, err := newWithClient(cfg, fake).WarehouseConfigStale(context.Background(), spec)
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

// workerMatchingSelectorHash is the config hash of hashTestSpec("")'s
// rendering with the coordinator selecting on app and warehouse-id alone, a
// selector the workers' pods also match. A Deployment's selector cannot be
// changed in place, so a coordinator created from such a rendering is
// replaced only if WarehouseConfigStale reports it.
func workerMatchingSelectorHash(t *testing.T) string {
	t.Helper()
	spec := hashTestSpec("")
	e := newTestExecutor(hashTestCfg())
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	r := e.renderWarehouse(spec, auth)
	r.coord["spec"].(map[string]any)["selector"] = map[string]any{
		"matchLabels": map[string]string{"app": appLabel, "warehouse-id": spec.ID},
	}
	h, err := configHash(r.cm, r.svc, r.coord, r.worker, r.scaled)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
