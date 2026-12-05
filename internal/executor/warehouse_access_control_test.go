package executor

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// wantAccessControl is the coordinator's access-control.properties, spelled
// out rather than taken from the code under test, so any changed line fails
// here: Trino's OPA plugin asking the loopback sidecar for each decision,
// forwarding the user's token, logging no request, and leaving permission
// management to the connector.
const wantAccessControl = "access-control.name=opa\n" +
	"opa.policy.uri=http://127.0.0.1:8181/v1/data/allodium/trino/allow\n" +
	"opa.policy.batched-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batch\n" +
	"opa.policy.row-filters-uri=http://127.0.0.1:8181/v1/data/allodium/trino/rowFilters\n" +
	"opa.policy.batch-column-masking-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batchColumnMasks\n" +
	"opa.identity.extra-credentials-keys=token\n" +
	"opa.log-requests=false\n" +
	"opa.log-responses=false\n" +
	"opa.allow-permission-management-operations=true\n"

// wantOPAArgs is the sidecar's command line: the API on loopback only, the
// probes' diagnostic listener, error-level logs and no decision log, so no
// request body, which carries the token, is ever logged, and every request
// authorized by the sidecar's own policy, loaded beside the access policy.
var wantOPAArgs = []string{
	"run", "--server",
	"--addr=127.0.0.1:8181",
	"--diagnostic-addr=0.0.0.0:8282",
	"--log-level=error",
	"--disable-telemetry",
	"--authorization=basic",
	"/etc/opa/policy/allodium.rego",
	"/etc/opa/policy/system_authz.rego",
	"/etc/opa/policy/data.json",
}

// wantOPAMounts is where the sidecar finds each file it loads, by ConfigMap
// key: exactly the paths wantOPAArgs names.
var wantOPAMounts = map[string]string{
	"opa-policy.rego": "/etc/opa/policy/allodium.rego",
	"opa-authz.rego":  "/etc/opa/policy/system_authz.rego",
	"opa-data.json":   "/etc/opa/policy/data.json",
}

// acTestConfigs are the three auth modes a warehouse renders in.
func acTestConfigs() map[string]Config {
	return map[string]Config{
		"auth off":    {Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds},
		"auth static": authCfg(),
		"auth uri":    authURICfg(),
	}
}

// podContainers returns a rendered Deployment's pod containers.
func podContainers(t *testing.T, dep map[string]any) []map[string]any {
	t.Helper()
	return podSpecOf(t, dep)["containers"].([]map[string]any)
}

// containerNames lists containers' names in order.
func containerNames(containers []map[string]any) []string {
	names := make([]string, 0, len(containers))
	for _, c := range containers {
		names = append(names, c["name"].(string))
	}
	return names
}

// TestWarehouse_AccessControlOnCoordinator checks, in every auth mode and
// worker mode, that the coordinator runs Trino's OPA access control against
// a sidecar in its own pod, mounted where Trino reads it
// (etc/access-control.properties), and that workers get neither. It also
// checks that every config mount of every container on any node refers to a
// key the ConfigMap actually has, so a renamed key cannot leave a pod
// mounting an empty file.
func TestWarehouse_AccessControlOnCoordinator(t *testing.T) {
	for name, cfg := range acTestConfigs() {
		for _, mode := range []string{"", "static", "keda"} {
			t.Run(name+"/"+orDef(mode, "none"), func(t *testing.T) {
				e := newTestExecutor(cfg)
				auth, err := e.resolveWarehouseAuth()
				if err != nil {
					t.Fatal(err)
				}
				w := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: mode, WorkerHeapSizeGb: 2, WorkerMaxReplicas: 2}
				pre := whShortName(w.ID)
				data := configMapData(t, e.buildWhConfigMap(w, pre, pre+"-config", auth))

				if got := data["access-control.properties"]; got != wantAccessControl {
					t.Errorf("access-control.properties =\n%s\nwant exactly\n%s", got, wantAccessControl)
				}
				for key, want := range map[string]string{"opa-policy.rego": whOPAPolicy, "opa-authz.rego": whOPAAuthzPolicy} {
					if got := data[key]; got != want || got == "" {
						t.Errorf("%s is not the embedded policy verbatim:\n%s", key, got)
					}
				}

				coord := podContainers(t, e.buildWhCoordDeployment(w, pre, pre+"-config", auth))
				if got := containerNames(coord); !reflect.DeepEqual(got, []string{"trino", "opa"}) {
					t.Fatalf("coordinator containers = %v, want [trino opa]", got)
				}
				var mountedAt []string
				for _, m := range coord[0]["volumeMounts"].([]map[string]any) {
					if m["subPath"] == "access-control.properties" {
						mountedAt = append(mountedAt, m["mountPath"].(string))
					}
				}
				if len(mountedAt) != 1 || mountedAt[0] != "/etc/trino/access-control.properties" {
					t.Errorf("trino mounts access-control.properties at %v, want [/etc/trino/access-control.properties]", mountedAt)
				}
				assertOPASidecar(t, coord[1])
				for _, c := range coord {
					assertConfigMountsExist(t, "coordinator container "+c["name"].(string), c["volumeMounts"].([]map[string]any), data)
				}

				if mode != "" {
					worker := podContainers(t, e.buildWhWorkerDeployment(w, pre, pre+"-config", auth))
					if got := containerNames(worker); !reflect.DeepEqual(got, []string{"trino"}) {
						t.Errorf("worker containers = %v, want only [trino]: workers analyse no queries", got)
					}
					for _, c := range worker {
						assertConfigMountsExist(t, "worker container "+c["name"].(string), c["volumeMounts"].([]map[string]any), data)
					}
				}
			})
		}
	}
}

// assertOPASidecar checks the OPA container: exactly the expected args, a
// readiness and liveness probe on /health of the diagnostic port, which is
// its one container port, no env, and a locked-down security context.
func assertOPASidecar(t *testing.T, opa map[string]any) {
	t.Helper()
	args, _ := opa["args"].([]string)
	if !reflect.DeepEqual(args, wantOPAArgs) {
		t.Errorf("opa args = %v, want %v", args, wantOPAArgs)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--log-level") && a != "--log-level=error" {
			t.Errorf("opa args set another log level: %q", a)
		}
		if strings.Contains(a, "decision_logs") || strings.HasPrefix(a, "--set") || strings.HasPrefix(a, "--config-file") {
			t.Errorf("opa args configure logging or plugins: %q", a)
		}
	}
	got := map[string]string{}
	for _, m := range opa["volumeMounts"].([]map[string]any) {
		if m["name"] == "config" {
			got[m["subPath"].(string)] = m["mountPath"].(string)
		}
	}
	if !reflect.DeepEqual(got, wantOPAMounts) {
		t.Errorf("opa config mounts = %v, want %v", got, wantOPAMounts)
	}
	if _, ok := opa["env"]; ok {
		t.Errorf("opa container has env %v, want none", opa["env"])
	}
	wantPorts := []map[string]any{{"name": "opa-diag", "containerPort": 8282, "protocol": "TCP"}}
	if !reflect.DeepEqual(opa["ports"], wantPorts) {
		t.Errorf("opa ports = %v, want only %v (the API on 8181 is loopback, never a container port)", opa["ports"], wantPorts)
	}
	for _, probe := range []string{"readinessProbe", "livenessProbe"} {
		p, _ := opa[probe].(map[string]any)
		if get, _ := p["httpGet"].(map[string]any); get["path"] != "/health" || get["port"] != "opa-diag" {
			t.Errorf("opa %s = %v, want httpGet /health on opa-diag", probe, p)
		}
	}
	sc, _ := opa["securityContext"].(map[string]any)
	if sc["runAsNonRoot"] != true || sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true ||
		!reflect.DeepEqual(sc["capabilities"], map[string]any{"drop": []string{"ALL"}}) {
		t.Errorf("opa securityContext not restrictive: %v", sc)
	}
	if opa["resources"].(map[string]any)["limits"].(map[string]any)["memory"] == nil {
		t.Error("opa container must set a memory limit")
	}
}

// TestWarehouse_OPAData checks the identity document the policy verifies
// tokens with, in every auth mode: empty with auth off; the issuer, audience
// and static public keys by kid, and no endpoint, in static mode; the issuer,
// audience and live endpoint in URI mode, with the trust file only when a CA
// Secret is configured. The OPA container mounts the merged CA exactly when
// the trino container does, at the same path, so caFile resolves in both.
func TestWarehouse_OPAData(t *testing.T) {
	withCA := func(cfg Config) Config {
		cfg.TrinoJWTJWKSCASecretName = "cp-ca"
		return cfg
	}
	const issuer, audience = "https://kc/realms/tenant-a", "trino-tenant-a"
	tests := []struct {
		name   string
		cfg    Config
		want   map[string]any
		wantCA bool
	}{
		{name: "auth off", cfg: acTestConfigs()["auth off"], want: map[string]any{}},
		{name: "auth off with CA", cfg: withCA(acTestConfigs()["auth off"]), want: map[string]any{}},
		{name: "static", cfg: authCfg(), want: map[string]any{"identity": map[string]any{
			"issuer": issuer, "audience": audience, "keys": map[string]any{"k1": "<pem of k1>"},
		}}},
		{name: "static with CA", cfg: withCA(authCfg()), want: map[string]any{"identity": map[string]any{
			"issuer": issuer, "audience": audience, "keys": map[string]any{"k1": "<pem of k1>"},
		}}},
		{name: "uri", cfg: authURICfg(), want: map[string]any{"identity": map[string]any{
			"issuer": issuer, "audience": audience, "jwksUri": authTestJWKSURI,
		}}},
		{name: "uri with CA", cfg: withCA(authURICfg()), wantCA: true, want: map[string]any{"identity": map[string]any{
			"issuer": issuer, "audience": audience, "jwksUri": authTestJWKSURI,
			"caFile": "/etc/trino/control-plane-ca/ca-bundle.pem",
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestExecutor(tt.cfg)
			auth, err := e.resolveWarehouseAuth()
			if err != nil {
				t.Fatal(err)
			}
			w := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
			pre := whShortName(w.ID)
			raw := configMapData(t, e.buildWhConfigMap(w, pre, pre+"-config", auth))["opa-data.json"]
			var got map[string]any
			if err := json.Unmarshal([]byte(raw), &got); err != nil {
				t.Fatalf("opa-data.json is not JSON: %v\n%s", err, raw)
			}
			// The static key is the vetted PEM Trino mounts, never the raw JWK.
			if id, ok := got["identity"].(map[string]any); ok {
				if keys, ok := id["keys"].(map[string]any); ok {
					if pem, _ := keys["k1"].(string); strings.HasPrefix(pem, "-----BEGIN PUBLIC KEY-----\n") && pem == auth.trino.KeyFiles[0].PEM {
						keys["k1"] = "<pem of k1>"
					}
				}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("opa-data.json = %s, want %v", raw, tt.want)
			}

			coord := podContainers(t, e.buildWhCoordDeployment(w, pre, pre+"-config", auth))
			trinoCA := findNamed(coord[0]["volumeMounts"].([]map[string]any), jwksCAMergedVolumeName)
			opaCA := findNamed(coord[1]["volumeMounts"].([]map[string]any), jwksCAMergedVolumeName)
			if (opaCA != nil) != tt.wantCA || !reflect.DeepEqual(opaCA, trinoCA) {
				t.Errorf("opa CA mount = %v, trino CA mount = %v; want both %v", opaCA, trinoCA, map[bool]string{true: "present and equal", false: "absent"}[tt.wantCA])
			}
			if opaCA != nil && (opaCA["mountPath"] != jwksCADir || opaCA["readOnly"] != true) {
				t.Errorf("opa must mount the merged CA read-only at %s, got %v", jwksCADir, opaCA)
			}
		})
	}
}

// TestWarehouse_OPADataStable checks the identity document renders byte for
// byte the same every time, since it feeds the warehouse's config hash.
func TestWarehouse_OPADataStable(t *testing.T) {
	cfg := authCfg()
	cfg.TrinoJWTJWKS = `{"keys":[` + authTestJWK + `,` + strings.Replace(authTestJWK, `"k1"`, `"k0"`, 1) + `]}`
	e := newTestExecutor(cfg)
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	first := whOPAData(auth)
	for range 20 {
		if got := whOPAData(auth); got != first {
			t.Fatalf("opa-data.json changed between renders:\n%s\n%s", first, got)
		}
	}
	if i0, i1 := strings.Index(first, `"k0"`), strings.Index(first, `"k1"`); i0 < 0 || i1 < 0 || i0 > i1 {
		t.Errorf("keys must be sorted by kid: %s", first)
	}
}

// TestWarehouse_OPAImage checks the sidecar runs the pinned OPA image by
// default and a configured one when set.
func TestWarehouse_OPAImage(t *testing.T) {
	for _, tt := range []struct{ name, configured, want string }{
		{"default", "", defaultTrinoOPAImage},
		{"blank", "  ", defaultTrinoOPAImage},
		{"configured", " registry.example/mirror/opa@sha256:abc ", "registry.example/mirror/opa@sha256:abc"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := acTestConfigs()["auth off"]
			cfg.TrinoOPAImage = tt.configured
			e := newTestExecutor(cfg)
			w := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
			coord := podContainers(t, e.buildWhCoordDeployment(w, whShortName(w.ID), "cm", warehouseAuth{}))
			i := slices.IndexFunc(coord, func(c map[string]any) bool { return c["name"] == "opa" })
			if i < 0 {
				t.Fatal("coordinator has no opa container")
			}
			if coord[i]["image"] != tt.want || coord[i]["imagePullPolicy"] != "IfNotPresent" {
				t.Errorf("opa image = %v (%v), want %q (IfNotPresent)", coord[i]["image"], coord[i]["imagePullPolicy"], tt.want)
			}
		})
	}
	if !strings.Contains(defaultTrinoOPAImage, "@sha256:") {
		t.Errorf("default OPA image %q must be pinned by digest", defaultTrinoOPAImage)
	}
}

func assertConfigMountsExist(t *testing.T, node string, mounts []map[string]any, data map[string]string) {
	t.Helper()
	for _, m := range mounts {
		if m["name"] != "config" {
			continue
		}
		sub, _ := m["subPath"].(string)
		if _, ok := data[sub]; !ok {
			t.Errorf("%s mounts ConfigMap key %q at %v, but the ConfigMap has no such key", node, sub, m["mountPath"])
		}
	}
}

// TestWarehouse_CatalogRunsAsTheQueryingUser checks, in every auth mode, that
// the lakehouse catalog runs with session=USER: Polaris then authorizes each
// query as its user, through the token the gateway passes as the extra
// credential, not as the Trino principal. The Trino principal holds no grants,
// so a catalog without the user session could read nothing at all.
func TestWarehouse_CatalogRunsAsTheQueryingUser(t *testing.T) {
	for name, cfg := range acTestConfigs() {
		t.Run(name, func(t *testing.T) {
			e := newTestExecutor(cfg)
			auth, err := e.resolveWarehouseAuth()
			if err != nil {
				t.Fatal(err)
			}
			w := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
			pre := whShortName(w.ID)
			lakehouse := configMapData(t, e.buildWhConfigMap(w, pre, pre+"-config", auth))["lakehouse.properties"]
			if n := strings.Count(lakehouse, "iceberg.rest-catalog.session="); n != 1 || !strings.Contains(lakehouse, "\niceberg.rest-catalog.session=USER\n") {
				t.Errorf("lakehouse.properties must set iceberg.rest-catalog.session=USER exactly once:\n%s", lakehouse)
			}
			// A refresh near the token's expiry would replace the user's
			// token with the Trino principal's for the rest of the query.
			if n := strings.Count(lakehouse, "iceberg.rest-catalog.oauth2.token-refresh-enabled="); n != 1 ||
				!strings.Contains(lakehouse, "\niceberg.rest-catalog.oauth2.token-refresh-enabled=false\n") {
				t.Errorf("lakehouse.properties must set iceberg.rest-catalog.oauth2.token-refresh-enabled=false exactly once:\n%s", lakehouse)
			}
			if strings.Contains(lakehouse, "iceberg.rest-catalog.oauth2.token-exchange-enabled=false") {
				t.Errorf("lakehouse.properties turns token exchange off, which sends any refresh straight to the Trino principal's credentials:\n%s", lakehouse)
			}
		})
	}
}

// TestWarehouse_CatalogTokenEndpointIsPolaris checks, in every auth mode and
// with and without vended credentials, that the lakehouse catalog's OAuth2
// token endpoint is Polaris's own: the catalog URI's v1/oauth/tokens, which
// the Iceberg client uses when oauth2.server-uri is unset.
//
// A definer view read by anyone but its owner runs under the owner's name
// with no token, and the Iceberg client asks the token endpoint to exchange
// an unsigned token naming that owner. Polaris refuses, so the view's body
// fails closed. An endpoint that honoured the exchange would give the body a
// token for whichever owner the view records, a name anyone who can write the
// view may set, and every reader would read with that owner's grants.
func TestWarehouse_CatalogTokenEndpointIsPolaris(t *testing.T) {
	const catalogURI = "http://polaris:8181/api/catalog"
	cfgs := map[string]Config{
		"auth off":    {Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds},
		"auth static": authCfg(),
		"auth uri":    authURICfg(),
	}
	for name, cfg := range cfgs {
		for _, vended := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/vended=%t", name, vended), func(t *testing.T) {
				cfg.IcebergRestURL = catalogURI
				cfg.WarehouseVendedCredentials = vended
				e := newTestExecutor(cfg)
				auth, err := e.resolveWarehouseAuth()
				if err != nil {
					t.Fatal(err)
				}
				w := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
				pre := whShortName(w.ID)
				lakehouse := configMapData(t, e.buildWhConfigMap(w, pre, pre+"-config", auth))["lakehouse.properties"]
				if got, want := catalogTokenEndpoint(t, lakehouse), catalogURI+"/v1/oauth/tokens"; got != want {
					t.Errorf("the catalog's token endpoint is %q, want Polaris's own %q:\n%s", got, want, lakehouse)
				}
			})
		}
	}
}

// catalogTokenEndpoint returns the token endpoint the Iceberg REST client
// derives from a Trino catalog file: oauth2.server-uri when set, otherwise
// the catalog URI's v1/oauth/tokens. A key set twice fails the test, since
// which value Trino keeps is not this test's to guess.
func catalogTokenEndpoint(t *testing.T, properties string) string {
	t.Helper()
	const prefix = "iceberg.rest-catalog."
	values := map[string]string{}
	for _, line := range strings.Split(properties, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.HasPrefix(key, prefix) {
			continue
		}
		key = strings.TrimSpace(strings.TrimPrefix(key, prefix))
		if _, dup := values[key]; dup {
			t.Fatalf("%s%s is set more than once:\n%s", prefix, key, properties)
		}
		values[key] = strings.TrimSpace(value)
	}
	if uri, ok := values["oauth2.server-uri"]; ok {
		return uri
	}
	return strings.TrimSuffix(values["uri"], "/") + "/v1/oauth/tokens"
}
