package executor

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/allodium-co/dataplane/internal/domain"
)

// testRuleBundle is a rule bundle as the agent chart configures it.
var testRuleBundle = TrinoRuleBundle{URL: "http://gateway-rules:9196", ServiceAccount: "allodium-warehouse"}

// wantRuleBundleConfig is the sidecar's config file for testRuleBundle,
// spelled out rather than taken from the code under test: long-poll the
// verifier's bundle endpoint for up to 30 seconds a request, retrying within
// 1 to 5 seconds, with the projected token from the mounted file, and
// nothing else, so no decision log, status report or discovery.
const wantRuleBundleConfig = `services:
  verifier:
    url: "http://gateway-rules:9196"
    credentials:
      bearer:
        token_path: /var/run/allodium/rule-bundle/token
bundles:
  rules:
    service: verifier
    resource: /v1/rule-bundle
    polling:
      min_delay_seconds: 1
      max_delay_seconds: 5
      long_polling_timeout_seconds: 30
`

// wantRuleBundleVolume is the token's projected volume: one ServiceAccount
// token for the verifier's audience, living ten minutes, as the file token,
// read-only for everyone.
var wantRuleBundleVolume = map[string]any{
	"name": "rule-bundle-token",
	"projected": map[string]any{
		"defaultMode": 0o444,
		"sources": []map[string]any{{
			"serviceAccountToken": map[string]any{
				"audience":          "allodium-rule-bundle",
				"expirationSeconds": 600,
				"path":              "token",
			},
		}},
	},
}

// ruleBundleTestConfigs are the auth modes a warehouse renders in, plus URI
// mode with a JWKS CA, which adds an init container, each with or without a
// rule bundle.
func ruleBundleTestConfigs(bundle TrinoRuleBundle) map[string]Config {
	cfgs := acTestConfigs()
	withCA := authURICfg()
	withCA.TrinoJWTJWKSCASecretName = "cp-ca"
	cfgs["auth uri with CA"] = withCA
	for name, cfg := range cfgs {
		cfg.TrinoRuleBundle = bundle
		cfgs[name] = cfg
	}
	return cfgs
}

// ruleBundleRender is what one warehouse renders that the rule bundle
// touches: the ConfigMap's data, and the coordinator's and (with workers)
// the worker's pod specs.
type ruleBundleRender struct {
	data   map[string]string
	coord  map[string]any
	worker map[string]any
}

func renderForRuleBundle(t *testing.T, cfg Config) ruleBundleRender {
	t.Helper()
	e := newTestExecutor(cfg)
	auth, err := e.resolveWarehouseAuth()
	if err != nil {
		t.Fatal(err)
	}
	w := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: "static", WorkerHeapSizeGb: 2, WorkerMaxReplicas: 2}
	pre := whShortName(w.ID)
	return ruleBundleRender{
		data:   configMapData(t, e.buildWhConfigMap(w, pre, pre+"-config", auth)),
		coord:  podSpecOf(t, e.buildWhCoordDeployment(w, pre, pre+"-config", auth)),
		worker: podSpecOf(t, e.buildWhWorkerDeployment(w, pre, pre+"-config", auth)),
	}
}

// specContainers is every container of a pod spec, init containers included.
func specContainers(spec map[string]any) []map[string]any {
	containers, _ := spec["containers"].([]map[string]any)
	inits, _ := spec["initContainers"].([]map[string]any)
	return slices.Concat(containers, inits)
}

// specVolumes is a pod spec's volumes.
func specVolumes(spec map[string]any) []map[string]any {
	v, _ := spec["volumes"].([]map[string]any)
	return v
}

// opaDataDoc parses the sidecar's data document.
func opaDataDoc(t *testing.T, raw string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("opa-data.json is not JSON: %v\n%s", err, raw)
	}
	return doc
}

// TestWarehouse_RuleBundleSidecar checks, in every auth mode, that a
// configured rule bundle runs the coordinator, and only it, as the bundle's
// ServiceAccount with no API token mounted, and gives its OPA sidecar its
// config file, mounted where --config-file names it, the projected token
// volume, mounted read-only into the opa container and no other, no Secret,
// and a readiness probe that waits for the bundle, while liveness stays on
// plain /health. The data document carries no rule bundle flag: the policy
// requires the rules whatever the agent renders.
func TestWarehouse_RuleBundleSidecar(t *testing.T) {
	unconfigured := ruleBundleTestConfigs(TrinoRuleBundle{})
	for name, cfg := range ruleBundleTestConfigs(testRuleBundle) {
		t.Run(name, func(t *testing.T) {
			r := renderForRuleBundle(t, cfg)

			if got := r.data["opa-config.yaml"]; got != wantRuleBundleConfig {
				t.Errorf("opa-config.yaml =\n%s\nwant exactly\n%s", got, wantRuleBundleConfig)
			}
			if doc := opaDataDoc(t, r.data["opa-data.json"]); doc["ruleBundle"] != nil {
				t.Errorf("opa-data.json = %s, want no ruleBundle", r.data["opa-data.json"])
			}

			if r.coord["serviceAccountName"] != "allodium-warehouse" || r.coord["automountServiceAccountToken"] != false {
				t.Errorf("coordinator serviceAccountName = %v, automountServiceAccountToken = %v, want allodium-warehouse and false",
					r.coord["serviceAccountName"], r.coord["automountServiceAccountToken"])
			}
			assertNoServiceAccount(t, "worker", r.worker)
			// The bundle adds no Secret to the pod: whatever Secret volumes
			// the coordinator has, it has without the bundle too.
			plain := renderForRuleBundle(t, unconfigured[name])
			if got, want := secretVolumes(r.coord), secretVolumes(plain.coord); !reflect.DeepEqual(got, want) {
				t.Errorf("coordinator Secret volumes = %v, want %v as without the rule bundle", got, want)
			}

			opa := findNamed(r.coord["containers"].([]map[string]any), "opa")
			if opa == nil {
				t.Fatal("coordinator has no opa container")
			}
			wantArgs := slices.Insert(slices.Clone(wantOPAArgs), 7, "--config-file=/etc/opa/policy/config.yaml")
			if got := opa["args"].([]string); !reflect.DeepEqual(got, wantArgs) {
				t.Errorf("opa args = %v, want %v", got, wantArgs)
			}
			mounts := opa["volumeMounts"].([]map[string]any)
			wantMounts := []map[string]any{
				{"name": "config", "mountPath": "/etc/opa/policy/config.yaml", "subPath": "opa-config.yaml"},
				{"name": "rule-bundle-token", "mountPath": "/var/run/allodium/rule-bundle", "readOnly": true},
			}
			for _, want := range wantMounts {
				if !slices.ContainsFunc(mounts, func(m map[string]any) bool { return reflect.DeepEqual(m, want) }) {
					t.Errorf("opa mounts %v lack %v", mounts, want)
				}
			}
			assertProbePath(t, opa, "readinessProbe", "/health?bundles")
			assertProbePath(t, opa, "livenessProbe", "/health")
			if _, ok := opa["env"]; ok {
				t.Errorf("opa container has env %v, want none", opa["env"])
			}
			assertOPANoSecretMount(t, r.coord, opa)
			assertOPAMemory(t, opa)

			if got := findNamed(specVolumes(r.coord), "rule-bundle-token"); !reflect.DeepEqual(got, wantRuleBundleVolume) {
				t.Errorf("coordinator rule-bundle-token volume = %v, want %v", got, wantRuleBundleVolume)
			}
			assertTokenMountedOnlyByOPA(t, r.coord)
			if findNamed(specVolumes(r.worker), "rule-bundle-token") != nil {
				t.Error("worker pod has the rule-bundle-token volume: workers run no sidecar")
			}
			for _, c := range specContainers(r.coord) {
				assertConfigMountsExist(t, "coordinator container "+c["name"].(string), c["volumeMounts"].([]map[string]any), r.data)
			}
		})
	}
}

// assertTokenMountedOnlyByOPA checks that the opa container mounts the token
// volume and that no other container of the pod, init containers included,
// does.
func assertTokenMountedOnlyByOPA(t *testing.T, spec map[string]any) {
	t.Helper()
	var mountedBy []string
	for _, c := range specContainers(spec) {
		mounts, _ := c["volumeMounts"].([]map[string]any)
		if findNamed(mounts, "rule-bundle-token") != nil {
			mountedBy = append(mountedBy, c["name"].(string))
		}
	}
	if !reflect.DeepEqual(mountedBy, []string{"opa"}) {
		t.Errorf("rule-bundle-token is mounted by %v, want only [opa]", mountedBy)
	}
}

// secretVolumes is the names of a pod spec's Secret volumes.
func secretVolumes(spec map[string]any) []string {
	var names []string
	for _, v := range specVolumes(spec) {
		if _, ok := v["secret"]; ok {
			names = append(names, v["name"].(string))
		}
	}
	return names
}

// assertOPANoSecretMount checks the opa container mounts no Secret volume.
func assertOPANoSecretMount(t *testing.T, spec, opa map[string]any) {
	t.Helper()
	for _, m := range opa["volumeMounts"].([]map[string]any) {
		if slices.Contains(secretVolumes(spec), m["name"].(string)) {
			t.Errorf("opa mounts Secret volume %v", m["name"])
		}
	}
}

// assertOPAMemory checks the sidecar's memory request has room for the
// tenant's rules, under the unchanged limit.
func assertOPAMemory(t *testing.T, opa map[string]any) {
	t.Helper()
	want := map[string]any{
		"requests": map[string]any{"memory": "128Mi", "cpu": "50m"},
		"limits":   map[string]any{"memory": "256Mi"},
	}
	if !reflect.DeepEqual(opa["resources"], want) {
		t.Errorf("opa resources = %v, want %v", opa["resources"], want)
	}
}

// assertNoServiceAccount checks a pod spec names no ServiceAccount and leaves
// the token mount as it is without one.
func assertNoServiceAccount(t *testing.T, what string, spec map[string]any) {
	t.Helper()
	for _, key := range []string{"serviceAccountName", "automountServiceAccountToken"} {
		if v, ok := spec[key]; ok {
			t.Errorf("%s pod spec has %s = %v, want none", what, key, v)
		}
	}
}

// assertProbePath checks a container probe is an httpGet of path on the
// sidecar's diagnostic port.
func assertProbePath(t *testing.T, c map[string]any, probe, path string) {
	t.Helper()
	p, _ := c[probe].(map[string]any)
	if get, _ := p["httpGet"].(map[string]any); get["path"] != path || get["port"] != "opa-diag" {
		t.Errorf("opa %s = %v, want httpGet %s on opa-diag", probe, p, path)
	}
}

// TestWarehouse_RuleBundleUnconfigured checks that without a rule bundle the
// sidecar has nothing to load the rules from, in every auth mode: no config
// file, no flag, no token volume or mount anywhere, no ServiceAccount on any
// pod, readiness on plain /health, and the data document without ruleBundle.
// The policy then refuses every query.
func TestWarehouse_RuleBundleUnconfigured(t *testing.T) {
	for name, cfg := range ruleBundleTestConfigs(TrinoRuleBundle{}) {
		t.Run(name, func(t *testing.T) {
			r := renderForRuleBundle(t, cfg)
			assertNoServiceAccount(t, "coordinator", r.coord)
			assertNoServiceAccount(t, "worker", r.worker)
			if got, ok := r.data["opa-config.yaml"]; ok {
				t.Errorf("ConfigMap has opa-config.yaml without a rule bundle:\n%s", got)
			}
			if doc := opaDataDoc(t, r.data["opa-data.json"]); doc["ruleBundle"] != nil {
				t.Errorf("opa-data.json = %s, want no ruleBundle", r.data["opa-data.json"])
			}
			for _, spec := range []map[string]any{r.coord, r.worker} {
				if v := findNamed(specVolumes(spec), "rule-bundle-token"); v != nil {
					t.Errorf("pod has volume %v without a rule bundle", v)
				}
				for _, c := range specContainers(spec) {
					mounts, _ := c["volumeMounts"].([]map[string]any)
					if m := findNamed(mounts, "rule-bundle-token"); m != nil {
						t.Errorf("container %v mounts %v without a rule bundle", c["name"], m)
					}
				}
			}
			opa := findNamed(r.coord["containers"].([]map[string]any), "opa")
			assertOPASidecar(t, opa)
			assertOPAMemory(t, opa)
		})
	}
}

// TestWhOPAConfig_URLStaysOneValue checks the endpoint's URL is written so
// YAML reads it back verbatim as the service URL, whatever characters it
// holds, and cannot add or replace a key of the config.
func TestWhOPAConfig_URLStaysOneValue(t *testing.T) {
	for _, u := range []string{
		"http://gateway-rules:9196",
		"https://rules.example:8443/base path/ #not-a-comment",
		"http://h/\"quoted\": x\nbundles: {}",
		"http://h/<&>'{}[],*!|%@`",
	} {
		var got struct {
			Services map[string]struct {
				URL         string `yaml:"url"`
				Credentials struct {
					Bearer struct {
						TokenPath string `yaml:"token_path"`
					} `yaml:"bearer"`
				} `yaml:"credentials"`
			} `yaml:"services"`
			Bundles map[string]struct {
				Service  string `yaml:"service"`
				Resource string `yaml:"resource"`
			} `yaml:"bundles"`
		}
		raw := whOPAConfig(u)
		if err := yaml.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatalf("config for URL %q is not YAML: %v\n%s", u, err, raw)
		}
		v := got.Services["verifier"]
		if len(got.Services) != 1 || v.URL != u || v.Credentials.Bearer.TokenPath != "/var/run/allodium/rule-bundle/token" {
			t.Errorf("URL %q: services = %+v, want only verifier at that URL with the token file", u, got.Services)
		}
		if b := got.Bundles["rules"]; len(got.Bundles) != 1 || b.Service != "verifier" || b.Resource != "/v1/rule-bundle" {
			t.Errorf("URL %q: bundles = %+v, want only rules from verifier's /v1/rule-bundle", u, got.Bundles)
		}
		if again := whOPAConfig(u); again != raw {
			t.Errorf("URL %q: config not byte-stable:\n%s\n%s", u, raw, again)
		}
		if strings.Count(raw, "\n") != strings.Count(wantRuleBundleConfig, "\n") {
			t.Errorf("URL %q: config has another line count than the template:\n%s", u, raw)
		}
	}
}
