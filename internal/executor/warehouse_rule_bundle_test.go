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
var testRuleBundle = TrinoRuleBundle{URL: "http://gateway-rules:9196", SecretName: "gateway-rule-bundle", SecretKey: "token"}

// wantRuleBundleConfig is the sidecar's config file for testRuleBundle,
// spelled out rather than taken from the code under test: poll the verifier's
// bundle endpoint every 2 to 5 seconds with the token from the mounted file,
// and nothing else, so no decision log, status report or discovery.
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
      min_delay_seconds: 2
      max_delay_seconds: 5
`

// wantRuleBundleVolume is the token's Secret volume: only the configured key,
// as the file token, owner read-only.
var wantRuleBundleVolume = map[string]any{
	"name": "rule-bundle-token",
	"secret": map[string]any{
		"secretName":  "gateway-rule-bundle",
		"items":       []map[string]any{{"key": "token", "path": "token"}},
		"defaultMode": 0o444,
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
// configured rule bundle gives the coordinator's OPA sidecar its config file,
// mounted where --config-file names it, the token's Secret volume, mounted
// read-only into the opa container and no other, the data flag the policy
// fails closed on, and a readiness probe that waits for the bundle, while
// liveness stays on plain /health.
func TestWarehouse_RuleBundleSidecar(t *testing.T) {
	for name, cfg := range ruleBundleTestConfigs(testRuleBundle) {
		t.Run(name, func(t *testing.T) {
			r := renderForRuleBundle(t, cfg)

			if got := r.data["opa-config.yaml"]; got != wantRuleBundleConfig {
				t.Errorf("opa-config.yaml =\n%s\nwant exactly\n%s", got, wantRuleBundleConfig)
			}
			if doc := opaDataDoc(t, r.data["opa-data.json"]); doc["ruleBundle"] != true {
				t.Errorf("opa-data.json = %s, want \"ruleBundle\": true", r.data["opa-data.json"])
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
// sidecar renders as it does without the feature, in every auth mode: no
// config file, no flag, no token volume or mount anywhere, readiness on plain
// /health, and the data document without ruleBundle.
func TestWarehouse_RuleBundleUnconfigured(t *testing.T) {
	for name, cfg := range ruleBundleTestConfigs(TrinoRuleBundle{}) {
		t.Run(name, func(t *testing.T) {
			r := renderForRuleBundle(t, cfg)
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
