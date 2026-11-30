package executor

// Tests for ImagePullSecrets on the pods the agent renders: that each kind of
// pod names them, and that an install without them renders every warehouse
// and Spark cluster exactly as before the setting existed, so an upgrade
// restarts nothing.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

var testPullSecretRefs = []map[string]any{{"name": "mirror-pull"}, {"name": "other-pull"}}

func withPullSecrets(cfg Config, names ...string) Config {
	cfg.ImagePullSecrets = names
	return cfg
}

// An install without pull secrets must render its warehouses exactly as it
// did before the setting existed: no imagePullSecrets key anywhere, and the
// same config hash whether the list is unset or empty, so an agent upgrade
// restarts no running warehouse. With pull secrets, the coordinator and the
// workers both name them, and the hash moves so a running warehouse is
// recreated with them.
func TestWarehouse_ImagePullSecrets(t *testing.T) {
	for _, mode := range []string{"", "static", "keda"} {
		unset := hashTestCfg()
		empty := withPullSecrets(hashTestCfg(), []string{}...)
		secrets := withPullSecrets(hashTestCfg(), "mirror-pull", "other-pull")

		base := mustConfigHash(t, unset, hashTestSpec(mode))
		if got := mustConfigHash(t, empty, hashTestSpec(mode)); got != base {
			t.Errorf("mode %q: an empty pull secret list hashes %s, want the unset hash %s", mode, got, base)
		}
		if mustConfigHash(t, secrets, hashTestSpec(mode)) == base {
			t.Errorf("mode %q: pull secrets leave the hash unchanged", mode)
		}

		for name, cfg := range map[string]Config{"unset": unset, "empty": empty} {
			r := newTestExecutor(cfg).renderWarehouse(hashTestSpec(mode), warehouseAuth{})
			b, err := json.Marshal([]map[string]any{r.cm, r.svc, r.coord, r.worker, r.scaled})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "imagePullSecrets") {
				t.Errorf("mode %q, %s: the rendering carries an imagePullSecrets key", mode, name)
			}
		}

		r := newTestExecutor(secrets).renderWarehouse(hashTestSpec(mode), warehouseAuth{})
		deps := map[string]map[string]any{"coordinator": r.coord}
		if mode != "" {
			deps["worker"] = r.worker
		}
		for role, dep := range deps {
			if got := scPodSpec(t, dep)["imagePullSecrets"]; !reflect.DeepEqual(got, testPullSecretRefs) {
				t.Errorf("mode %q: %s imagePullSecrets = %v, want %v", mode, role, got, testPullSecretRefs)
			}
		}
	}
}

// The same for Spark clusters, where spark-defaults must also stay as it was
// without pull secrets. With them, the driver names them, and spark-defaults
// has the driver name them on the executors it creates.
func TestSparkCluster_ImagePullSecrets(t *testing.T) {
	for name, cfg := range map[string]Config{"auth off": scHashTestCfg(), "auth on": sparkAuthCfg()} {
		empty := withPullSecrets(cfg, []string{}...)
		secrets := withPullSecrets(cfg, "mirror-pull", "other-pull")

		base := mustSparkConfigHash(t, cfg, scHashTestSpec())
		if got := mustSparkConfigHash(t, empty, scHashTestSpec()); got != base {
			t.Errorf("%s: an empty pull secret list hashes %s, want the unset hash %s", name, got, base)
		}
		if mustSparkConfigHash(t, secrets, scHashTestSpec()) == base {
			t.Errorf("%s: pull secrets leave the hash unchanged", name)
		}

		for variant, c := range map[string]Config{"unset": cfg, "empty": empty} {
			r := renderSparkForTest(t, c)
			b, err := json.Marshal([]map[string]any{r.cm, r.svc, r.dep})
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"imagePullSecrets", "pullSecrets"} {
				if strings.Contains(string(b), key) {
					t.Errorf("%s, %s: the rendering carries %s", name, variant, key)
				}
			}
		}

		r := renderSparkForTest(t, secrets)
		if got := scPodSpec(t, r.dep)["imagePullSecrets"]; !reflect.DeepEqual(got, testPullSecretRefs) {
			t.Errorf("%s: driver imagePullSecrets = %v, want %v", name, got, testPullSecretRefs)
		}
		defaults := r.cm["data"].(map[string]string)["spark-defaults.conf"]
		if !strings.Contains(defaults, "\nspark.kubernetes.container.image.pullSecrets=mirror-pull,other-pull\n") {
			t.Errorf("%s: spark-defaults has no executor pullSecrets line:\n%s", name, defaults)
		}
	}
}

// renderSparkForTest renders scHashTestSpec's cluster with cfg and the auth
// cfg configures.
func renderSparkForTest(t *testing.T, cfg Config) scResources {
	t.Helper()
	e := newTestExecutor(cfg)
	auth, err := e.resolveSparkClusterAuth()
	if err != nil {
		t.Fatal(err)
	}
	return e.renderSparkCluster(scHashTestSpec(), auth)
}

// A tool session's pod names the agent's pull secrets, and none without.
func TestToolPodContext_ImagePullSecrets(t *testing.T) {
	s := validToolSpec()
	tool, err := testToolCatalog().Resolve(s)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	podSpec := func(cfg Config) map[string]any {
		return domain.RenderToolPod(s, tool, cfg.toolPodContext())["spec"].(map[string]any)
	}

	if got := podSpec(withPullSecrets(toolCfg(), "mirror-pull", "other-pull"))["imagePullSecrets"]; !reflect.DeepEqual(got, testPullSecretRefs) {
		t.Errorf("imagePullSecrets = %v, want %v", got, testPullSecretRefs)
	}
	if _, ok := podSpec(toolCfg())["imagePullSecrets"]; ok {
		t.Error("a pod rendered without pull secrets carries an imagePullSecrets key")
	}
}
