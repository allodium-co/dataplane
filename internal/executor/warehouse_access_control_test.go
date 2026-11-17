package executor

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// TestWhAccessRules_DenyOnlyImpersonation pins the warehouse rules file to
// "everything allowed except acting as another user". Polaris is the only data
// policy, so a restrictive rule anywhere else would make Trino a second one,
// and a missing section can fall back to deny (procedures do). The section set
// is pinned exactly so that adding one has to change this test on purpose.
func TestWhAccessRules_DenyOnlyImpersonation(t *testing.T) {
	var rules map[string][]map[string]any
	if err := json.Unmarshal([]byte(whAccessRules), &rules); err != nil {
		t.Fatalf("rules.json is not valid JSON: %v", err)
	}
	allRegex := map[string]any{"original_user": ".*", "new_user": ".*"}
	with := func(base map[string]any, k string, v any) map[string]any {
		m := map[string]any{k: v}
		for bk, bv := range base {
			m[bk] = bv
		}
		return m
	}
	want := map[string][]map[string]any{
		"catalogs":                   {{"allow": "all"}},
		"schemas":                    {{"owner": true}},
		"tables":                     {{"privileges": []any{"SELECT", "INSERT", "DELETE", "UPDATE", "OWNERSHIP", "GRANT_SELECT"}}},
		"functions":                  {{"privileges": []any{"EXECUTE", "GRANT_EXECUTE", "OWNERSHIP"}}},
		"procedures":                 {{"privileges": []any{"EXECUTE"}}},
		"system_session_properties":  {{"allow": true}},
		"catalog_session_properties": {{"allow": true}},
		"system_information":         {{"allow": []any{"read", "write"}}},
		"authorization":              {with(allRegex, "allow", true)},
		"impersonation":              {with(allRegex, "allow", false)},
	}
	if !reflect.DeepEqual(sortedKeys(rules), sortedKeys(want)) {
		t.Fatalf("rule sections = %v, want %v", sortedKeys(rules), sortedKeys(want))
	}
	for section, w := range want {
		if !reflect.DeepEqual(rules[section], w) {
			t.Errorf("%s = %v, want %v", section, rules[section], w)
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// TestWarehouse_AccessControlOnCoordinator checks, in every auth mode and
// worker mode, that the ConfigMap carries the access-control config, that the
// coordinator mounts it where Trino reads it (etc/access-control.properties,
// and the rules file at the path security.config-file names), and that every
// config mount on any node refers to a key the ConfigMap actually has, so a
// renamed key cannot leave a pod mounting an empty file.
func TestWarehouse_AccessControlOnCoordinator(t *testing.T) {
	cfgs := map[string]Config{
		"auth off":    {Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds},
		"auth static": authCfg(),
		"auth uri":    authURICfg(),
	}
	for name, cfg := range cfgs {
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

				props := data["access-control.properties"]
				if props != "access-control.name=file\nsecurity.config-file=/etc/trino/rules.json\n" {
					t.Errorf("access-control.properties = %q", props)
				}
				if data["rules.json"] != whAccessRules {
					t.Errorf("rules.json is not whAccessRules")
				}

				coord := coordVolumeMounts(t, e.buildWhCoordDeployment(w, pre, pre+"-config", auth))
				got := map[string]string{}
				for _, m := range coord {
					if sub, _ := m["subPath"].(string); sub == "access-control.properties" || sub == "rules.json" {
						got[sub] = m["mountPath"].(string)
					}
				}
				wantMounts := map[string]string{
					"access-control.properties": "/etc/trino/access-control.properties",
					"rules.json":                "/etc/trino/rules.json",
				}
				if !reflect.DeepEqual(got, wantMounts) {
					t.Errorf("coordinator access-control mounts = %v, want %v", got, wantMounts)
				}
				if !strings.Contains(props, "security.config-file="+got["rules.json"]+"\n") {
					t.Errorf("security.config-file does not name the mounted rules file %q", got["rules.json"])
				}

				assertConfigMountsExist(t, "coordinator", coord, data)
				if mode != "" {
					worker := coordVolumeMounts(t, e.buildWhWorkerDeployment(w, pre, pre+"-config", auth))
					assertConfigMountsExist(t, "worker", worker, data)
				}
			})
		}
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
