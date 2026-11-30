package symptom

import (
	"strings"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
)

// Symptom: the control plane asks a vended-credentials agent for a
// warehouse, and the warehouse's Trino caches the table files it reads,
// keyed by path alone and beneath the credentials Polaris vends. A user who
// commits a snapshot to their own table listing another table's files then
// reads that table's rows from the cache whenever another user's query has
// just read them, though the credentials Polaris scoped to the user's own
// table would refuse the read. Through the agent's real reconcile loop
// against a real API server, the warehouse's catalog file
// lakehouse.properties, in ConfigMap trino-<id[:8]>-config and shared by
// coordinator and workers, must turn off every per-path file cache Trino
// would otherwise run: a cached file is served to any user whose table lists
// that path, without the credentials Polaris scoped to that user's tables.
// It holds for a warehouse without workers, where the coordinator reads the
// data files too, and for one with workers. The control: the catalog still
// vends credentials and still queries as the user.
func TestVendedWarehouseCachesNoTableFiles(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec clusterspec.WarehouseSpec
	}{
		{"warehouse without workers", clusterspec.WarehouseSpec{
			ID: "wh-cache-coord", Name: "analytics", Profile: "small", HeapSizeGb: 1,
		}},
		{"warehouse with static workers", clusterspec.WarehouseSpec{
			ID: "wh-cache-workers", Name: "analytics", Profile: "small", HeapSizeGb: 1,
			WorkerMode: "static", WorkerHeapSizeGb: 1, WorkerMinReplicas: 1, WorkerMaxReplicas: 1,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ns, k8s, ctx := runAgentWith(t, &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{tc.spec}})

			var obj struct {
				Data map[string]string `json:"data"`
			}
			decodeInto(t, waitForObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/configmaps/trino-"+tc.spec.ID[:8]+"-config"), &obj)
			catalog, ok := obj.Data["lakehouse.properties"]
			if !ok {
				t.Fatalf("warehouse ConfigMap has no lakehouse.properties; keys: %v", keys(obj.Data))
			}
			props := properties(catalog)

			// An absent key is Trino's default, which is true.
			if got := props["iceberg.metadata-cache.enabled"]; got != "false" {
				t.Errorf("vended warehouse caches table files by path: lakehouse.properties sets iceberg.metadata-cache.enabled=%q (Trino's default is true):\n%s", got, catalog)
			}
			if got := props["fs.cache.enabled"]; got == "true" {
				t.Errorf("vended warehouse caches table files by path: lakehouse.properties sets fs.cache.enabled=%q:\n%s", got, catalog)
			}
			if got, set := props["iceberg.parquet-footer-cache.type"]; set && !strings.EqualFold(got, "NONE") {
				t.Errorf("vended warehouse caches Parquet footers by path: lakehouse.properties sets iceberg.parquet-footer-cache.type=%q:\n%s", got, catalog)
			}

			for key, want := range map[string]string{
				"iceberg.rest-catalog.vended-credentials-enabled": "true",
				"iceberg.rest-catalog.session":                    "USER",
			} {
				if props[key] != want {
					t.Errorf("control: lakehouse.properties %s = %q, want %q:\n%s", key, props[key], want, catalog)
				}
			}
		})
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
