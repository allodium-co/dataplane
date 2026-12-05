package symptom

import (
	"maps"
	"slices"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
)

// opaDeployment is the part of a warehouse Deployment this test reads.
type opaDeployment struct {
	Spec struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Name           string         `json:"name"`
					ReadinessProbe map[string]any `json:"readinessProbe"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

// containers lists the Deployment's pod containers by name, with whether
// each has a readiness probe.
func (d opaDeployment) containers() map[string]bool {
	out := map[string]bool{}
	for _, c := range d.Spec.Template.Spec.Containers {
		out[c.Name] = c.ReadinessProbe != nil
	}
	return out
}

// Symptom: the control plane asks the agent for a warehouse, and its
// coordinator must enforce access through Trino's OPA plugin, against an OPA
// sidecar in its own pod that fails closed. Through the agent's real
// reconcile loop against a real API server, the warehouse's
// access-control.properties, in ConfigMap trino-<id[:8]>-config, must name
// the opa access control with all four policy URIs on the pod's loopback
// (127.0.0.1:8181), forward the user's token, and log neither requests nor
// responses, which carry that token. The coordinator Deployment must run an
// opa container with a readiness probe, so the pod is not Ready, and takes no
// queries, without it. Workers analyse no queries, so a warehouse with static
// workers gives the worker Deployment no opa container. The control: the
// trino container is still in both pods, and the catalog still runs as the
// querying user.
func TestWarehouseCoordinatorEnforcesAccessThroughOPA(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spec    clusterspec.WarehouseSpec
		workers bool
	}{
		{"warehouse without workers", clusterspec.WarehouseSpec{
			ID: "wh-opa-coord", Name: "analytics", Profile: "small", HeapSizeGb: 1,
		}, false},
		{"warehouse with static workers", clusterspec.WarehouseSpec{
			ID: "wh-opa-workers", Name: "analytics", Profile: "small", HeapSizeGb: 1,
			WorkerMode: "static", WorkerHeapSizeGb: 1, WorkerMinReplicas: 1, WorkerMaxReplicas: 1,
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, ns, k8s, ctx := runAgentWith(t, &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{tc.spec}})
			pre := "trino-" + tc.spec.ID[:8]

			var cm struct {
				Data map[string]string `json:"data"`
			}
			decodeInto(t, waitForObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/configmaps/"+pre+"-config"), &cm)
			ac, ok := cm.Data["access-control.properties"]
			if !ok {
				t.Fatalf("warehouse ConfigMap has no access-control.properties; keys: %v", slices.Sorted(maps.Keys(cm.Data)))
			}
			props := properties(ac)
			const base = "http://127.0.0.1:8181/v1/data/allodium/trino/"
			for key, want := range map[string]string{
				"access-control.name":                 "opa",
				"opa.policy.uri":                      base + "allow",
				"opa.policy.batched-uri":              base + "batch",
				"opa.policy.row-filters-uri":          base + "rowFilters",
				"opa.policy.batch-column-masking-uri": base + "batchColumnMasks",
				"opa.identity.extra-credentials-keys": "token",
				"opa.log-requests":                    "false",
				"opa.log-responses":                   "false",
			} {
				if got := props[key]; got != want {
					t.Errorf("coordinator access control: %s = %q, want %q:\n%s", key, got, want, ac)
				}
			}

			deployments := "/apis/apps/v1/namespaces/" + ns + "/deployments/"
			var coord opaDeployment
			decodeInto(t, waitForObject(ctx, t, k8s, deployments+pre), &coord)
			containers := coord.containers()
			if probed, ok := containers["opa"]; !ok {
				t.Errorf("coordinator pod has no opa sidecar; containers: %v", slices.Sorted(maps.Keys(containers)))
			} else if !probed {
				t.Error("coordinator's opa sidecar has no readiness probe, so the pod is Ready without it")
			}
			if _, ok := containers["trino"]; !ok {
				t.Errorf("control: coordinator pod has no trino container; containers: %v", slices.Sorted(maps.Keys(containers)))
			}

			if tc.workers {
				var worker opaDeployment
				decodeInto(t, waitForObject(ctx, t, k8s, deployments+pre+"-worker"), &worker)
				containers := worker.containers()
				if _, ok := containers["opa"]; ok {
					t.Error("worker pod runs an opa sidecar, but workers analyse no queries")
				}
				if _, ok := containers["trino"]; !ok {
					t.Errorf("control: worker pod has no trino container; containers: %v", slices.Sorted(maps.Keys(containers)))
				}
			}

			if got := properties(cm.Data["lakehouse.properties"])["iceberg.rest-catalog.session"]; got != "USER" {
				t.Errorf("control: lakehouse.properties iceberg.rest-catalog.session = %q, want USER:\n%s", got, cm.Data["lakehouse.properties"])
			}
		})
	}
}
