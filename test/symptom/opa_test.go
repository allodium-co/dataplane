package symptom

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
)

// opaContainer is the part of a warehouse pod's container this test reads.
type opaContainer struct {
	Name           string         `json:"name"`
	Args           []string       `json:"args"`
	ReadinessProbe map[string]any `json:"readinessProbe"`
	VolumeMounts   []struct {
		MountPath string `json:"mountPath"`
		SubPath   string `json:"subPath"`
	} `json:"volumeMounts"`
}

// opaDeployment is the part of a warehouse Deployment this test reads.
type opaDeployment struct {
	Spec struct {
		Template struct {
			Spec struct {
				Containers []opaContainer `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

// containers lists the Deployment's pod containers by name.
func (d opaDeployment) containers() map[string]opaContainer {
	out := map[string]opaContainer{}
	for _, c := range d.Spec.Template.Spec.Containers {
		out[c.Name] = c
	}
	return out
}

// loadsConfigKey reports whether the container mounts ConfigMap key key at a
// path its command line loads.
func (c opaContainer) loadsConfigKey(key string) bool {
	for _, m := range c.VolumeMounts {
		if m.SubPath == key && slices.Contains(c.Args, m.MountPath) {
			return true
		}
	}
	return false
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
// queries, without it. That sidecar must authorize every request to its own
// API (--authorization=basic) with the system.authz policy the ConfigMap
// carries, so another container in the coordinator pod cannot replace the
// access policy or read its data over loopback. Workers analyse no queries, so a warehouse with static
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
			if opa, ok := containers["opa"]; !ok {
				t.Errorf("coordinator pod has no opa sidecar; containers: %v", slices.Sorted(maps.Keys(containers)))
			} else {
				if opa.ReadinessProbe == nil {
					t.Error("coordinator's opa sidecar has no readiness probe, so the pod is Ready without it")
				}
				if !slices.Contains(opa.Args, "--authorization=basic") {
					t.Errorf("coordinator's opa sidecar serves its API unauthorized, so any container in the pod can rewrite the policy: args %v", opa.Args)
				}
				if !strings.Contains(cm.Data["opa-authz.rego"], "package system.authz") || !opa.loadsConfigKey("opa-authz.rego") {
					t.Errorf("coordinator's opa sidecar does not load the system.authz policy from opa-authz.rego: args %v, mounts %v", opa.Args, opa.VolumeMounts)
				}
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
