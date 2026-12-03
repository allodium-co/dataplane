package symptom

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
)

// Symptom: a warehouse with workers runs a coordinator Deployment that
// selects its pods by app and warehouse-id alone, labels every worker pod
// carries too, so the coordinator claims pods that are not its own. A
// warehouse created that way keeps the selector, since a Deployment's
// selector cannot be changed in place. Through the agent's real reconcile
// loop against a real API server, a warehouse whose coordinator was created
// with that selector must end up with one that matches the coordinator pod
// and no worker pod, under the same Deployment and Service names, the Service
// name being the address the gateway routes the warehouse to. The control:
// once migrated, further passes leave the warehouse alone, because one whose
// config has not changed must never be restarted on every reconcile.
//
// envtest runs no controller manager, so no pod is ever created; the
// selectors are compared with the pod templates' labels, which are the labels
// every pod of each Deployment gets.
func TestWarehouseCoordinatorStopsSelectingWorkers(t *testing.T) {
	store, ns := newSpecStore(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	spec := &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{{
		ID: "wh-selector-1", Name: "analytics", Profile: "small", HeapSizeGb: 1,
		WorkerMode: "static", WorkerHeapSizeGb: 1, WorkerMaxReplicas: 1,
	}}}
	if err := store.ApplySpec(ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	deployments := "/apis/apps/v1/namespaces/" + ns + "/deployments"
	coordPath := deployments + "/trino-wh-selec"
	workerPath := deployments + "/trino-wh-selec-worker"
	svcPath := "/api/v1/namespaces/" + ns + "/services/trino-wh-selec"
	wh := rolloutCase{setImage: func(cfg *executor.Config, image string) { cfg.TrinoImage = image }}

	// The warehouse as it stood before: everything the agent creates for it,
	// with a coordinator selecting on app and warehouse-id alone.
	first := newAgent(t, ns, store, wh, "trino:test")
	stopFirst := runReconciler(t, first.reconciler)
	waitForDeployment(ctx, t, k8s, coordPath, first.reconciler.Trigger, func(*selectedDeployment) bool { return true })
	waitForDeployment(ctx, t, k8s, workerPath, first.reconciler.Trigger, func(*selectedDeployment) bool { return true })
	stopFirst()
	recreateWithSelector(ctx, t, k8s, deployments, "trino-wh-selec", map[string]string{"app": "trino-warehouse", "warehouse-id": "wh-selector-1"})
	before := mustDeployment(ctx, t, k8s, coordPath)
	worker := mustDeployment(ctx, t, k8s, workerPath)
	if !before.selects(worker.podLabels()) {
		t.Fatalf("fixture: the coordinator selector %v should match the worker pod labels %v", before.Spec.Selector.MatchLabels, worker.podLabels())
	}

	agent := newAgent(t, ns, store, wh, "trino:test")
	runReconciler(t, agent.reconciler)
	// The migration takes two passes, a stop and then a start, and the resync
	// is 30s, so each poll asks for a pass rather than waiting for one.
	migrated, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	coord := waitForDeployment(migrated, t, k8s, coordPath, agent.reconciler.Trigger, func(d *selectedDeployment) bool {
		return d.Metadata.UID != before.Metadata.UID
	})
	// The worker Deployment is recreated with the rest of the warehouse; wait
	// for it so its labels are read from the new one.
	worker = waitForDeployment(migrated, t, k8s, workerPath, agent.reconciler.Trigger, func(*selectedDeployment) bool { return true })

	if !coord.selects(coord.podLabels()) {
		t.Errorf("coordinator selector %v does not match its own pod labels %v", coord.Spec.Selector.MatchLabels, coord.podLabels())
	}
	if coord.selects(worker.podLabels()) {
		t.Errorf("coordinator selector %v still matches the worker pod labels %v", coord.Spec.Selector.MatchLabels, worker.podLabels())
	}
	var svc struct {
		Spec struct {
			Selector map[string]string `json:"selector"`
		} `json:"spec"`
	}
	if found := getJSON(ctx, t, k8s, svcPath, &svc); !found {
		t.Fatalf("the warehouse's Service trino-wh-selec is gone after the migration")
	}
	if !maps.Equal(svc.Spec.Selector, coord.Spec.Selector.MatchLabels) {
		t.Errorf("Service selects %v, the coordinator Deployment %v: they must pick out the same pods", svc.Spec.Selector, coord.Spec.Selector.MatchLabels)
	}

	for range 3 {
		agent.pass(ctx, t)
	}
	after := mustDeployment(ctx, t, k8s, coordPath)
	if after.Metadata.UID != coord.Metadata.UID {
		t.Fatalf("the migrated coordinator was recreated by a pass with an unchanged config: uid %s, then %s", coord.Metadata.UID, after.Metadata.UID)
	}
}

// selectedDeployment is the part of a Deployment that says which pods it
// claims and which labels its pods get.
type selectedDeployment struct {
	Metadata struct {
		UID string `json:"uid"`
	} `json:"metadata"`
	Spec struct {
		Selector struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"selector"`
		Template struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		} `json:"template"`
	} `json:"spec"`
}

func (d *selectedDeployment) podLabels() map[string]string { return d.Spec.Template.Metadata.Labels }

// selects reports whether the Deployment's selector matches a pod labelled
// labels.
func (d *selectedDeployment) selects(labels map[string]string) bool {
	for k, v := range d.Spec.Selector.MatchLabels {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// getJSON decodes the object at path into v, false when it does not exist.
func getJSON(ctx context.Context, t *testing.T, k8s *k8sclient.Client, path string, v any) bool {
	t.Helper()
	found, err := tryGetJSON(ctx, k8s, path, v)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return found
}

func tryGetJSON(ctx context.Context, k8s *k8sclient.Client, path string, v any) (bool, error) {
	body, status, err := k8s.Get(ctx, path)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		return false, nil
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("HTTP %d", status)
	}
	return true, json.Unmarshal(body, v)
}

func mustDeployment(ctx context.Context, t *testing.T, k8s *k8sclient.Client, path string) *selectedDeployment {
	t.Helper()
	var d selectedDeployment
	if !getJSON(ctx, t, k8s, path, &d) {
		t.Fatalf("%s does not exist", path)
	}
	return &d
}

// waitForDeployment polls the Deployment at path, calling trigger on every
// poll, until it exists and done accepts it, and returns it then. It fails
// the test if ctx ends first.
func waitForDeployment(ctx context.Context, t *testing.T, k8s *k8sclient.Client, path string, trigger func(), done func(*selectedDeployment) bool) *selectedDeployment {
	t.Helper()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	last := "nothing read yet"
	for {
		trigger()
		var d selectedDeployment
		found, err := tryGetJSON(ctx, k8s, path, &d)
		switch {
		case err != nil && ctx.Err() == nil:
			last = err.Error()
		case err != nil:
			// Cut short by the deadline: keep the last real observation.
		case !found:
			last = "no Deployment"
		case done(&d):
			return &d
		default:
			last = fmt.Sprintf("uid %s selecting %v", d.Metadata.UID, d.Spec.Selector.MatchLabels)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s never reached the expected state: %v; last seen: %s", path, ctx.Err(), last)
		case <-tick.C:
		}
	}
}

// recreateWithSelector replaces the Deployment name in the collection at
// deployments with a copy selecting on selector, which is the only way to
// give a Deployment another selector. The copy carries a config-hash no
// agent rendering produces, as a coordinator created from an earlier
// rendering does.
func recreateWithSelector(ctx context.Context, t *testing.T, k8s *k8sclient.Client, deployments, name string, selector map[string]string) {
	t.Helper()
	path := deployments + "/" + name
	var live map[string]any
	if !getJSON(ctx, t, k8s, path, &live) {
		t.Fatalf("%s does not exist", path)
	}
	md := live["metadata"].(map[string]any)
	spec := live["spec"].(map[string]any)
	spec["selector"] = map[string]any{"matchLabels": selector}
	obj := map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{
			"name": md["name"], "namespace": md["namespace"], "labels": md["labels"],
			"annotations": map[string]string{"allodium.io/config-hash": "an-earlier-rendering"},
		},
		"spec": spec,
	}
	body, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	if err := k8s.Delete(ctx, path); err != nil {
		t.Fatalf("DELETE %s: %v", path, err)
	}
	status, err := k8s.Post(ctx, deployments, body)
	if err != nil || status != http.StatusCreated {
		t.Fatalf("POST %s: status %d, err %v", deployments, status, err)
	}
}
