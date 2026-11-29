package symptom

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
)

const (
	queryLogCollectorURL = "http://allodium-query-log.compute.svc.cluster.local:4318/v1/logs"
	queryLogWarehouseID  = "wh-querylog-1"
	// queryLogListenerPath is where the coordinator's config.properties tells
	// Trino to read its event listener from.
	queryLogListenerPath = "/etc/trino/query-log-listener.properties"
)

// Symptom: a workspace admin cannot audit a query run on a warehouse, because
// the warehouse never sent it to the data plane's query log: Trino only
// reports a finished query to an event listener its coordinator was started
// with. With an agent configured with the query log's Collector URL, a
// warehouse the control plane asks for must come up, through the agent's real
// reconcile loop against a real API server, with a coordinator whose config
// loads Trino's HTTP event listener, posting every completed query to that URL
// tagged with the warehouse's ID, and with workers that load none, since only
// the coordinator reports queries. The control: an agent without a Collector
// URL starts the same warehouse with no listener at all.
//
// What is asserted is the config Trino reads at startup, as the API server
// holds it: config.properties, and the listener file mounted at the path it
// names, both resolved through the coordinator's volume mounts.
func TestWarehouseReportsItsQueriesToTheQueryLog(t *testing.T) {
	t.Run("agent with a Collector", func(t *testing.T) {
		wh := startWarehouse(t, queryLogCollectorURL)

		config, ok := wh.coordFile("/etc/trino/config.properties")
		if !ok {
			t.Fatal("coordinator mounts no /etc/trino/config.properties")
		}
		if got := properties(config)["event-listener.config-files"]; got != queryLogListenerPath {
			t.Fatalf("coordinator config.properties loads event listener config %q, want %q:\n%s", got, queryLogListenerPath, config)
		}
		listener, ok := wh.coordFile(queryLogListenerPath)
		if !ok {
			t.Fatalf("coordinator loads its event listener from %s, but mounts no such file", queryLogListenerPath)
		}
		props := properties(listener)
		for key, want := range map[string]string{
			"event-listener.name":                      "http",
			"http-event-listener.log-completed":        "true",
			"http-event-listener.connect-ingest-uri":   queryLogCollectorURL,
			"http-event-listener.connect-http-headers": "X-Allodium-Warehouse-Id:" + queryLogWarehouseID,
		} {
			if props[key] != want {
				t.Errorf("event listener %s = %q, want %q:\n%s", key, props[key], want, listener)
			}
		}

		workerConfig, ok := wh.workerFile("/etc/trino/config.properties")
		if !ok {
			t.Fatal("worker mounts no /etc/trino/config.properties")
		}
		if got, set := properties(workerConfig)["event-listener.config-files"]; set {
			t.Errorf("worker loads event listener config %q; only the coordinator reports queries", got)
		}
		if _, ok := wh.workerFile(queryLogListenerPath); ok {
			t.Errorf("worker mounts %s; only the coordinator reports queries", queryLogListenerPath)
		}
	})

	t.Run("agent without a Collector", func(t *testing.T) {
		wh := startWarehouse(t, "")

		config, ok := wh.coordFile("/etc/trino/config.properties")
		if !ok {
			t.Fatal("coordinator mounts no /etc/trino/config.properties")
		}
		if got, set := properties(config)["event-listener.config-files"]; set {
			t.Errorf("coordinator loads event listener config %q from an agent without a Collector:\n%s", got, config)
		}
		if _, ok := wh.coordFile(queryLogListenerPath); ok {
			t.Errorf("coordinator mounts %s from an agent without a Collector", queryLogListenerPath)
		}
		if _, ok := wh.data["query-log-listener.properties"]; ok {
			t.Error("warehouse ConfigMap holds an event listener config from an agent without a Collector")
		}
	})
}

// startedWarehouse is what the API server holds for a warehouse the agent
// started: its ConfigMap's data and the coordinator and worker pod specs.
type startedWarehouse struct {
	cmName        string
	data          map[string]string
	coord, worker trinoPod
}

// startWarehouse has the control plane ask for a warehouse with a worker and
// runs an agent configured with collectorURL until it has created every one
// of the warehouse's objects, then reads them back.
func startWarehouse(t *testing.T, collectorURL string) startedWarehouse {
	t.Helper()
	store, ns := newSpecStore(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)
	spec := &clusterspec.ClusterSpec{Warehouses: []clusterspec.WarehouseSpec{{
		ID: queryLogWarehouseID, Name: "analytics", Profile: "small", HeapSizeGb: 1,
		WorkerMode: "static", WorkerHeapSizeGb: 1, WorkerMaxReplicas: 1,
	}}}
	if err := store.ApplySpec(ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	cfg := executor.Config{
		Namespace:   ns,
		TrinoImage:  "trino:test",
		CatalogName: "lakehouse",
		// What a warehouse refuses to start without. The Secret is only named
		// in the pod specs, never read, so none is created.
		CatalogCredentialsSecret:   executor.CatalogCredentialsSecret{Name: "polaris-catalog-credentials"},
		WarehouseVendedCredentials: true,
		QueryLogCollectorURL:       collectorURL,
	}
	exec := executor.NewWithClient(cfg, k8stest.Client(t), nil)
	runReconciler(t, app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, store, exec, nil))

	// The worker Deployment is the last object a warehouse is created with, so
	// once it exists every other one does.
	deployments := "/apis/apps/v1/namespaces/" + ns + "/deployments/"
	pre := "trino-" + queryLogWarehouseID[:8]
	wh := startedWarehouse{cmName: pre + "-config"}
	decodeInto(t, waitForObject(ctx, t, k8s, deployments+pre+"-worker"), &wh.worker)
	decodeInto(t, waitForObject(ctx, t, k8s, deployments+pre), &wh.coord)
	var cm struct {
		Data map[string]string `json:"data"`
	}
	decodeInto(t, waitForObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/configmaps/"+wh.cmName), &cm)
	wh.data = cm.Data
	return wh
}

// trinoPod is the part of a Trino Deployment that decides which files its
// container sees.
type trinoPod struct {
	Spec struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Name         string `json:"name"`
					VolumeMounts []struct {
						Name      string `json:"name"`
						MountPath string `json:"mountPath"`
						SubPath   string `json:"subPath"`
					} `json:"volumeMounts"`
				} `json:"containers"`
				Volumes []struct {
					Name      string `json:"name"`
					ConfigMap *struct {
						Name string `json:"name"`
					} `json:"configMap"`
				} `json:"volumes"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

func (w startedWarehouse) coordFile(path string) (string, bool) { return w.file(w.coord, path) }

func (w startedWarehouse) workerFile(path string) (string, bool) { return w.file(w.worker, path) }

// file is the content the trino container of pod finds at path: the
// warehouse ConfigMap key a subPath mount puts there. ok is false when nothing
// is mounted at path, or the mount names a key the ConfigMap lacks.
func (w startedWarehouse) file(pod trinoPod, path string) (string, bool) {
	spec := pod.Spec.Template.Spec
	fromConfigMap := map[string]bool{}
	for _, v := range spec.Volumes {
		if v.ConfigMap != nil && v.ConfigMap.Name == w.cmName {
			fromConfigMap[v.Name] = true
		}
	}
	for _, c := range spec.Containers {
		if c.Name != "trino" {
			continue
		}
		for _, m := range c.VolumeMounts {
			if m.MountPath == path && fromConfigMap[m.Name] {
				content, ok := w.data[m.SubPath]
				return content, ok
			}
		}
	}
	return "", false
}

// properties parses a Trino properties file of key=value lines.
func properties(content string) map[string]string {
	props := map[string]string{}
	for line := range strings.Lines(content) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && !strings.HasPrefix(key, "#") {
			props[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return props
}

// waitForObject polls the object at path until it exists and returns its
// body. It fails the test if ctx ends first.
func waitForObject(ctx context.Context, t *testing.T, k8s *k8sclient.Client, path string) []byte {
	t.Helper()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	last := "nothing read yet"
	for {
		body, status, err := k8s.Get(ctx, path)
		switch {
		case err != nil && ctx.Err() == nil:
			last = err.Error()
		case err != nil:
			// Cut short by the deadline: keep the last real observation.
		case status == http.StatusOK:
			return body
		default:
			last = http.StatusText(status)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s never appeared: %v; last seen: %s", path, ctx.Err(), last)
		case <-tick.C:
		}
	}
}

func decodeInto(t *testing.T, body []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(body, v); err != nil {
		t.Fatalf("decode: %v", err)
	}
}
