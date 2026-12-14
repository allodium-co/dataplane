package releaseverifier

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

type fakeClusterReader struct {
	objects map[string]map[string]any
	err     error
}

func (f *fakeClusterReader) GetObject(_ context.Context, apiVersion, kind, namespace, name string) (map[string]any, bool, error) {
	if f.err != nil {
		return nil, false, f.err
	}
	key := apiVersion + "|" + kind + "|" + namespace + "|" + name
	obj, ok := f.objects[key]
	return obj, ok, nil
}

func TestIsOwnedKindAndK8sClusterReader(t *testing.T) {
	t.Parallel()

	owned := [][2]string{
		{"apps/v1", "Deployment"},
		{"apps/v1", "StatefulSet"},
		{"apps/v1", "DaemonSet"},
		{"v1", "Service"},
		{"v1", "ConfigMap"},
		{"v1", "PersistentVolumeClaim"},
		{"policy/v1", "PodDisruptionBudget"},
		{"networking.k8s.io/v1", "Ingress"},
		{"batch/v1", "Job"},
		{"batch/v1", "CronJob"},
	}
	for _, pair := range owned {
		if !IsOwnedKind(pair[0], pair[1]) {
			t.Errorf("IsOwnedKind(%q, %q) = false, want true", pair[0], pair[1])
		}
	}
	if IsOwnedKind("v1", "Secret") || IsOwnedKind("networking.k8s.io/v1", "NetworkPolicy") {
		t.Error("Secret and NetworkPolicy must not be owned kinds")
	}

	t.Run("refuses non-owned kind without issuing HTTP request", func(t *testing.T) {
		t.Parallel()
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		reader := NewK8sClusterReader(newTestK8sClient(srv))
		if _, _, err := reader.GetObject(context.Background(), "v1", "Secret", "dp", "db-creds"); err == nil {
			t.Fatal("expected error for Secret, got nil")
		}
		if _, _, err := reader.GetObject(context.Background(), "v1", "ConfigMap", "", "cfg"); err == nil {
			t.Fatal("expected error for empty namespace, got nil")
		}
		if calls != 0 {
			t.Errorf("HTTP calls = %d, want 0", calls)
		}
	})

	t.Run("handles 200, 404, 403, invalid json, and transport error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/apis/apps/v1/namespaces/dp/deployments/web":
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Deployment"})
			case "/api/v1/namespaces/dp/configmaps/missing":
				w.WriteHeader(http.StatusNotFound)
			case "/api/v1/namespaces/dp/configmaps/forbidden":
				w.WriteHeader(http.StatusForbidden)
			case "/api/v1/namespaces/dp/configmaps/badjson":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("{invalid"))
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
		}))
		defer srv.Close()

		reader := NewK8sClusterReader(newTestK8sClient(srv))
		obj, found, err := reader.GetObject(context.Background(), "apps/v1", "Deployment", "dp", "web")
		if err != nil || !found || stringValue(obj, "kind") != "Deployment" {
			t.Fatalf("200 GetObject = %v, %v, %v", obj, found, err)
		}
		if _, found, err := reader.GetObject(context.Background(), "v1", "ConfigMap", "dp", "missing"); err != nil || found {
			t.Fatalf("404 GetObject = %v, %v", found, err)
		}
		if _, _, err := reader.GetObject(context.Background(), "v1", "ConfigMap", "dp", "forbidden"); err == nil {
			t.Fatal("expected error on 403, got nil")
		}
		if _, _, err := reader.GetObject(context.Background(), "v1", "ConfigMap", "dp", "badjson"); err == nil {
			t.Fatal("expected decode error, got nil")
		}

		srv.Close()
		if _, _, err := reader.GetObject(context.Background(), "apps/v1", "Deployment", "dp", "web"); err == nil {
			t.Fatal("expected transport error, got nil")
		}
	})
}

func TestDiffObjects_LifecycleAndAdoption(t *testing.T) {
	t.Parallel()

	desiredDeploy := RenderedObject{
		Component:  "compute",
		APIVersion: "apps/v1",
		Kind:       "Deployment",
		Namespace:  "platform",
		Name:       "trino",
		Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "trino",
				"namespace": "platform",
				"labels": map[string]any{
					"app": "trino",
				},
				"annotations": map[string]any{
					"helm.sh/chart": "compute-1.0.0",
					"custom/note":   "ok",
				},
			},
			"spec": map[string]any{
				"replicas": float64(2),
				"template": map[string]any{
					"spec": map[string]any{
						"containers": []any{
							map[string]any{
								"name":  "trino",
								"image": "ghcr.io/allodium/trino:1.0.0",
								"ports": []any{
									map[string]any{"containerPort": float64(8080)},
								},
							},
						},
					},
				},
			},
		},
	}

	desiredMissing := RenderedObject{
		Component:  "compute",
		APIVersion: "v1",
		Kind:       "Service",
		Namespace:  "platform",
		Name:       "trino-svc",
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Service",
			"metadata":   map[string]any{"name": "trino-svc", "namespace": "platform"},
			"spec":       map[string]any{"type": "ClusterIP"},
		},
	}

	desiredHelmOwned := RenderedObject{
		Component:  "compute",
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Namespace:  "platform",
		Name:       "pl-cfg",
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "pl-cfg", "namespace": "platform"},
			"data":       map[string]any{"k1": "v1"},
		},
	}

	ignoredSecret := RenderedObject{
		Component:  "compute",
		APIVersion: "v1",
		Kind:       "Secret",
		Namespace:  "platform",
		Name:       "creds",
		Object:     map[string]any{"apiVersion": "v1", "kind": "Secret"},
	}

	excludedCM := RenderedObject{
		Component:  "issuer",
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Namespace:  "platform",
		Name:       "issuer-idp-mapping",
		Object:     map[string]any{"apiVersion": "v1", "kind": "ConfigMap"},
	}

	reader := &fakeClusterReader{
		objects: map[string]map[string]any{
			"apps/v1|Deployment|platform|trino": {
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"metadata": map[string]any{
					"name":              "trino",
					"namespace":         "platform",
					"uid":               "uid-123",
					"resourceVersion":   "99",
					"creationTimestamp": "2026-01-01T00:00:00Z",
					"labels":            map[string]any{"app": "trino", "extra": "server-label"},
					"annotations":       map[string]any{"custom/note": "ok", "deployment.kubernetes.io/revision": "3"},
				},
				"spec": map[string]any{
					"replicas": 2,
					"template": map[string]any{
						"spec": map[string]any{
							"dnsPolicy":     "ClusterFirst",
							"restartPolicy": "Always",
							"containers": []any{
								map[string]any{
									"name":                   "trino",
									"image":                  "ghcr.io/allodium/trino:1.0.0",
									"terminationMessagePath": "/dev/termination-log",
									"ports": []any{
										map[string]any{"containerPort": 8080, "protocol": "TCP"},
									},
								},
							},
						},
					},
				},
				"status": map[string]any{"availableReplicas": 2},
			},
			"v1|ConfigMap|platform|pl-cfg": {
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata": map[string]any{
					"name":      "pl-cfg",
					"namespace": "platform",
					"labels":    map[string]any{"app.kubernetes.io/managed-by": "Helm"},
					"annotations": map[string]any{
						"meta.helm.sh/release-name":      "pl-compute",
						"meta.helm.sh/release-namespace": "platform",
					},
				},
				"data": map[string]any{"k1": "v1"},
			},
		},
	}

	diff, err := DiffObjects(
		context.Background(),
		reader,
		[]RenderedObject{desiredDeploy, desiredMissing, desiredHelmOwned, ignoredSecret, excludedCM},
		DiffOptions{ExcludedConfigMaps: []string{"issuer-idp-mapping"}},
	)
	if err != nil {
		t.Fatalf("DiffObjects: %v", err)
	}
	if diff.RenderedCount != 3 || diff.CreatedCount != 1 || diff.UnchangedCount != 2 || diff.ModifiedCount != 0 {
		t.Fatalf("counts = %+v", diff)
	}
	if diff.AdoptableCount != 1 || diff.DriftedCount != 0 {
		t.Fatalf("adoption counts = %+v", diff)
	}
	if diff.Objects[0].Adoption != AdoptionManaged {
		t.Errorf("trino adoption = %s, want managed", diff.Objects[0].Adoption)
	}
	if diff.Objects[1].Action != DiffActionCreate || diff.Objects[1].Adoption != AdoptionNew {
		t.Errorf("trino-svc = %+v, want create/new", diff.Objects[1])
	}
	if diff.Objects[2].Adoption != AdoptionAdoptable || diff.Objects[2].HelmRelease != "pl-compute" {
		t.Errorf("pl-cfg = %+v, want adoptable/pl-compute", diff.Objects[2])
	}

	drift := BuildDriftStatus("1.0.0", diff)
	if drift.Drifted || drift.DriftedCount != 0 || drift.AdoptableCount != 1 || drift.CheckedVersion != "1.0.0" || len(drift.Objects) != 0 {
		t.Errorf("drift = %+v", drift)
	}
}

func TestDiffObjects_DriftedDeploymentAndConfigMap(t *testing.T) {
	t.Parallel()

	desiredDeploy := RenderedObject{
		Component:  "agent",
		APIVersion: "apps/v1",
		Kind:       "Deployment",
		Namespace:  "dp",
		Name:       "agent",
		Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":   "agent",
				"labels": map[string]any{"app": "agent"},
			},
			"spec": map[string]any{
				"replicas": float64(1),
				"template": map[string]any{
					"spec": map[string]any{
						"containers": []any{
							map[string]any{
								"name":  "agent",
								"image": "ghcr.io/allodium/agent:1.0.0",
								"args":  []any{"--serve"},
								"env": []any{
									map[string]any{"name": "LOG_LEVEL", "value": "info"},
								},
							},
							map[string]any{
								"name":  "sidecar",
								"image": "ghcr.io/allodium/sidecar:1.0.0",
							},
						},
					},
				},
			},
		},
	}

	desiredCM := RenderedObject{
		Component:  "agent",
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Namespace:  "dp",
		Name:       "agent-cfg",
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "agent-cfg"},
			"data": map[string]any{
				"keep":   "same",
				"change": "desired-val",
				"remove": "should-exist",
			},
		},
	}

	reader := &fakeClusterReader{
		objects: map[string]map[string]any{
			"apps/v1|Deployment|dp|agent": {
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"metadata": map[string]any{
					"name":   "agent",
					"labels": map[string]any{"app": "edited"},
				},
				"spec": map[string]any{
					"replicas": float64(5),
					"template": map[string]any{
						"spec": map[string]any{
							"containers": []any{
								map[string]any{
									"name":  "agent",
									"image": "ghcr.io/allodium/agent:hotfix",
									"args":  []any{"--serve", "--debug"},
									"env": []any{
										map[string]any{"name": "LOG_LEVEL", "value": "debug"},
										map[string]any{"name": "HAND_ADDED", "value": "1"},
									},
								},
							},
						},
					},
				},
			},
			"v1|ConfigMap|dp|agent-cfg": {
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   map[string]any{"name": "agent-cfg"},
				"data": map[string]any{
					"keep":   "same",
					"change": "live-val",
					"extra":  "hand-added",
				},
			},
		},
	}

	diff, err := DiffObjects(context.Background(), reader, []RenderedObject{desiredDeploy, desiredCM}, DiffOptions{})
	if err != nil {
		t.Fatalf("DiffObjects: %v", err)
	}
	if diff.DriftedCount != 2 || diff.ModifiedCount != 2 {
		t.Fatalf("counts = %+v, want 2 drifted/modified", diff)
	}

	var deployPaths []string
	for _, c := range diff.Objects[0].Changes {
		deployPaths = append(deployPaths, c.Path)
	}
	wantDeployPaths := []string{
		"metadata.labels.app",
		"spec.replicas",
		"spec.template.spec.containers[name=agent].args",
		"spec.template.spec.containers[name=agent].env[name=HAND_ADDED]",
		"spec.template.spec.containers[name=agent].env[name=LOG_LEVEL].value",
		"spec.template.spec.containers[name=agent].image",
		"spec.template.spec.containers[name=sidecar]",
	}
	if !slices.Equal(deployPaths, wantDeployPaths) {
		t.Errorf("deploy diff paths =\n%v\nwant\n%v", deployPaths, wantDeployPaths)
	}

	var cmPaths []string
	for _, c := range diff.Objects[1].Changes {
		cmPaths = append(cmPaths, c.Path)
	}
	wantCMPaths := []string{"data.change", "data.extra", "data.remove"}
	if !slices.Equal(cmPaths, wantCMPaths) {
		t.Errorf("configmap diff paths = %v, want %v", cmPaths, wantCMPaths)
	}

	drift := BuildDriftStatus("1.0.0", diff)
	if !drift.Drifted || drift.DriftedCount != 2 || len(drift.Objects) != 2 {
		t.Errorf("drift = %+v", drift)
	}
}

func TestDiffObjects_ErrorsAndEdgeCases(t *testing.T) {
	t.Parallel()

	if _, err := DiffObjects(context.Background(), nil, nil, DiffOptions{}); err == nil {
		t.Fatal("expected error for nil reader, got nil")
	}

	errReader := &fakeClusterReader{err: errors.New("boom")}
	rendered := []RenderedObject{{APIVersion: "v1", Kind: "ConfigMap", Namespace: "dp", Name: "cfg"}}
	if _, err := DiffObjects(context.Background(), errReader, rendered, DiffOptions{}); err == nil {
		t.Fatal("expected reader error to propagate, got nil")
	}

	desired := map[string]any{
		"kind": "Deployment",
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": map[string]any{"a": "b"}},
			"list":     []any{"x"},
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":  "app",
							"image": "app:1",
						},
						map[string]any{
							"name":  "emptyenv",
							"image": "app:2",
							"env":   []any{},
						},
					},
				},
			},
		},
	}
	live := map[string]any{
		"kind": "Deployment",
		"spec": map[string]any{
			"selector": "not-a-map",
			"list":     "not-a-slice",
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						"ignored-non-map",
						map[string]any{
							"name":  "app",
							"image": "app:1",
							"env":   []any{"non-map", map[string]any{"name": "INJECTED", "value": "1"}},
						},
						map[string]any{
							"name":  "emptyenv",
							"image": "app:2",
							"env":   []any{map[string]any{"name": "EXTRA", "value": "2"}},
						},
					},
				},
			},
		},
	}
	diffs := DiffObjectFields(desired, live)
	var paths []string
	for _, d := range diffs {
		paths = append(paths, d.Path)
	}
	wantPaths := []string{
		"spec.list",
		"spec.selector",
		"spec.template.spec.containers[name=app].env[name=INJECTED]",
		"spec.template.spec.containers[name=emptyenv].env[name=EXTRA]",
	}
	if !slices.Equal(paths, wantPaths) {
		t.Errorf("edge case diff paths = %v, want %v", paths, wantPaths)
	}

	if !valuesEqual(int64(4), float64(4)) || !valuesEqual(uint(4), float32(4)) || valuesEqual(nil, 1) || valuesEqual("4", 4) {
		t.Error("valuesEqual numeric normalization failed")
	}
	if formatDiffValue(nil) != "" {
		t.Error("formatDiffValue(nil) must be empty")
	}
	longVal := formatDiffValue(strings.Repeat("a", maxDiffValueLen+20))
	if len(longVal) != maxDiffValueLen || !strings.HasSuffix(longVal, "...") {
		t.Errorf("truncated diff value = len %d, suffix %q", len(longVal), longVal[len(longVal)-3:])
	}
	if got := formatDiffValue(func() {}); got == "" {
		t.Error("unmarshalable value should fall back to fmt formatting")
	}
}

func TestDiffOmittedEmptyStringInSpecVsConfigMap(t *testing.T) {
	t.Parallel()

	desiredDeploy := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "agent"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":  "agent",
							"image": "agent:1",
							"env": []any{
								map[string]any{"name": "EMPTY_VAR", "value": ""},
								map[string]any{"name": "SET_VAR", "value": "ok"},
							},
						},
					},
				},
			},
		},
	}
	liveDeploy := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "agent"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":  "agent",
							"image": "agent:1",
							"env": []any{
								map[string]any{"name": "EMPTY_VAR"},
								map[string]any{"name": "SET_VAR", "value": "ok"},
							},
						},
					},
				},
			},
		},
	}
	if diffs := DiffObjectFields(desiredDeploy, liveDeploy); len(diffs) != 0 {
		t.Fatalf("expected omitted empty EnvVar value to match empty desired string, got %+v", diffs)
	}

	desiredCM := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "cfg"},
		"data":       map[string]any{"k": ""},
	}
	liveCM := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "cfg"},
		"data":       map[string]any{},
	}
	if diffs := DiffObjectFields(desiredCM, liveCM); len(diffs) != 1 || diffs[0].Path != "data.k" {
		t.Fatalf("expected missing ConfigMap key to still diff against empty desired value, got %+v", diffs)
	}

	desiredWithEmptyAnn := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "agent"},
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{"allodium.io/marker": ""},
				},
			},
		},
	}
	liveWithoutAnn := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "agent"},
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{},
				},
			},
		},
	}
	if diffs := DiffObjectFields(desiredWithEmptyAnn, liveWithoutAnn); len(diffs) != 1 || diffs[0].Path != "spec.template.metadata.annotations.allodium.io/marker" {
		t.Fatalf("expected missing pod-template annotation to diff against empty desired value, got %+v", diffs)
	}
}
