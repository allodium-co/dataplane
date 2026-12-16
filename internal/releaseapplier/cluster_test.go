package releaseapplier

import (
	"cmp"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestClusterWritePaths(t *testing.T) {
	t.Parallel()
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		got = req.Method + " " + req.URL.RequestURI() + " " + req.Header.Get("Content-Type")
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	cluster := NewK8sCluster(k8sclient.NewWithBaseURL(srv.URL, "", srv.Client()))
	key := objectKey{apiVersion: "v1", kind: "ConfigMap", namespace: "ns", name: "c"}
	if err := cluster.Apply(t.Context(), key, map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if want := "PATCH /api/v1/namespaces/ns/configmaps/c?fieldManager=allodium-updater&force=true application/apply-patch+yaml"; got != want {
		t.Errorf("apply = %q, want %q", got, want)
	}
	if err := cluster.Create(t.Context(), key, map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if want := "POST /api/v1/namespaces/ns/configmaps?fieldManager=allodium-updater application/json"; got != want {
		t.Errorf("create = %q, want %q", got, want)
	}
	if _, err := cluster.Probe(t.Context(), key, map[string]any{"metadata": map[string]any{"name": "c"}}); err != nil {
		t.Fatal(err)
	}
	if want := "POST /api/v1/namespaces/ns/configmaps?dryRun=All&fieldManager=allodium-updater application/json"; got != want {
		t.Errorf("probe = %q, want %q", got, want)
	}
	if err := cluster.Patch(t.Context(), key, nil); err != nil {
		t.Fatal(err)
	}
	if want := "PATCH /api/v1/namespaces/ns/configmaps/c?fieldManager=allodium-updater application/json-patch+json"; got != want {
		t.Errorf("patch = %q, want %q", got, want)
	}
	if _, err := cluster.PatchDryRun(t.Context(), key, nil); err != nil {
		t.Fatal(err)
	}
	if want := "PATCH /api/v1/namespaces/ns/configmaps/c?dryRun=All&fieldManager=allodium-updater application/json-patch+json"; got != want {
		t.Errorf("dry-run patch = %q, want %q", got, want)
	}
	if _, err := cluster.ListPods(t.Context(), "ns"); err != nil {
		t.Fatal(err)
	}
	if want := "GET /api/v1/namespaces/ns/pods "; got != want {
		t.Errorf("list pods = %q, want %q", got, want)
	}
	if _, err := cluster.List(t.Context(), configMapType, "ns"); err != nil {
		t.Fatal(err)
	}
	if want := "GET /api/v1/namespaces/ns/configmaps "; got != want {
		t.Errorf("list = %q, want %q", got, want)
	}
}

func TestClusterRefusesUnusableKeys(t *testing.T) {
	t.Parallel()
	cluster := NewK8sCluster(nil)
	good := objectKey{apiVersion: "v1", kind: "ConfigMap", namespace: "ns", name: "c"}
	unencodable := map[string]any{"f": func() {}}
	for name, key := range map[string]objectKey{
		"unmanaged kind": {apiVersion: "v1", kind: "Secret", namespace: "ns", name: "s"},
		"a pod":          {apiVersion: "v1", kind: "Pod", namespace: "ns", name: "p"},
		"no namespace":   {apiVersion: "v1", kind: "ConfigMap", name: "c"},
		"no name":        {apiVersion: "v1", kind: "ConfigMap", namespace: "ns"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, err := cluster.GetObject(t.Context(), key.apiVersion, key.kind, key.namespace, key.name)
			if err == nil || cluster.Apply(t.Context(), key, nil) == nil || cluster.Create(t.Context(), key, nil) == nil || cluster.Delete(t.Context(), key, "uid") == nil {
				t.Error("an unusable key was accepted")
			}
			if _, err := cluster.Probe(t.Context(), key, nil); err == nil || cluster.Patch(t.Context(), key, nil) == nil {
				t.Error("an unusable key was probed or patched")
			}
			if _, err := cluster.PatchDryRun(t.Context(), key, nil); err == nil {
				t.Error("an unusable key was patched in a dry run")
			}
		})
	}
	if cluster.Delete(t.Context(), good, "") == nil {
		t.Error("a delete without a uid was accepted")
	}
	if _, err := cluster.List(t.Context(), configMapType, ""); err == nil {
		t.Error("a list without a namespace was accepted")
	}
	if _, err := cluster.ListPods(t.Context(), ""); err == nil {
		t.Error("a pod list without a namespace was accepted")
	}
	unencodable["metadata"] = map[string]any{}
	if _, err := cluster.Probe(t.Context(), good, unencodable); err == nil || cluster.Patch(t.Context(), good, []patchOperation{{Value: unencodable}}) == nil {
		t.Error("an unencodable object was probed or patched")
	}
	if cluster.Apply(t.Context(), good, unencodable) == nil || cluster.Create(t.Context(), good, unencodable) == nil {
		t.Error("an unencodable object was accepted")
	}
}

func TestCheckWriteSeparatesRefusalsFromOutages(t *testing.T) {
	t.Parallel()
	for status, refused := range map[int]bool{400: true, 403: true, 409: true, 422: true, 408: false, 429: false, 500: false, 503: false, 301: false} {
		err := checkWrite("apply", objectKey{kind: "ConfigMap"}, []byte(`{"message":"denied by policy"}`), status, nil)
		var refusal *WriteRefusedError
		if errors.As(err, &refusal) != refused || err == nil || !strings.Contains(err.Error(), "denied by policy") {
			t.Errorf("status %d: %v, want refusal %t", status, err, refused)
		}
	}
	if err := checkWrite("apply", objectKey{}, nil, 201, nil); err != nil {
		t.Errorf("201: %v", err)
	}
}

func TestAPIMessage(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`{"message":"denied"}`:          "denied",
		"plain text\n":                  "plain text",
		"":                              "no message from the API server",
		strings.Repeat("a", 3000):       strings.Repeat("a", maxMessageLen),
		strings.Repeat("é", 1500):       strings.Repeat("é", maxMessageLen/2),
		"a" + strings.Repeat("é", 1500): "a" + strings.Repeat("é", maxMessageLen/2-1),
	} {
		if got := apiMessage([]byte(body)); got != want {
			t.Errorf("apiMessage(%.20q) = %.40q, want %.40q", body, got, want)
		}
	}
}

func TestUnreachableAPIServer(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	client := k8sclient.NewWithBaseURL(srv.URL, "", srv.Client())
	srv.Close()
	cluster, store := NewK8sCluster(client), NewK8sStateStore(client, "ns")
	_, _, getErr := cluster.GetObject(t.Context(), "v1", "ConfigMap", "ns", "c")
	_, _, stateErr := store.Get(t.Context())
	_, createErr := store.Create(t.Context())
	_, replaceErr := store.ReplaceStatus(t.Context(), PlatformState{Metadata: ObjectMeta{ResourceVersion: "1"}})
	_, listErr := cluster.List(t.Context(), configMapType, "ns")
	applyErr := cluster.Apply(t.Context(), objectKey{apiVersion: "v1", kind: "ConfigMap", namespace: "ns", name: "c"}, nil)
	for name, err := range map[string]error{"get": getErr, "list": listErr, "state get": stateErr, "state create": createErr, "state replace": replaceErr, "apply": applyErr} {
		var refusal *WriteRefusedError
		if err == nil || errors.As(err, &refusal) {
			t.Errorf("%s = %v, want a plain error", name, err)
		}
	}
}

func TestMalformedResponses(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }))
	t.Cleanup(srv.Close)
	client := k8sclient.NewWithBaseURL(srv.URL, "", srv.Client())
	if _, _, err := NewK8sCluster(client).GetObject(t.Context(), "v1", "ConfigMap", "ns", "c"); err == nil {
		t.Error("a malformed object was accepted")
	}
	if _, err := NewK8sCluster(client).List(t.Context(), configMapType, "ns"); err == nil {
		t.Error("a malformed list was accepted")
	}
	if _, err := NewK8sCluster(client).Probe(t.Context(), objectKey{apiVersion: "v1", kind: "ConfigMap", namespace: "ns", name: "c"}, map[string]any{"metadata": map[string]any{}}); err == nil {
		t.Error("a malformed dry-run was accepted")
	}
	if _, found, err := NewK8sStateStore(client, "ns").Get(t.Context()); err == nil || found {
		t.Error("a malformed PlatformState was accepted")
	}
}

func TestReplaceStatusNeedsAResourceVersion(t *testing.T) {
	t.Parallel()
	if _, err := NewK8sStateStore(nil, "ns").ReplaceStatus(t.Context(), PlatformState{}); err == nil {
		t.Error("an unconditional status write was accepted")
	}
}

func TestObjectHelpers(t *testing.T) {
	t.Parallel()
	object := map[string]any{"a": int64(3), "b": 4, "c": float64(5), "labels": map[string]any{"x": "y", "n": float64(1)}}
	for field, want := range map[string]int64{"a": 3, "b": 4, "c": 5, "missing": 9} {
		if got := number(object, 9, field); got != want {
			t.Errorf("number(%s) = %d, want %d", field, got, want)
		}
	}
	if _, err := writePayload(map[string]any{"f": func() {}}); err == nil {
		t.Error("an unencodable object was accepted")
	}
	rendered := map[string]any{
		"metadata": map[string]any{"name": "x", "creationTimestamp": nil, "labels": map[string]any{"app": "x"}},
		"status":   map[string]any{"phase": "Pending"},
	}
	payload, err := writePayload(rendered)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := payload["status"]; has {
		t.Error("status was sent")
	}
	if _, has := child(payload, "metadata")["creationTimestamp"]; has {
		t.Error("creationTimestamp was sent")
	}
	if text(payload, "metadata", "labels", "app") != "x" || isUpdaterOwned(rendered) {
		t.Errorf("payload = %v, rendered = %v", payload, rendered)
	}
}

func TestIsAdopted(t *testing.T) {
	t.Parallel()
	live := func(owner, helm string) map[string]any {
		return map[string]any{"metadata": map[string]any{
			"labels":      map[string]any{releaseverifier.OwnerLabelKey: owner},
			"annotations": map[string]any{helmReleaseAnnotation: helm},
		}}
	}
	cases := []struct {
		name        string
		live        map[string]any
		inInventory bool
		want        bool
	}{
		{"owned", live(releaseverifier.OwnerLabelValue, ""), false, true},
		{"in the inventory", live("", ""), true, true},
		{"unknown", live("", ""), false, false},
		{"owned and Helm", live(releaseverifier.OwnerLabelValue, "tenant"), false, false},
		{"owned, Helm, in the inventory", live(releaseverifier.OwnerLabelValue, "tenant"), true, true},
		{"Helm, in the inventory", live("", "tenant"), true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isAdopted(tc.live, tc.inInventory); got != tc.want {
				t.Errorf("isAdopted = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestNotAdoptedNamesAFewObjects(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	for _, path := range []string{settingsPath, claimPath, webPath, networkRulePath} {
		h.api.put(t, path, map[string]any{"metadata": map[string]any{}})
	}
	status := h.wantBlocked(ReasonNotAdopted)
	if !strings.HasPrefix(status.Message, "4 existing object(s)") || strings.Count(status.Message, computeNamespace+"/") != maxNamedObjects {
		t.Errorf("message = %q", status.Message)
	}
	h.wantNoPlatformWrites()
}

func apiGroup(kind resourceType) string {
	group, _, grouped := strings.Cut(kind.apiVersion, "/")
	if !grouped {
		return ""
	}
	return group
}

func TestRBACCoversOnlyWhatTheApplierWrites(t *testing.T) {
	t.Parallel()
	managed := map[string]bool{}
	for kind, plural := range onlyListedPlurals {
		managed[apiGroup(kind)+"/"+plural] = true
	}
	for kind, plural := range writablePlurals {
		managed[apiGroup(kind)+"/"+plural] = true
	}
	for _, rule := range PlatformNamespaceRBACRules() {
		for _, resource := range rule.Resources {
			id := rule.APIGroups[0] + "/" + resource
			if !managed[id] {
				t.Errorf("%s is granted but never used, or granted twice", id)
			}
			delete(managed, id)
			verbs := strings.Join(rule.Verbs, ",")
			want := cmp.Or(map[string]string{"persistentvolumeclaims": "get,list,create", "pods": "list", "events": "list", "replicasets": "list", "clusterspecs": "list"}[resource], "get,list,create,patch,delete")
			if verbs != want {
				t.Errorf("%s verbs = %s, want %s", id, verbs, want)
			}
		}
	}
	if len(managed) != 0 {
		t.Errorf("not granted: %v", managed)
	}
	for _, rule := range UpdaterNamespaceRBACRules() {
		writes := strings.Contains(strings.Join(rule.Verbs, ","), "create") || strings.Contains(strings.Join(rule.Verbs, ","), "update")
		ownObjects := strings.HasPrefix(rule.Resources[0], PlatformStateResource) || slices.Equal(rule.Resources, []string{"events"})
		if writes && !ownObjects {
			t.Errorf("the applier may write %v in the updater namespace", rule.Resources)
		}
		if rule.Resources[0] == "configmaps" && len(rule.ResourceNames) != 1 {
			t.Error("ConfigMap access is not limited to the install facts")
		}
	}
}
