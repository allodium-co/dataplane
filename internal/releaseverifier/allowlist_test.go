package releaseverifier

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
)

func testDigest(ch string) string {
	return "sha256:" + strings.Repeat(ch, 64)
}

func cloneAllowListSpec(spec ImageAllowListSpec) ImageAllowListSpec {
	out := ImageAllowListSpec{
		BaselineVersion: spec.BaselineVersion,
	}
	if spec.Components != nil {
		out.Components = make(map[string][]string, len(spec.Components))
		for k, v := range spec.Components {
			out.Components[k] = append([]string(nil), v...)
		}
	}
	if spec.Extra != nil {
		out.Extra = append([]string(nil), spec.Extra...)
	}
	out.Verified = maps.Clone(spec.Verified)
	out.VerifiedReleases = maps.Clone(spec.VerifiedReleases)
	return out
}

type memAllowListStore struct {
	mu        sync.Mutex
	found     bool
	spec      ImageAllowListSpec
	getErr    error
	updateErr error
	updates   int
}

func newMemAllowListStore(initial ImageAllowListSpec) *memAllowListStore {
	return &memAllowListStore{found: true, spec: cloneAllowListSpec(initial)}
}

func (s *memAllowListStore) Get(context.Context) (ImageAllowListSpec, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return ImageAllowListSpec{}, false, s.getErr
	}
	if !s.found {
		return ImageAllowListSpec{}, false, nil
	}
	return cloneAllowListSpec(s.spec), true, nil
}

func (s *memAllowListStore) Update(_ context.Context, spec ImageAllowListSpec) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.updateErr != nil {
		return s.updateErr
	}
	s.spec = cloneAllowListSpec(spec)
	s.updates++
	return nil
}

type memPodReader struct {
	mu   sync.Mutex
	pods map[string][]PodSummary
	err  error
}

func (r *memPodReader) ListPods(_ context.Context, namespace string) ([]PodSummary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	return append([]PodSummary(nil), r.pods[namespace]...), nil
}

type staticPolicyGate struct {
	decision PolicyGateDecision
	calls    int
}

func (g *staticPolicyGate) Evaluate(
	context.Context,
	UpdatePolicy,
	Install,
	release.Manifest,
	release.Digest,
	time.Time,
	time.Time,
) PolicyGateDecision {
	g.calls++
	return g.decision
}

func TestParseUpdatePolicyAndPolicyGate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in   string
		want UpdatePolicy
	}{
		{"manual", UpdatePolicyManual},
		{" approve ", UpdatePolicyApprove},
		{"patch-auto", UpdatePolicyPatchAuto},
		{"auto", UpdatePolicyAuto},
	} {
		got, err := ParseUpdatePolicy(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseUpdatePolicy(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, unknown := range []string{"invalid", "patch_auto", ""} {
		if _, err := ParseUpdatePolicy(unknown); err == nil {
			t.Errorf("ParseUpdatePolicy(%q) accepted an unknown policy", unknown)
		}
	}

	if (PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: false}).Satisfied() {
		t.Error("expected Satisfied() == false when Cosigned is false")
	}
	if (PolicyGateDecision{SoakSatisfied: true, Approved: false, Cosigned: true}).Satisfied() {
		t.Error("expected Satisfied() == false when Approved is false")
	}
	if (PolicyGateDecision{SoakSatisfied: false, Approved: true, Cosigned: true}).Satisfied() {
		t.Error("expected Satisfied() == false when SoakSatisfied is false")
	}
	if !(PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}).Satisfied() {
		t.Error("expected Satisfied() == true when all checks satisfied")
	}

	u1 := U1PolicyGate{}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	for _, policy := range []UpdatePolicy{UpdatePolicyManual, UpdatePolicyApprove, UpdatePolicyPatchAuto, UpdatePolicyAuto} {
		d := u1.Evaluate(context.Background(), policy, UnknownInstall(), release.Manifest{}, release.Digest(testDigest("a")), now.Add(-48*time.Hour), now)
		if d.Satisfied() || d.SoakSatisfied || d.Approved || d.Cosigned {
			t.Errorf("U1PolicyGate(%s) = %+v, want all false", policy, d)
		}
	}
}

func TestAllowListKeyPodComponentAndDigestExtraction(t *testing.T) {
	t.Parallel()

	if got := AllowListKey("issuer", "valkey"); got != "issuer__valkey" {
		t.Errorf("AllowListKey = %q, want issuer__valkey", got)
	}

	compCases := []struct {
		labels map[string]string
		want   string
	}{
		{map[string]string{"app.kubernetes.io/component": "api", "app.kubernetes.io/name": "app", "spark-role": "driver"}, "api"},
		{map[string]string{"app.kubernetes.io/name": "allodium-issuer", "spark-role": "driver"}, "allodium-issuer"},
		{map[string]string{"spark-role": "executor"}, "executor"},
		{map[string]string{}, "default"},
		{nil, "default"},
	}
	for _, tc := range compCases {
		if got := PodComponent(tc.labels); got != tc.want {
			t.Errorf("PodComponent(%v) = %q, want %q", tc.labels, got, tc.want)
		}
	}

	dA := testDigest("a")
	dB := testDigest("b")

	for _, tc := range []struct {
		image string
		want  string
		ok    bool
	}{
		{"ghcr.io/allodium/agent@" + dA, dA, true},
		{"ghcr.io/allodium/agent:1.0.0@" + dA, dA, true},
		{"ghcr.io/allodium/agent:latest", "", false},
		{"@" + dA, "", false},
		{"ghcr.io/allodium/agent@" + strings.ToUpper(dA), "", false},
		{"ghcr.io/allodium/agent@sha256:1234", "", false},
		{"bad image@" + dA, "", false},
		{"a@b@" + dA, "", false},
	} {
		got, ok := ExtractImageDigest(tc.image)
		if ok != tc.ok || got != tc.want {
			t.Errorf("ExtractImageDigest(%q) = (%q, %v), want (%q, %v)", tc.image, got, ok, tc.want, tc.ok)
		}
	}

	for _, tc := range []struct {
		imageID string
		want    string
		ok      bool
	}{
		{"docker.io/library/alpine@" + dB, dB, true},
		{"docker-pullable://ghcr.io/allodium/agent@" + dB, dB, true},
		{"docker://" + dB, dB, true},
		{dB, dB, true},
		{"", "", false},
		{"docker.io/library/alpine:3.20", "", false},
	} {
		got, ok := ExtractImageIDDigest(tc.imageID)
		if ok != tc.ok || got != tc.want {
			t.Errorf("ExtractImageIDDigest(%q) = (%q, %v), want (%q, %v)", tc.imageID, got, ok, tc.want, tc.ok)
		}
	}

	got, ok := PodContainerDigest("app", "ghcr.io/allodium/app@"+dA, map[string]string{"app": "docker.io/app@" + dB})
	if !ok || got != dA {
		t.Errorf("PodContainerDigest pinned = (%q, %v), want (%q, true)", got, ok, dA)
	}
	got, ok = PodContainerDigest("app", "ghcr.io/allodium/app:1.0", map[string]string{"app": "docker.io/app@" + dB})
	if !ok || got != dB {
		t.Errorf("PodContainerDigest fallback = (%q, %v), want (%q, true)", got, ok, dB)
	}
	if _, ok := PodContainerDigest("app", "ghcr.io/allodium/app:1.0", nil); ok {
		t.Error("expected false when neither spec nor status has digest")
	}
}

func TestMergeManifestDigests(t *testing.T) {
	t.Parallel()

	d1 := testDigest("1")
	d2 := testDigest("2")
	d3 := testDigest("3")
	d4 := testDigest("4")
	dUnlisted := testDigest("5")
	validMap := map[string]string{
		NamespaceRoleIssuer:  "tenant-issuer",
		NamespaceRoleStorage: "tenant-storage",
		NamespaceRoleCompute: "tenant-compute",
	}
	manifest := release.Manifest{
		Components: []release.Component{
			{
				Name:      "compute",
				Namespace: NamespaceRoleCompute,
				Images: []release.Image{
					{Name: "trino-opa", Digest: release.Digest(d2)},
					{Name: "trino", Digest: release.Digest(d1)},
					{Name: "spark-connect", Digest: release.Digest(d3)},
					{Name: "envoy", Digest: release.Digest(d4)},
					{Name: "marimo", Digest: "not-a-digest"},
					{Name: "valkey", Digest: release.Digest(dUnlisted)},
				},
			},
			{
				Name:      "issuer",
				Namespace: NamespaceRoleIssuer,
				Images: []release.Image{
					{Name: "issuer", Digest: release.Digest(dUnlisted)},
					{Name: "trino", Digest: release.Digest(dUnlisted)},
				},
			},
		},
	}

	if err := MergeManifestDigests(nil, manifest, nil); err != nil {
		t.Fatalf("MergeManifestDigests(nil) = %v, want nil", err)
	}

	allow := make(map[string][]string)
	if err := MergeManifestDigests(allow, manifest, validMap); err != nil {
		t.Fatalf("MergeManifestDigests(valid) = %v", err)
	}
	want := map[string][]string{
		"tenant-compute__trino-coordinator": {d1, d2},
		"tenant-compute__driver":            {d3, d4},
		"tenant-compute__executor":          {d3},
		"tenant-compute__default":           {d1, d2, d3, d4},
	}
	if !maps.EqualFunc(allow, want, slices.Equal) {
		t.Errorf("allow map = %v, want only the pods the agent starts %v", allow, want)
	}

	badManifest := release.Manifest{
		Components: []release.Component{
			{
				Name:      "agent",
				Namespace: NamespaceRoleCompute,
				Images:    []release.Image{{Name: "trino", Digest: release.Digest(d1)}},
			},
			{
				Name:      "rogue",
				Namespace: "kube-system",
				Images:    []release.Image{{Name: "img", Digest: release.Digest(d2)}},
			},
		},
	}
	untouched := make(map[string][]string)
	if err := MergeManifestDigests(untouched, badManifest, validMap); !errors.Is(err, ErrUnmappedNamespace) {
		t.Fatalf("bad manifest err = %v, want ErrUnmappedNamespace", err)
	}
	if len(untouched) != 0 {
		t.Errorf("allow map partially mutated on error: %v", untouched)
	}

	emptyNSManifest := release.Manifest{
		Components: []release.Component{
			{Name: "no-ns", Namespace: "", Images: []release.Image{{Name: "img", Digest: release.Digest(d1)}}},
		},
	}
	if err := MergeManifestDigests(untouched, emptyNSManifest, validMap); !errors.Is(err, ErrUnmappedNamespace) {
		t.Fatalf("empty namespace err = %v, want ErrUnmappedNamespace", err)
	}

	if err := MergeManifestDigests(untouched, manifest, map[string]string{NamespaceRoleCompute: "tenant-compute"}); !errors.Is(err, ErrInvalidNamespaceMap) {
		t.Fatalf("incomplete map err = %v, want ErrInvalidNamespaceMap", err)
	}
}

func TestK8sAllowListStore(t *testing.T) {
	t.Parallel()

	dA := testDigest("a")
	dB := testDigest("b")

	t.Run("get found, empty spec, 404, 500, invalid json, transport error", func(t *testing.T) {
		t.Parallel()
		var status int
		var body string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/imageallowlists/image-digest-allowlist" {
				t.Errorf("unexpected path %q", r.URL.Path)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()

		store := NewK8sAllowListStore(newTestK8sClient(srv), "allodium-updater", "")

		status, body = http.StatusOK, `{"apiVersion":"lakehouse.allodium.dev/v1alpha1","kind":"ImageAllowList","spec":{"baselineVersion":"1.0.0","components":{"compute__agent":["`+dA+`"]},"extra":["`+dB+`"]}}`
		got, found, err := store.Get(context.Background())
		if err != nil || !found || got.BaselineVersion != "1.0.0" || !slices.Equal(got.Components["compute__agent"], []string{dA}) || !slices.Equal(got.Extra, []string{dB}) {
			t.Fatalf("Get found = (%+v, %v, %v)", got, found, err)
		}

		status, body = http.StatusOK, `{"apiVersion":"lakehouse.allodium.dev/v1alpha1","kind":"ImageAllowList","spec":{}}`
		got, found, err = store.Get(context.Background())
		if err != nil || !found || got.BaselineVersion != "" || len(got.Components) != 0 || len(got.Extra) != 0 {
			t.Fatalf("Get empty spec = (%+v, %v, %v)", got, found, err)
		}

		status, body = http.StatusNotFound, ""
		if _, found, err := store.Get(context.Background()); err != nil || found {
			t.Fatalf("Get 404 = (%v, %v), want (false, nil)", found, err)
		}

		status, body = http.StatusInternalServerError, ""
		if _, _, err := store.Get(context.Background()); err == nil {
			t.Error("expected error on HTTP 500")
		}

		status, body = http.StatusOK, "{invalid"
		if _, _, err := store.Get(context.Background()); err == nil {
			t.Error("expected decode error")
		}

		srv.Close()
		if _, _, err := store.Get(context.Background()); err == nil {
			t.Error("expected transport error")
		}
	})

	t.Run("update replaces spec via GET then PUT", func(t *testing.T) {
		t.Parallel()
		stored := map[string]any{
			"apiVersion": APIVersion,
			"kind":       ImageAllowListKind,
			"metadata":   map[string]any{"name": AllowListObjectName, "namespace": "allodium-updater", "resourceVersion": "9"},
			"spec":       map[string]any{"baselineVersion": "0.9.0", "components": map[string]any{"stale__comp": []string{dB}}},
		}
		var putPayload ImageAllowList
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(stored)
			case http.MethodPut:
				raw, _ := io.ReadAll(r.Body)
				putPayload = ImageAllowList{}
				_ = json.Unmarshal(raw, &putPayload)
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		store := NewK8sAllowListStore(newTestK8sClient(srv), "allodium-updater", AllowListObjectName)
		wantSpec := ImageAllowListSpec{
			BaselineVersion: "1.0.0",
			Components:      map[string][]string{"compute__agent": {dA}},
			Extra:           []string{dB},
		}
		if err := store.Update(context.Background(), wantSpec); err != nil {
			t.Fatalf("Update: %v", err)
		}
		if putPayload.Metadata.ResourceVersion != "9" || !equalAllowListSpec(putPayload.Spec, wantSpec) {
			t.Errorf("PUT payload = %+v, want spec %+v", putPayload, wantSpec)
		}

		if err := store.Update(context.Background(), ImageAllowListSpec{}); err != nil {
			t.Fatalf("Update empty: %v", err)
		}
		if !equalAllowListSpec(putPayload.Spec, ImageAllowListSpec{}) {
			t.Errorf("PUT empty spec = %+v, want empty", putPayload.Spec)
		}
	})

	t.Run("update errors on get/decode/put failures", func(t *testing.T) {
		t.Parallel()
		var getStatus, putStatus int
		var getBody string
		var dropPut bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(getStatus)
				_, _ = w.Write([]byte(getBody))
				return
			}
			if dropPut {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, _ := hj.Hijack()
					_ = conn.Close()
				}
				return
			}
			w.WriteHeader(putStatus)
		}))
		defer srv.Close()

		store := NewK8sAllowListStore(newTestK8sClient(srv), "allodium-updater", AllowListObjectName)

		getStatus, getBody = http.StatusNotFound, ""
		if err := store.Update(context.Background(), ImageAllowListSpec{}); err == nil {
			t.Error("expected error when GET returns 404")
		}

		getStatus, getBody = http.StatusOK, "{bad"
		if err := store.Update(context.Background(), ImageAllowListSpec{}); err == nil {
			t.Error("expected error when GET returns invalid JSON")
		}

		getStatus, getBody, putStatus = http.StatusOK, `{"apiVersion":"lakehouse.allodium.dev/v1alpha1","kind":"ImageAllowList","spec":{}}`, http.StatusForbidden
		if err := store.Update(context.Background(), ImageAllowListSpec{}); err == nil {
			t.Error("expected error when PUT returns 403")
		}

		dropPut = true
		if err := store.Update(context.Background(), ImageAllowListSpec{}); err == nil {
			t.Error("expected transport error on PUT")
		}

		srv.Close()
		if err := store.Update(context.Background(), ImageAllowListSpec{}); err == nil {
			t.Error("expected transport error on GET")
		}
	})
}

func TestK8sPodReader(t *testing.T) {
	t.Parallel()

	dMain := testDigest("a")
	dInit := testDigest("b")
	dEph := testDigest("c")

	t.Run("decodes main, init, ephemeral containers and sorts pods", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/namespaces/compute/pods" {
				t.Errorf("unexpected path %q", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{
							"name":            "pod-b",
							"labels":          map[string]string{"app.kubernetes.io/component": "worker"},
							"ownerReferences": []map[string]any{{"name": "rs-1"}},
						},
						"spec": map[string]any{
							"containers":          []map[string]any{{"name": "main", "image": "ghcr.io/a:1"}},
							"initContainers":      []map[string]any{{"name": "init", "image": "ghcr.io/init@" + dInit}},
							"ephemeralContainers": []map[string]any{{"name": "dbg", "image": "ghcr.io/dbg:1"}},
						},
						"status": map[string]any{
							"phase":                      "Running",
							"containerStatuses":          []map[string]any{{"name": "main", "imageID": "docker.io/a@" + dMain}},
							"ephemeralContainerStatuses": []map[string]any{{"name": "dbg", "imageID": "docker.io/dbg@" + dEph}},
						},
					},
					{
						"metadata": map[string]any{
							"name":      "pod-a",
							"namespace": "compute",
						},
						"spec":   map[string]any{"containers": []map[string]any{{"name": "c", "image": "ghcr.io/c@" + dMain}}},
						"status": map[string]any{"phase": "Running"},
					},
				},
			})
		}))
		defer srv.Close()

		reader := NewK8sPodReader(newTestK8sClient(srv))
		pods, err := reader.ListPods(context.Background(), "compute")
		if err != nil {
			t.Fatalf("ListPods: %v", err)
		}
		if len(pods) != 2 || pods[0].Name != "pod-a" || pods[1].Name != "pod-b" {
			t.Fatalf("pods = %+v", pods)
		}
		pb := pods[1]
		if pb.Namespace != "compute" || pb.OwnerCount != 1 || pb.Phase != "Running" || len(pb.Containers) != 3 {
			t.Fatalf("pod-b = %+v", pb)
		}
		if pb.Containers[0].Kind != "containers" || pb.Containers[0].ImageID != "docker.io/a@"+dMain {
			t.Errorf("main container = %+v", pb.Containers[0])
		}
		if pb.Containers[1].Kind != "initContainers" || pb.Containers[2].Kind != "ephemeralContainers" {
			t.Errorf("init/ephemeral = %+v", pb.Containers)
		}
	})

	t.Run("error cases", func(t *testing.T) {
		t.Parallel()
		var status int
		var body string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()

		reader := NewK8sPodReader(newTestK8sClient(srv))
		if _, err := reader.ListPods(context.Background(), ""); err == nil {
			t.Error("expected error for empty namespace")
		}
		status, body = http.StatusForbidden, ""
		if _, err := reader.ListPods(context.Background(), "compute"); err == nil {
			t.Error("expected error for HTTP 403")
		}
		status, body = http.StatusOK, "{invalid"
		if _, err := reader.ListPods(context.Background(), "compute"); err == nil {
			t.Error("expected decode error")
		}
		srv.Close()
		if _, err := reader.ListPods(context.Background(), "compute"); err == nil {
			t.Error("expected transport error")
		}
	})
}

func TestAllowListBaselineDriftVersionChangeExtraAndComponentIsolation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	dValkey := testDigest("1")
	dIssuer := testDigest("2")
	dRogue := testDigest("3")
	dExtra := testDigest("4")
	dNext := testDigest("5")

	allowStore := newMemAllowListStore(ImageAllowListSpec{})
	podReader := &memPodReader{
		pods: map[string][]PodSummary{
			"issuer": {
				{
					Namespace: "issuer",
					Name:      "valkey-0",
					Labels:    map[string]string{"app.kubernetes.io/component": "valkey"},
					Phase:     "Running",
					Containers: []PodContainerSummary{{
						Kind:  "containers",
						Name:  "valkey",
						Image: "ghcr.io/allodium/valkey@" + dValkey,
					}},
				},
				{
					Namespace: "issuer",
					Name:      "issuer-0",
					Labels:    map[string]string{"app.kubernetes.io/name": "allodium-issuer"},
					Phase:     "Running",
					Containers: []PodContainerSummary{{
						Kind:  "containers",
						Name:  "issuer",
						Image: "ghcr.io/allodium/issuer@" + dIssuer,
					}},
				},
				{
					Namespace: "issuer",
					Name:      "completed-job",
					Phase:     "Succeeded",
					Containers: []PodContainerSummary{{
						Kind:  "containers",
						Name:  "job",
						Image: "ghcr.io/allodium/job@" + dRogue,
					}},
				},
				{
					Namespace:         "issuer",
					Name:              "terminating-pod",
					Phase:             "Running",
					DeletionTimestamp: "2026-12-13T11:59:00Z",
					Containers: []PodContainerSummary{{
						Kind:  "containers",
						Name:  "app",
						Image: "ghcr.io/allodium/app@" + dRogue,
					}},
				},
			},
		},
	}

	relStore := newMemReleaseStore()
	events := &memEventRecorder{}
	metrics := NewMetrics()

	v, err := NewVerifier(Config{
		RunningVersion:     "1.0.0",
		PlatformNamespaces: []string{"issuer"},
		Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
		AllowList:          allowStore,
		Pods:               podReader,
		Now:                func() time.Time { return now },
	}, nil, nil, relStore, nil, events, metrics)
	if err != nil {
		t.Fatalf("NewVerifier offline: %v", err)
	}

	rel1, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 1: %v", err)
	}
	if rel1.Metadata.Name != CurrentReleaseObjectName || rel1.Status.Phase != PhaseCurrent || rel1.Status.Verified || rel1.Status.Drift == nil || rel1.Status.Drift.Drifted {
		t.Fatalf("poll 1 release = %+v", rel1)
	}
	if allowStore.spec.BaselineVersion != "1.0.0" ||
		!slices.Equal(allowStore.spec.Components["issuer__valkey"], []string{dValkey}) ||
		!slices.Equal(allowStore.spec.Components["issuer__allodium-issuer"], []string{dIssuer}) {
		t.Fatalf("baseline allowlist = %+v", allowStore.spec)
	}

	podReader.pods["issuer"] = append(podReader.pods["issuer"],
		PodSummary{
			Namespace: "issuer",
			Name:      "rogue-issuer",
			Labels:    map[string]string{"app.kubernetes.io/name": "allodium-issuer"},
			Phase:     "Running",
			Containers: []PodContainerSummary{{
				Kind:  "containers",
				Name:  "issuer",
				Image: "ghcr.io/allodium/valkey@" + dValkey,
			}},
		},
		PodSummary{
			Namespace: "issuer",
			Name:      "rogue-unlisted",
			Labels:    map[string]string{"app.kubernetes.io/component": "valkey"},
			Phase:     "Running",
			Containers: []PodContainerSummary{{
				Kind:  "containers",
				Name:  "valkey",
				Image: "ghcr.io/allodium/evil@" + dRogue,
			}},
		},
	)

	rel2, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 2: %v", err)
	}
	if rel2.Status.Drift == nil || !rel2.Status.Drift.Drifted || rel2.Status.Drift.DriftedCount != 2 {
		t.Fatalf("poll 2 drift = %+v, want 2 drifted pods (component isolation + unlisted)", rel2.Status.Drift)
	}
	if slices.Contains(allowStore.spec.Components["issuer__valkey"], dRogue) {
		t.Fatalf("rogue digest must never be absorbed into allowlist: %+v", allowStore.spec)
	}
	if len(events.events) != 1 || events.events[0].reason != "ReleaseDrifted" || events.events[0].releaseName != CurrentReleaseObjectName {
		t.Errorf("events = %+v, want ReleaseDrifted on current", events.events)
	}

	podReader.pods["issuer"] = podReader.pods["issuer"][:2]
	rel3, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 3: %v", err)
	}
	if rel3.Status.Drift.Drifted || rel3.Status.Drift.DriftedCount != 0 {
		t.Fatalf("poll 3 drift = %+v, want 0 after rogue pods deleted", rel3.Status.Drift)
	}

	podReader.pods["issuer"] = append(podReader.pods["issuer"], PodSummary{
		Namespace: "issuer",
		Name:      "extra-pod",
		Labels:    map[string]string{"app.kubernetes.io/component": "valkey"},
		Phase:     "Running",
		Containers: []PodContainerSummary{{
			Kind:  "containers",
			Name:  "valkey",
			Image: "ghcr.io/allodium/extra@" + dExtra,
		}},
	})
	v.cfg.ExtraAllowedDigests = []string{dExtra, "not-a-digest"}
	rel4, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 4: %v", err)
	}
	if rel4.Status.Drift.Drifted || !slices.Equal(allowStore.spec.Extra, []string{dExtra}) {
		t.Fatalf("extra digest not honored: drift=%+v spec=%+v", rel4.Status.Drift, allowStore.spec)
	}

	v.cfg.ExtraAllowedDigests = nil
	rel5, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 5: %v", err)
	}
	if !rel5.Status.Drift.Drifted || rel5.Status.Drift.DriftedCount != 1 {
		t.Fatalf("removing extra digest should flag drift: %+v", rel5.Status.Drift)
	}
	if len(allowStore.spec.Extra) != 0 {
		t.Errorf("extra should be empty when ExtraAllowedDigests is empty: %+v", allowStore.spec)
	}

	podReader.pods["issuer"] = []PodSummary{{
		Namespace: "issuer",
		Name:      "valkey-0",
		Labels:    map[string]string{"app.kubernetes.io/component": "valkey"},
		Phase:     "Running",
		Containers: []PodContainerSummary{{
			Kind:  "containers",
			Name:  "valkey",
			Image: "ghcr.io/allodium/valkey@" + dNext,
		}},
	}}
	v.cfg.RunningVersion = "1.1.0"
	rel6, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 6: %v", err)
	}
	if rel6.Status.Drift.Drifted || allowStore.spec.BaselineVersion != "1.1.0" || !slices.Equal(allowStore.spec.Components["issuer__valkey"], []string{dNext}) {
		t.Fatalf("version change should refresh baseline: drift=%+v spec=%+v", rel6.Status.Drift, allowStore.spec)
	}
	if _, hasOldIssuer := allowStore.spec.Components["issuer__allodium-issuer"]; hasOldIssuer {
		t.Errorf("old baseline entry should be replaced on RunningVersion change: %+v", allowStore.spec)
	}
}

func TestBaselineCaptureNeverTurnsAnExtraDigestIntoAComponentDigest(t *testing.T) {
	t.Parallel()

	dGateway := testDigest("a")
	dExtra := testDigest("e")
	allowStore := newMemAllowListStore(ImageAllowListSpec{})
	v, err := NewVerifier(Config{
		RunningVersion:     "1.0.0",
		PlatformNamespaces: []string{"tenant-compute"},
		Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
		AllowList:          allowStore,
		ExtraAllowedDigests: []string{
			" " + dExtra + " ",
		},
		Pods: &memPodReader{pods: map[string][]PodSummary{"tenant-compute": {
			{
				Namespace:  "tenant-compute",
				Name:       "gateway-0",
				Labels:     map[string]string{"app.kubernetes.io/component": "gateway"},
				Phase:      "Running",
				Containers: []PodContainerSummary{{Kind: "containers", Name: "gateway", Image: "envoyproxy/envoy@" + dGateway}},
			},
			{
				Namespace:  "tenant-compute",
				Name:       "customer-pod-claiming-to-be-gateway",
				Labels:     map[string]string{"app.kubernetes.io/component": "gateway"},
				Phase:      "Running",
				Containers: []PodContainerSummary{{Kind: "containers", Name: "scanner", Image: "example.com/scanner@" + dExtra}},
			},
		}}},
	}, nil, nil, newMemReleaseStore(), nil, nil, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	rel, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	want := ImageAllowListSpec{
		BaselineVersion: "1.0.0",
		Components:      map[string][]string{"tenant-compute__gateway": {dGateway}},
		Extra:           []string{dExtra},
	}
	if !equalAllowListSpec(allowStore.spec, want) {
		t.Errorf("allowlist = %+v, want %+v", allowStore.spec, want)
	}
	if rel.Status.Drift == nil || rel.Status.Drift.Drifted {
		t.Errorf("drift = %+v, want none: the extra digest stays admitted through spec.extra", rel.Status.Drift)
	}
}

func TestAllowListPolicyGateU1VsSatisfiedAndEdgeCases(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	dBase := testDigest("a")
	dNew := testDigest("1")

	feed := newTestFeedRepo(t, now)
	manifest := sampleManifest("2.0.0", 2, nil)
	manifest.Components[0].Images[0].Name = "trino"
	feed.publish(manifest, true, feed.targetKeys[:2])

	t.Run("U1PolicyGate never promotes verified feed digests", func(t *testing.T) {
		t.Parallel()
		allowStore := newMemAllowListStore(ImageAllowListSpec{})
		podReader := &memPodReader{
			pods: map[string][]PodSummary{
				"tenant-platform": {{
					Namespace: "tenant-platform",
					Name:      "agent-0",
					Labels:    map[string]string{"app.kubernetes.io/component": "agent"},
					Phase:     "Running",
					Containers: []PodContainerSummary{{
						Kind:  "containers",
						Name:  "agent",
						Image: "ghcr.io/allodium/agent@" + dBase,
					}},
				}},
			},
		}
		v, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.0.0",
			PlatformNamespaces: []string{"tenant-platform"},
			Render: RenderOptions{NamespaceMap: map[string]string{
				NamespaceRoleIssuer:  "tenant-issuer",
				NamespaceRoleStorage: "tenant-storage",
				NamespaceRoleCompute: "tenant-platform",
			}},
			AllowList: allowStore,
			Pods:      podReader,
			Now:       func() time.Time { return now },
		}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := v.PollOnce(context.Background())
		if err != nil || rel.Status.Phase != PhaseAvailable {
			t.Fatalf("PollOnce = %+v, %v", rel, err)
		}
		if !maps.EqualFunc(allowStore.spec.Components, map[string][]string{"tenant-platform__agent": {dBase}}, slices.Equal) {
			t.Errorf("allowlist = %+v, want only baseline %s (no verified feed digest %s)", allowStore.spec, dBase, dNew)
		}
	})

	t.Run("satisfied mock PolicyGate promotes manifest digests", func(t *testing.T) {
		t.Parallel()
		allowStore := newMemAllowListStore(ImageAllowListSpec{})
		podReader := &memPodReader{
			pods: map[string][]PodSummary{
				"tenant-platform": {{
					Namespace: "tenant-platform",
					Name:      "agent-0",
					Labels:    map[string]string{"app.kubernetes.io/component": "agent"},
					Phase:     "Running",
					Containers: []PodContainerSummary{{
						Kind:  "containers",
						Name:  "agent",
						Image: "ghcr.io/allodium/agent@" + dBase,
					}},
				}},
			},
		}
		gate := &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}}
		v, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.0.0",
			PlatformNamespaces: []string{"tenant-platform"},
			Render: RenderOptions{NamespaceMap: map[string]string{
				NamespaceRoleIssuer:  "tenant-issuer",
				NamespaceRoleStorage: "tenant-storage",
				NamespaceRoleCompute: "tenant-platform",
			}},
			PolicyGate: gate,
			AllowList:  allowStore,
			Pods:       podReader,
			Now:        func() time.Time { return now },
		}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.PollOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if gate.calls != 1 {
			t.Errorf("gate calls = %d, want 1", gate.calls)
		}
		if got := allowStore.spec.Components["tenant-platform__agent"]; !slices.Equal(got, []string{dBase}) {
			t.Errorf("running agent allowlist = %v, want baseline [%s]", got, dBase)
		}
		if got := allowStore.spec.Components["tenant-platform__trino-coordinator"]; !slices.Equal(got, []string{dNew}) {
			t.Errorf("promoted allowlist = %v, want [%s]", got, dNew)
		}
	})

	t.Run("unresolved pod defers baseline version stamp and empty cluster stamps immediately", func(t *testing.T) {
		t.Parallel()
		allowStore := newMemAllowListStore(ImageAllowListSpec{BaselineVersion: "0.9.0"})
		podReader := &memPodReader{
			pods: map[string][]PodSummary{
				"compute": {{
					Namespace: "compute",
					Name:      "starting-0",
					Labels:    map[string]string{"app.kubernetes.io/component": "agent"},
					Phase:     "Pending",
					Containers: []PodContainerSummary{{
						Kind:  "containers",
						Name:  "agent",
						Image: "ghcr.io/allodium/agent:1.0.0",
					}},
				}},
			},
		}
		installed := sampleManifest("1.0.0", 1, nil)
		v, err := NewVerifier(Config{
			RunningVersion:     "1.0.0",
			InstalledManifest:  &installed,
			PlatformNamespaces: []string{"compute"},
			Render: RenderOptions{NamespaceMap: map[string]string{
				NamespaceRoleIssuer:  "issuer",
				NamespaceRoleStorage: "storage",
				NamespaceRoleCompute: "compute",
			}},
			AllowList: allowStore,
			Pods:      podReader,
			Now:       func() time.Time { return now },
		}, nil, nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		rel1, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if allowStore.spec.BaselineVersion != "0.9.0" {
			t.Errorf("expected previous baseline version preserved while unresolved, got %q", allowStore.spec.BaselineVersion)
		}
		if !rel1.Status.Drift.Drifted {
			t.Error("unresolved pod should be reported as drift until digest resolves")
		}

		podReader.pods["compute"][0].Containers[0].ImageID = "docker.io/agent@" + dBase
		rel2, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if allowStore.spec.BaselineVersion != "1.0.0" || rel2.Status.Drift.Drifted {
			t.Fatalf("once resolved, baseline should lock and clear drift: spec=%+v drift=%+v", allowStore.spec, rel2.Status.Drift)
		}

		emptyStore := newMemAllowListStore(ImageAllowListSpec{})
		vEmpty, err := NewVerifier(Config{
			PlatformNamespaces: []string{"empty-ns"},
			Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
			AllowList:          emptyStore,
			Pods:               &memPodReader{},
			Now:                func() time.Time { return now },
		}, nil, nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		relEmpty, err := vEmpty.PollOnce(context.Background())
		if err != nil || relEmpty.Status.Drift.Drifted || emptyStore.spec.BaselineVersion != "running" {
			t.Fatalf("empty cluster = (%+v, %v, %+v)", relEmpty.Status, err, emptyStore.spec)
		}
		if !equalAllowListSpec(
			ImageAllowListSpec{BaselineVersion: "running"},
			ImageAllowListSpec{BaselineVersion: "running", Components: map[string][]string{}, Extra: []string{}},
		) {
			t.Error("expected nil and empty Components/Extra to compare equal")
		}
	})

	t.Run("error propagation from pod reader, allowlist store, and release store", func(t *testing.T) {
		t.Parallel()
		validRender := RenderOptions{NamespaceMap: testNamespaceMap()}
		vPodErr, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			Render:             validRender,
			AllowList:          newMemAllowListStore(ImageAllowListSpec{}),
			Pods:               &memPodReader{err: errors.New("pods fail")},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vPodErr.PollOnce(context.Background()); err == nil {
			t.Error("expected pod list error")
		}

		vGetErr, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			Render:             validRender,
			AllowList:          &memAllowListStore{getErr: errors.New("ial get fail")},
			Pods:               &memPodReader{},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vGetErr.PollOnce(context.Background()); err == nil {
			t.Error("expected allowlist get error")
		}

		vMissing, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			Render:             validRender,
			AllowList:          &memAllowListStore{found: false},
			Pods:               &memPodReader{},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vMissing.PollOnce(context.Background()); err == nil {
			t.Error("expected allowlist not found error")
		}

		vUpdErr, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			Render:             validRender,
			AllowList:          &memAllowListStore{found: true, updateErr: errors.New("ial put fail")},
			Pods:               &memPodReader{},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vUpdErr.PollOnce(context.Background()); err == nil {
			t.Error("expected allowlist update error")
		}

		badInstalled := release.Manifest{
			Components: []release.Component{{Name: "rogue", Namespace: "kube-system"}},
		}
		vBadInstalled, _ := NewVerifier(Config{
			RunningVersion:     "1.0.0",
			InstalledManifest:  &badInstalled,
			PlatformNamespaces: []string{"ns"},
			Render:             validRender,
			AllowList:          newMemAllowListStore(ImageAllowListSpec{}),
			Pods:               &memPodReader{},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vBadInstalled.PollOnce(context.Background()); !errors.Is(err, ErrUnmappedNamespace) {
			t.Errorf("bad installed manifest err = %v, want ErrUnmappedNamespace", err)
		}

		vBadPromo, _ := NewVerifier(Config{
			RunningVersion:     "1.0.0",
			PlatformNamespaces: []string{"ns"},
			Render:             validRender,
			PolicyGate:         &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}},
			AllowList:          newMemAllowListStore(ImageAllowListSpec{}),
			Pods:               &memPodReader{},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vBadPromo.computeDesiredAllowList(context.Background(), ImageAllowListSpec{BaselineVersion: "1.0.0"}, nil, []verifiedReleasePromotion{{
			manifest: badInstalled,
			now:      now,
		}}); !errors.Is(err, ErrUnmappedNamespace) {
			t.Errorf("bad verified promotion err = %v, want ErrUnmappedNamespace", err)
		}

		errRelStore := newMemReleaseStore()
		errRelStore.upsertErr = errors.New("save current fail")
		vSaveErr, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			Render:             validRender,
			AllowList:          newMemAllowListStore(ImageAllowListSpec{}),
			Pods:               &memPodReader{},
		}, nil, nil, errRelStore, nil, nil, nil)
		if _, err := vSaveErr.PollOnce(context.Background()); err == nil {
			t.Error("expected release store save error")
		}

		promoteErrStore := newMemAllowListStore(ImageAllowListSpec{})
		promoteRelStore := newMemReleaseStore()
		vPromoteErr, _ := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.0.0",
			PlatformNamespaces: []string{"tenant-platform"},
			Render: RenderOptions{NamespaceMap: map[string]string{
				NamespaceRoleIssuer:  "tenant-issuer",
				NamespaceRoleStorage: "tenant-storage",
				NamespaceRoleCompute: "tenant-platform",
			}},
			PolicyGate: &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}},
			AllowList:  promoteErrStore,
			Pods:       &memPodReader{},
			Now:        func() time.Time { return now },
		}, feed.fsRepo(), nil, promoteRelStore, nil, nil, nil)
		if _, err := vPromoteErr.PollOnce(context.Background()); err != nil {
			t.Fatalf("seed poll: %v", err)
		}
		delete(promoteRelStore.items, "release-2.0.0")
		promoteErrStore.updateErr = errors.New("promote fail")
		vPromoteErr.cfg.RunningVersion = "1.0.0"
		promoteErrStore.spec = ImageAllowListSpec{
			BaselineVersion: "1.0.0",
		}
		if _, err := vPromoteErr.PollOnce(context.Background()); err == nil {
			t.Error("expected promote allowlist update error")
		}
		if _, saved, _ := promoteRelStore.Get(context.Background(), "release-2.0.0"); saved {
			t.Error("release-2.0.0 must not be saved with promoted=true when allowlist update fails")
		}
	})
}

func TestAllowListRollbackRetentionFloorAndUnmetRequirements(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	dPrev := testDigest("1")
	dInstalled := testDigest("2")
	dPromoted := testDigest("3")
	dBlocked := testDigest("4")

	nsMap := map[string]string{
		NamespaceRoleIssuer:  "tenant-issuer",
		NamespaceRoleStorage: "tenant-storage",
		NamespaceRoleCompute: "tenant-compute",
	}

	prevManifest := twoMinorTestManifest("1.0.0", 1, 0, "1")
	installedManifest := twoMinorTestManifest("1.1.0", 2, 0, "2")
	promotedManifest := twoMinorTestManifest("1.1.1", 3, 0, "3")
	blockedManifest := twoMinorTestManifest("1.2.0", 4, 9, "4")

	t.Run("preserves previous and installed manifests alongside promoted digests and never shrinks", func(t *testing.T) {
		t.Parallel()
		feed := newTestFeedRepo(t, now)
		feed.publish(promotedManifest, true, feed.targetKeys[:2])

		allowStore := newMemAllowListStore(ImageAllowListSpec{})
		v, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.1.0",
			InstalledManifest:  &installedManifest,
			PreviousManifest:   &prevManifest,
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: nsMap},
			PolicyGate:         &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}},
			AllowList:          allowStore,
			Pods:               &memPodReader{},
			Now:                func() time.Time { return now },
		}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		if _, err := v.PollOnce(context.Background()); err != nil {
			t.Fatalf("PollOnce 1: %v", err)
		}
		key := AllowListKey("tenant-compute", "trino-coordinator")
		wantAll := []string{dPrev, dInstalled, dPromoted}
		if !slices.Equal(allowStore.spec.Components[key], wantAll) {
			t.Fatalf("allowlist after capture+promote = %v, want %v", allowStore.spec.Components[key], wantAll)
		}

		allowStore.spec.Components = nil
		if _, err := v.PollOnce(context.Background()); err != nil {
			t.Fatalf("PollOnce 2 after emptied components: %v", err)
		}
		if !slices.Equal(allowStore.spec.Components[key], wantAll) {
			t.Fatalf("allowlist after emptied components = %v, want %v", allowStore.spec.Components[key], wantAll)
		}

		allowStore.spec.Components = nil
		desired, err := v.computeDesiredAllowList(context.Background(), ImageAllowListSpec{BaselineVersion: "1.1.0"}, nil, nil)
		if err != nil {
			t.Fatalf("computeDesiredAllowList: %v", err)
		}
		wantFloor := []string{dPrev, dInstalled}
		if !slices.Equal(desired.Components[key], wantFloor) {
			t.Fatalf("allowlist floor = %v, want %v", desired.Components[key], wantFloor)
		}
	})

	t.Run("unmet requirements block promotion even when gate decision is satisfied", func(t *testing.T) {
		t.Parallel()
		feed := newTestFeedRepo(t, now)
		feed.publish(blockedManifest, true, feed.targetKeys[:2])

		allowStore := newMemAllowListStore(ImageAllowListSpec{})
		v, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.1.0",
			InstalledManifest:  &installedManifest,
			InstallConfig:      &memInstallConfigReader{cfg: sampleInstallConfig(), facts: installconfig.Facts{CRDRevision: 2}},
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: nsMap},
			PolicyGate:         &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}},
			AllowList:          allowStore,
			Pods:               &memPodReader{},
			Now:                func() time.Time { return now },
		}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		rel, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if rel.Status.Phase != PhaseBlocked || rel.Status.Gate == nil || rel.Status.Gate.Promoted {
			t.Fatalf("blocked release = %+v", rel.Status)
		}
		if !slices.Contains(rel.Status.Gate.WaitingFor, WaitReasonRequirements) {
			t.Errorf("gate waitingFor = %v, want %q", rel.Status.Gate.WaitingFor, WaitReasonRequirements)
		}
		key := AllowListKey("tenant-compute", "trino-coordinator")
		if slices.Contains(allowStore.spec.Components[key], dBlocked) {
			t.Errorf("blocked release digest %s must not be promoted: %v", dBlocked, allowStore.spec.Components[key])
		}
		if !slices.Equal(allowStore.spec.Components[key], []string{dInstalled}) {
			t.Errorf("allowlist[%s] = %v, want [%s]", key, allowStore.spec.Components[key], dInstalled)
		}
	})

	t.Run("bad previous manifest propagates namespace error on both baseline and steady paths", func(t *testing.T) {
		t.Parallel()
		badPrev := release.Manifest{
			Components: []release.Component{{Name: "rogue", Namespace: "kube-system"}},
		}
		v, err := NewVerifier(Config{
			RunningVersion:     "1.1.0",
			PreviousManifest:   &badPrev,
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: nsMap},
			AllowList:          newMemAllowListStore(ImageAllowListSpec{}),
			Pods:               &memPodReader{},
		}, nil, nil, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}
		if _, err := v.computeDesiredAllowList(context.Background(), ImageAllowListSpec{}, nil, nil); !errors.Is(err, ErrUnmappedNamespace) {
			t.Errorf("baseline bad previous err = %v, want ErrUnmappedNamespace", err)
		}
		if _, err := v.computeDesiredAllowList(context.Background(), ImageAllowListSpec{BaselineVersion: "1.1.0"}, nil, nil); !errors.Is(err, ErrUnmappedNamespace) {
			t.Errorf("steady bad previous err = %v, want ErrUnmappedNamespace", err)
		}
	})
}
