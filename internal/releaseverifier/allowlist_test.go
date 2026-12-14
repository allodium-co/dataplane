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
)

func testDigest(ch string) string {
	return "sha256:" + strings.Repeat(ch, 64)
}

type memAllowListStore struct {
	mu        sync.Mutex
	found     bool
	data      map[string]string
	getErr    error
	updateErr error
	updates   int
}

func newMemAllowListStore(initial map[string]string) *memAllowListStore {
	cp := make(map[string]string, len(initial))
	maps.Copy(cp, initial)
	return &memAllowListStore{found: true, data: cp}
}

func (s *memAllowListStore) Get(context.Context) (map[string]string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return nil, false, s.getErr
	}
	if !s.found {
		return nil, false, nil
	}
	cp := make(map[string]string, len(s.data))
	maps.Copy(cp, s.data)
	return cp, true, nil
}

func (s *memAllowListStore) Update(_ context.Context, data map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.updateErr != nil {
		return s.updateErr
	}
	cp := make(map[string]string, len(data))
	maps.Copy(cp, data)
	s.data = cp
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
		{"security-auto", UpdatePolicySecurityAuto},
		{"auto", UpdatePolicyAuto},
	} {
		got, err := ParseUpdatePolicy(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseUpdatePolicy(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseUpdatePolicy("invalid"); err == nil {
		t.Error("expected error for invalid update policy")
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
	for _, policy := range []UpdatePolicy{UpdatePolicyManual, UpdatePolicyApprove, UpdatePolicySecurityAuto, UpdatePolicyAuto} {
		d := u1.Evaluate(context.Background(), policy, release.Manifest{}, release.Digest(testDigest("a")), now.Add(-48*time.Hour), now)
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
	manifest := release.Manifest{
		Components: []release.Component{
			{
				Name:      "agent",
				Namespace: "compute",
				Images: []release.Image{
					{Name: "img-b", Digest: release.Digest(d2)},
					{Name: "img-a", Digest: release.Digest(d1)},
					{Name: "img-dup", Digest: release.Digest(d1)},
					{Name: "img-bad", Digest: "not-a-digest"},
				},
			},
			{
				Name:      "",
				Namespace: "issuer",
				Images:    []release.Image{{Name: "img", Digest: release.Digest(d1)}},
			},
			{
				Name:      "skip-no-ns",
				Namespace: "",
				Images:    []release.Image{{Name: "img", Digest: release.Digest(d1)}},
			},
		},
	}

	MergeManifestDigests(nil, manifest, nil)

	allow := make(map[string][]string)
	MergeManifestDigests(allow, manifest, map[string]string{"compute": "tenant-compute"})
	if !slices.Equal(allow["tenant-compute__agent"], []string{d1, d2}) {
		t.Errorf("tenant-compute__agent = %v, want [%s %s]", allow["tenant-compute__agent"], d1, d2)
	}
	if !slices.Equal(allow["issuer__default"], []string{d1}) {
		t.Errorf("issuer__default = %v, want [%s]", allow["issuer__default"], d1)
	}
	if len(allow) != 2 {
		t.Errorf("allow map len = %d, want 2 (%v)", len(allow), allow)
	}
}

func TestK8sAllowListStore(t *testing.T) {
	t.Parallel()

	t.Run("get found, nil data, 404, 500, invalid json, transport error", func(t *testing.T) {
		t.Parallel()
		var status int
		var body string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/namespaces/allodium-updater/configmaps/image-digest-allowlist" {
				t.Errorf("unexpected path %q", r.URL.Path)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()

		store := NewK8sAllowListStore(newTestK8sClient(srv), "allodium-updater", "")

		status, body = http.StatusOK, `{"apiVersion":"v1","kind":"ConfigMap","data":{"k":"v"}}`
		got, found, err := store.Get(context.Background())
		if err != nil || !found || got["k"] != "v" {
			t.Fatalf("Get found = (%v, %v, %v)", got, found, err)
		}

		status, body = http.StatusOK, `{"apiVersion":"v1","kind":"ConfigMap"}`
		got, found, err = store.Get(context.Background())
		if err != nil || !found || got == nil || len(got) != 0 {
			t.Fatalf("Get nil data = (%v, %v, %v)", got, found, err)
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

	t.Run("update replaces data via GET then PUT", func(t *testing.T) {
		t.Parallel()
		stored := map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": AllowListConfigMapName, "namespace": "allodium-updater", "resourceVersion": "9"},
			"data":       map[string]any{"stale": "old"},
		}
		var putPayload map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(stored)
			case http.MethodPut:
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &putPayload)
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		store := NewK8sAllowListStore(newTestK8sClient(srv), "allodium-updater", AllowListConfigMapName)
		if err := store.Update(context.Background(), map[string]string{"fresh": "val"}); err != nil {
			t.Fatalf("Update: %v", err)
		}
		data, _ := putPayload["data"].(map[string]any)
		if data["fresh"] != "val" || data["stale"] != nil {
			t.Errorf("PUT data = %v, want only fresh=val", data)
		}

		if err := store.Update(context.Background(), nil); err != nil {
			t.Fatalf("Update nil: %v", err)
		}
		data, _ = putPayload["data"].(map[string]any)
		if len(data) != 0 {
			t.Errorf("PUT nil data = %v, want empty map", data)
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

		store := NewK8sAllowListStore(newTestK8sClient(srv), "allodium-updater", AllowListConfigMapName)

		getStatus, getBody = http.StatusNotFound, ""
		if err := store.Update(context.Background(), map[string]string{}); err == nil {
			t.Error("expected error when GET returns 404")
		}

		getStatus, getBody = http.StatusOK, "{bad"
		if err := store.Update(context.Background(), map[string]string{}); err == nil {
			t.Error("expected error when GET returns invalid JSON")
		}

		getStatus, getBody, putStatus = http.StatusOK, `{"apiVersion":"v1","kind":"ConfigMap"}`, http.StatusForbidden
		if err := store.Update(context.Background(), map[string]string{}); err == nil {
			t.Error("expected error when PUT returns 403")
		}

		dropPut = true
		if err := store.Update(context.Background(), map[string]string{}); err == nil {
			t.Error("expected transport error on PUT")
		}

		srv.Close()
		if err := store.Update(context.Background(), map[string]string{}); err == nil {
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

	allowStore := newMemAllowListStore(nil)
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
	if allowStore.data[allowListBaselineVersionKey] != "1.0.0" || allowStore.data["issuer__valkey"] != dValkey || allowStore.data["issuer__allodium-issuer"] != dIssuer {
		t.Fatalf("baseline allowlist = %v", allowStore.data)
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
	if strings.Contains(allowStore.data["issuer__valkey"], dRogue) {
		t.Fatalf("rogue digest must never be absorbed into allowlist: %v", allowStore.data)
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
	if rel4.Status.Drift.Drifted || allowStore.data[allowListExtraKey] != dExtra {
		t.Fatalf("extra digest not honored: drift=%+v data=%v", rel4.Status.Drift, allowStore.data)
	}

	v.cfg.ExtraAllowedDigests = nil
	rel5, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 5: %v", err)
	}
	if !rel5.Status.Drift.Drifted || rel5.Status.Drift.DriftedCount != 1 {
		t.Fatalf("removing extra digest should flag drift: %+v", rel5.Status.Drift)
	}
	if _, exists := allowStore.data[allowListExtraKey]; exists {
		t.Errorf("extra key should be removed when ExtraAllowedDigests is empty: %v", allowStore.data)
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
	if rel6.Status.Drift.Drifted || allowStore.data[allowListBaselineVersionKey] != "1.1.0" || allowStore.data["issuer__valkey"] != dNext {
		t.Fatalf("version change should refresh baseline: drift=%+v data=%v", rel6.Status.Drift, allowStore.data)
	}
	if _, hasOldIssuer := allowStore.data["issuer__allodium-issuer"]; hasOldIssuer {
		t.Errorf("old baseline entry should be replaced on RunningVersion change: %v", allowStore.data)
	}
}

func TestAllowListPolicyGateU1VsSatisfiedAndEdgeCases(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	dBase := testDigest("a")
	dNew := testDigest("1")

	feed := newTestFeedRepo(t, now)
	manifest := sampleManifest("2.0.0", 2, nil)
	feed.publish(manifest, true, feed.targetKeys[:2])

	t.Run("U1PolicyGate never promotes verified feed digests", func(t *testing.T) {
		t.Parallel()
		allowStore := newMemAllowListStore(nil)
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
			Render:             RenderOptions{NamespaceMap: map[string]string{"allodium-platform": "tenant-platform"}},
			AllowList:          allowStore,
			Pods:               podReader,
			Now:                func() time.Time { return now },
		}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := v.PollOnce(context.Background())
		if err != nil || rel.Status.Phase != PhaseAvailable {
			t.Fatalf("PollOnce = %+v, %v", rel, err)
		}
		if allowStore.data["tenant-platform__agent"] != dBase {
			t.Errorf("allowlist = %v, want only baseline %s (no verified feed digest %s)", allowStore.data, dBase, dNew)
		}
	})

	t.Run("satisfied mock PolicyGate promotes manifest digests", func(t *testing.T) {
		t.Parallel()
		allowStore := newMemAllowListStore(nil)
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
			Render:             RenderOptions{NamespaceMap: map[string]string{"allodium-platform": "tenant-platform"}},
			PolicyGate:         gate,
			AllowList:          allowStore,
			Pods:               podReader,
			Now:                func() time.Time { return now },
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
		want := dNew + "\n" + dBase
		if allowStore.data["tenant-platform__agent"] != want {
			t.Errorf("promoted allowlist = %q, want %q", allowStore.data["tenant-platform__agent"], want)
		}
	})

	t.Run("unresolved pod defers baseline version stamp and empty cluster stamps immediately", func(t *testing.T) {
		t.Parallel()
		allowStore := newMemAllowListStore(map[string]string{allowListBaselineVersionKey: "0.9.0"})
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
			Render:             RenderOptions{NamespaceMap: map[string]string{"allodium-platform": "compute"}},
			AllowList:          allowStore,
			Pods:               podReader,
			Now:                func() time.Time { return now },
		}, nil, nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		rel1, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if allowStore.data[allowListBaselineVersionKey] != "0.9.0" {
			t.Errorf("expected previous baseline version preserved while unresolved, got %q", allowStore.data[allowListBaselineVersionKey])
		}
		if !rel1.Status.Drift.Drifted {
			t.Error("unresolved pod should be reported as drift until digest resolves")
		}

		podReader.pods["compute"][0].Containers[0].ImageID = "docker.io/agent@" + dBase
		rel2, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if allowStore.data[allowListBaselineVersionKey] != "1.0.0" || rel2.Status.Drift.Drifted {
			t.Fatalf("once resolved, baseline should lock and clear drift: data=%v drift=%+v", allowStore.data, rel2.Status.Drift)
		}

		emptyStore := newMemAllowListStore(nil)
		vEmpty, err := NewVerifier(Config{
			PlatformNamespaces: []string{"empty-ns"},
			AllowList:          emptyStore,
			Pods:               &memPodReader{},
			Now:                func() time.Time { return now },
		}, nil, nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		relEmpty, err := vEmpty.PollOnce(context.Background())
		if err != nil || relEmpty.Status.Drift.Drifted || emptyStore.data[allowListBaselineVersionKey] != "running" {
			t.Fatalf("empty cluster = (%+v, %v, %v)", relEmpty.Status, err, emptyStore.data)
		}
	})

	t.Run("error propagation from pod reader, allowlist store, and release store", func(t *testing.T) {
		t.Parallel()
		vPodErr, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			AllowList:          newMemAllowListStore(nil),
			Pods:               &memPodReader{err: errors.New("pods fail")},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vPodErr.PollOnce(context.Background()); err == nil {
			t.Error("expected pod list error")
		}

		vGetErr, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			AllowList:          &memAllowListStore{getErr: errors.New("cm get fail")},
			Pods:               &memPodReader{},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vGetErr.PollOnce(context.Background()); err == nil {
			t.Error("expected allowlist get error")
		}

		vMissing, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			AllowList:          &memAllowListStore{found: false},
			Pods:               &memPodReader{},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vMissing.PollOnce(context.Background()); err == nil {
			t.Error("expected allowlist not found error")
		}

		vUpdErr, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			AllowList:          &memAllowListStore{found: true, data: map[string]string{}, updateErr: errors.New("cm put fail")},
			Pods:               &memPodReader{},
		}, nil, nil, nil, nil, nil, nil)
		if _, err := vUpdErr.PollOnce(context.Background()); err == nil {
			t.Error("expected allowlist update error")
		}

		errRelStore := newMemReleaseStore()
		errRelStore.upsertErr = errors.New("save current fail")
		vSaveErr, _ := NewVerifier(Config{
			PlatformNamespaces: []string{"ns"},
			AllowList:          newMemAllowListStore(nil),
			Pods:               &memPodReader{},
		}, nil, nil, errRelStore, nil, nil, nil)
		if _, err := vSaveErr.PollOnce(context.Background()); err == nil {
			t.Error("expected release store save error")
		}

		promoteErrStore := newMemAllowListStore(nil)
		vPromoteErr, _ := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.0.0",
			PlatformNamespaces: []string{"tenant-platform"},
			Render:             RenderOptions{NamespaceMap: map[string]string{"allodium-platform": "tenant-platform"}},
			PolicyGate:         &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}},
			AllowList:          promoteErrStore,
			Pods:               &memPodReader{},
			Now:                func() time.Time { return now },
		}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if _, err := vPromoteErr.PollOnce(context.Background()); err != nil {
			t.Fatalf("seed poll: %v", err)
		}
		promoteErrStore.updateErr = errors.New("promote fail")
		vPromoteErr.cfg.RunningVersion = "1.0.0"
		promoteErrStore.data = map[string]string{
			allowListBaselineVersionKey: "1.0.0",
			allowListExtraHashKey:       string(release.DigestBytes(nil)),
		}
		if _, err := vPromoteErr.PollOnce(context.Background()); err == nil {
			t.Error("expected promote allowlist update error")
		}
	})
}
