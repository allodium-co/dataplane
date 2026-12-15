package releaseverifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/k8sclient"
)

func newTestK8sClient(srv *httptest.Server) *k8sclient.Client {
	return k8sclient.NewWithBaseURL(srv.URL, "test-token", &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{},
	})
}

func TestK8sReleaseStore_Get(t *testing.T) {
	t.Parallel()

	t.Run("empty name returns error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, _, err := store.Get(context.Background(), ""); err == nil {
			t.Fatal("expected error for empty name, got nil")
		}
	})

	t.Run("found", func(t *testing.T) {
		t.Parallel()
		want := Release{
			APIVersion: APIVersion,
			Kind:       ReleaseKind,
			Metadata:   ObjectMeta{Name: "release-1.0.0", Namespace: "allodium-updater"},
			Spec:       ReleaseSpec{Channel: "stable", Version: "1.0.0", Sequence: 7, Digest: "sha256:abc"},
			Status:     ReleaseStatus{Phase: PhaseAvailable, Verified: true},
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("method = %s, want GET", r.Method)
			}
			if r.URL.Path != "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/release-1.0.0" {
				t.Errorf("path = %s", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(want)
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		got, found, err := store.Get(context.Background(), "release-1.0.0")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if !found {
			t.Fatal("found = false, want true")
		}
		if got.Spec != want.Spec || got.Status.Phase != want.Status.Phase {
			t.Errorf("got = %+v, want %+v", got, want)
		}
	})

	t.Run("not found", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		_, found, err := store.Get(context.Background(), "release-missing")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if found {
			t.Fatal("found = true, want false")
		}
	})

	t.Run("http 500", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, _, err := store.Get(context.Background(), "release-err"); err == nil {
			t.Fatal("expected error on 500, got nil")
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{invalid"))
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, _, err := store.Get(context.Background(), "release-bad"); err == nil {
			t.Fatal("expected decode error, got nil")
		}
	})

	t.Run("transport error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, _, err := store.Get(context.Background(), "release-1.0.0"); err == nil {
			t.Fatal("expected transport error, got nil")
		}
	})
}

func TestK8sReleaseStore_List(t *testing.T) {
	t.Parallel()

	t.Run("sorted by name", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases" {
				t.Errorf("path = %s", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(ReleaseList{
				Items: []Release{
					{Metadata: ObjectMeta{Name: "release-2.0.0"}},
					{Metadata: ObjectMeta{Name: "feed-stable"}},
					{Metadata: ObjectMeta{Name: "release-1.0.0"}},
				},
			})
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		items, err := store.List(context.Background())
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		gotNames := []string{items[0].Metadata.Name, items[1].Metadata.Name, items[2].Metadata.Name}
		wantNames := []string{"feed-stable", "release-1.0.0", "release-2.0.0"}
		if !slices.Equal(gotNames, wantNames) {
			t.Errorf("names = %v, want %v", gotNames, wantNames)
		}
	})

	t.Run("http 500", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.List(context.Background()); err == nil {
			t.Fatal("expected error on 500, got nil")
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{bad"))
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.List(context.Background()); err == nil {
			t.Fatal("expected decode error, got nil")
		}
	})

	t.Run("transport error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.List(context.Background()); err == nil {
			t.Fatal("expected transport error, got nil")
		}
	})
}

func TestK8sReleaseStore_UpsertCreate(t *testing.T) {
	t.Parallel()

	t.Run("creates release then patches status", func(t *testing.T) {
		t.Parallel()
		var calls []string
		var postBody map[string]any
		var statusPatch releaseStatusPatch

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls = append(calls, r.Method+" "+r.URL.Path)
			switch {
			case r.Method == http.MethodGet:
				w.WriteHeader(http.StatusNotFound)
			case r.Method == http.MethodPost:
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &postBody)
				w.WriteHeader(http.StatusCreated)
			case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/status"):
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &statusPatch)
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		in := Release{
			Metadata: ObjectMeta{Name: "release-1.0.0"},
			Spec:     ReleaseSpec{Channel: "stable", Version: "1.0.0", Sequence: 1, Digest: "sha256:111"},
			Status: ReleaseStatus{
				Phase:           PhaseAvailable,
				Verified:        true,
				FirstVerifiedAt: "2026-12-13T10:00:00Z",
				LastCheckedAt:   "2026-12-13T10:00:00Z",
			},
		}
		saved, err := store.Upsert(context.Background(), in)
		if err != nil {
			t.Fatalf("Upsert: %v", err)
		}
		wantCalls := []string{
			"GET /apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/release-1.0.0",
			"POST /apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases",
			"PATCH /apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/release-1.0.0/status",
		}
		if !slices.Equal(calls, wantCalls) {
			t.Errorf("calls = %v, want %v", calls, wantCalls)
		}
		if _, hasStatus := postBody["status"]; hasStatus {
			t.Error("POST payload should omit status subresource")
		}
		if saved.APIVersion != APIVersion || saved.Kind != ReleaseKind || saved.Metadata.Namespace != "allodium-updater" {
			t.Errorf("saved metadata/GVK = %+v", saved)
		}
		if statusPatch.Status.Phase != PhaseAvailable || statusPatch.Status.FirstVerifiedAt != "2026-12-13T10:00:00Z" {
			t.Errorf("statusPatch = %+v", statusPatch)
		}
	})

	t.Run("empty name fails", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.Upsert(context.Background(), Release{}); err == nil {
			t.Fatal("expected error for empty metadata.name, got nil")
		}
	})

	t.Run("get error fails upsert", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.Upsert(context.Background(), Release{Metadata: ObjectMeta{Name: "release-1"}}); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("post non-2xx fails", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusConflict)
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.Upsert(context.Background(), Release{Metadata: ObjectMeta{Name: "release-1"}}); err == nil {
			t.Fatal("expected error on 409, got nil")
		}
	})

	t.Run("post transport error fails", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
			}
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.Upsert(context.Background(), Release{Metadata: ObjectMeta{Name: "release-1"}}); err == nil {
			t.Fatal("expected transport error on POST, got nil")
		}
	})

	t.Run("create status patch error fails", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				w.WriteHeader(http.StatusNotFound)
			case http.MethodPost:
				w.WriteHeader(http.StatusCreated)
			case http.MethodPatch:
				w.WriteHeader(http.StatusInternalServerError)
			}
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.Upsert(context.Background(), Release{Metadata: ObjectMeta{Name: "release-1"}}); err == nil {
			t.Fatal("expected error on status PATCH, got nil")
		}
	})
}

func TestK8sReleaseStore_UpsertUpdate(t *testing.T) {
	t.Parallel()

	t.Run("preserves FirstVerifiedAt on same digest and replaces status with PUT", func(t *testing.T) {
		t.Parallel()
		existing := Release{
			APIVersion: APIVersion,
			Kind:       ReleaseKind,
			Metadata:   ObjectMeta{Name: "release-1.0.0", Namespace: "allodium-updater", ResourceVersion: "42"},
			Spec:       ReleaseSpec{Channel: "stable", Version: "1.0.0", Sequence: 1, Digest: "sha256:aaa"},
			Status: ReleaseStatus{
				Phase:           PhaseAvailable,
				Verified:        true,
				Digest:          "sha256:aaa",
				FirstVerifiedAt: "2026-12-01T00:00:00Z",
				Hold:            &HoldInfo{Digest: "sha256:aaa", Reason: "old"},
			},
		}
		var calls []string
		var replaced Release
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls = append(calls, r.Method+" "+r.URL.Path)
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(existing)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &replaced)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		desired := existing
		desired.Status.FirstVerifiedAt = "2026-12-13T10:00:00Z"
		desired.Status.LastCheckedAt = "2026-12-13T10:00:00Z"
		desired.Status.Hold = nil

		saved, err := store.Upsert(context.Background(), desired)
		if err != nil {
			t.Fatalf("Upsert: %v", err)
		}
		wantCalls := []string{
			"GET /apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/release-1.0.0",
			"PUT /apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/release-1.0.0/status",
		}
		if !slices.Equal(calls, wantCalls) {
			t.Fatalf("calls = %v, want %v", calls, wantCalls)
		}
		if saved.Status.FirstVerifiedAt != "2026-12-01T00:00:00Z" {
			t.Errorf("FirstVerifiedAt = %q, want earlier timestamp", saved.Status.FirstVerifiedAt)
		}
		if replaced.Metadata.ResourceVersion != "42" || replaced.Status.Hold != nil || replaced.Status.FirstVerifiedAt != "2026-12-01T00:00:00Z" {
			t.Errorf("replaced = %+v", replaced)
		}
	})

	t.Run("patches spec, refreshes resourceVersion, and replaces status on changed spec", func(t *testing.T) {
		t.Parallel()
		existing := Release{
			APIVersion: APIVersion,
			Kind:       ReleaseKind,
			Metadata:   ObjectMeta{Name: "feed-stable", Namespace: "allodium-updater", ResourceVersion: "10"},
			Spec:       ReleaseSpec{Channel: "stable", Version: "1.0.0", Sequence: 1, Digest: "sha256:aaa"},
			Status: ReleaseStatus{
				Phase:           PhaseAvailable,
				Verified:        true,
				Digest:          "sha256:aaa",
				FirstVerifiedAt: "2026-12-01T00:00:00Z",
			},
		}
		var calls []string
		var getCount int
		var replaced Release
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls = append(calls, r.Method+" "+r.URL.Path)
			switch r.Method {
			case http.MethodGet:
				getCount++
				cur := existing
				if getCount > 1 {
					cur.Metadata.ResourceVersion = "11"
				}
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(cur)
			case http.MethodPut:
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &replaced)
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		desired := Release{
			Metadata: ObjectMeta{Name: "feed-stable"},
			Spec:     ReleaseSpec{Channel: "stable", Version: "2.0.0", Sequence: 2, Digest: "sha256:bbb"},
			Status: ReleaseStatus{
				Phase:           PhaseAvailable,
				Verified:        true,
				Digest:          "sha256:bbb",
				FirstVerifiedAt: "2026-12-13T10:00:00Z",
			},
		}
		saved, err := store.Upsert(context.Background(), desired)
		if err != nil {
			t.Fatalf("Upsert: %v", err)
		}
		wantCalls := []string{
			"GET /apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/feed-stable",
			"PATCH /apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/feed-stable",
			"GET /apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/feed-stable",
			"PUT /apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releases/feed-stable/status",
		}
		if !slices.Equal(calls, wantCalls) {
			t.Errorf("calls = %v, want %v", calls, wantCalls)
		}
		if replaced.Metadata.ResourceVersion != "11" {
			t.Errorf("replaced ResourceVersion = %q, want 11", replaced.Metadata.ResourceVersion)
		}
		if saved.Status.FirstVerifiedAt != "2026-12-13T10:00:00Z" {
			t.Errorf("FirstVerifiedAt = %q, want new digest timestamp", saved.Status.FirstVerifiedAt)
		}
	})

	t.Run("spec patch failure or disappearance stops before status replace", func(t *testing.T) {
		t.Parallel()
		existing := Release{
			Metadata: ObjectMeta{Name: "feed-stable"},
			Spec:     ReleaseSpec{Channel: "stable", Version: "1.0.0"},
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(existing)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		desired := Release{
			Metadata: ObjectMeta{Name: "feed-stable"},
			Spec:     ReleaseSpec{Channel: "stable", Version: "2.0.0"},
		}
		if _, err := store.Upsert(context.Background(), desired); err == nil {
			t.Fatal("expected error on spec PATCH 403, got nil")
		}

		var gets int
		srvMissing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				gets++
				if gets == 1 {
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(existing)
					return
				}
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srvMissing.Close()
		storeMissing := NewK8sReleaseStore(newTestK8sClient(srvMissing), "allodium-updater")
		if _, err := storeMissing.Upsert(context.Background(), desired); err == nil {
			t.Fatal("expected error when release disappears after spec patch")
		}

		var getsErr int
		srvGetErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				getsErr++
				if getsErr == 1 {
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(existing)
					return
				}
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srvGetErr.Close()
		storeGetErr := NewK8sReleaseStore(newTestK8sClient(srvGetErr), "allodium-updater")
		if _, err := storeGetErr.Upsert(context.Background(), desired); err == nil {
			t.Fatal("expected error when refresh GET returns 500")
		}
	})

	t.Run("status replace failure returns error", func(t *testing.T) {
		t.Parallel()
		existing := Release{
			Metadata: ObjectMeta{Name: "feed-stable"},
			Spec:     ReleaseSpec{Channel: "stable"},
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(existing)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.Upsert(context.Background(), existing); err == nil {
			t.Fatal("expected error on status PUT 500, got nil")
		}

		srvDrop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(existing)
				return
			}
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
			}
		}))
		defer srvDrop.Close()
		storeDrop := NewK8sReleaseStore(newTestK8sClient(srvDrop), "allodium-updater")
		if _, err := storeDrop.Upsert(context.Background(), existing); err == nil {
			t.Fatal("expected transport error on status PUT, got nil")
		}
	})
}

func TestPreserveFirstVerifiedAt(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		existing ReleaseStatus
		desired  ReleaseStatus
		want     string
	}{
		{
			name:     "existing empty uses desired",
			existing: ReleaseStatus{Digest: "sha256:a"},
			desired:  ReleaseStatus{Digest: "sha256:a", FirstVerifiedAt: "2026-12-13T00:00:00Z"},
			want:     "2026-12-13T00:00:00Z",
		},
		{
			name:     "desired empty keeps existing",
			existing: ReleaseStatus{Digest: "sha256:a", FirstVerifiedAt: "2026-12-01T00:00:00Z"},
			desired:  ReleaseStatus{Digest: "sha256:b"},
			want:     "2026-12-01T00:00:00Z",
		},
		{
			name:     "same digest keeps existing",
			existing: ReleaseStatus{Digest: "sha256:a", FirstVerifiedAt: "2026-12-01T00:00:00Z"},
			desired:  ReleaseStatus{Digest: "sha256:a", FirstVerifiedAt: "2026-12-13T00:00:00Z"},
			want:     "2026-12-01T00:00:00Z",
		},
		{
			name:     "same digest under another pinned root uses desired",
			existing: ReleaseStatus{Digest: "sha256:a", PinnedRootFingerprint: "sha256:root-a", FirstVerifiedAt: "2026-12-01T00:00:00Z"},
			desired:  ReleaseStatus{Digest: "sha256:a", PinnedRootFingerprint: "sha256:root-b", FirstVerifiedAt: "2026-12-13T00:00:00Z"},
			want:     "2026-12-13T00:00:00Z",
		},
		{
			name:     "refusal under another pinned root drops existing",
			existing: ReleaseStatus{Digest: "sha256:a", PinnedRootFingerprint: "sha256:root-a", FirstVerifiedAt: "2026-12-01T00:00:00Z"},
			desired:  ReleaseStatus{Digest: "sha256:a", PinnedRootFingerprint: "sha256:root-b"},
			want:     "",
		},
		{
			name:     "same digest without a recorded pinned root keeps existing",
			existing: ReleaseStatus{Digest: "sha256:a", FirstVerifiedAt: "2026-12-01T00:00:00Z"},
			desired:  ReleaseStatus{Digest: "sha256:a", PinnedRootFingerprint: "sha256:root-b", FirstVerifiedAt: "2026-12-13T00:00:00Z"},
			want:     "2026-12-01T00:00:00Z",
		},
		{
			name:     "new digest uses desired",
			existing: ReleaseStatus{Digest: "sha256:a", FirstVerifiedAt: "2026-12-01T00:00:00Z"},
			desired:  ReleaseStatus{Digest: "sha256:b", FirstVerifiedAt: "2026-12-13T00:00:00Z"},
			want:     "2026-12-13T00:00:00Z",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := preserveFirstVerifiedAt(tc.existing, tc.desired); got != tc.want {
				t.Errorf("preserveFirstVerifiedAt = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestK8sReleaseStore_Delete(t *testing.T) {
	t.Parallel()

	t.Run("empty name errors", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if err := store.Delete(context.Background(), ""); err == nil {
			t.Fatal("expected error for empty name, got nil")
		}
	})

	t.Run("deletes and ignores 404", func(t *testing.T) {
		t.Parallel()
		statuses := []int{http.StatusOK, http.StatusNotFound}
		idx := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodDelete {
				t.Errorf("method = %s, want DELETE", r.Method)
			}
			w.WriteHeader(statuses[idx])
			idx++
		}))
		defer srv.Close()

		store := NewK8sReleaseStore(newTestK8sClient(srv), "allodium-updater")
		if err := store.Delete(context.Background(), "release-1.0.0"); err != nil {
			t.Fatalf("Delete 200: %v", err)
		}
		if err := store.Delete(context.Background(), "release-1.0.0"); err != nil {
			t.Fatalf("Delete 404: %v", err)
		}
	})
}

func TestK8sEventRecorder_Record(t *testing.T) {
	t.Parallel()

	fixedNow := func() time.Time {
		return time.Date(2026, 12, 13, 11, 30, 0, 0, time.UTC)
	}

	t.Run("posts event with expected metadata and involvedObject", func(t *testing.T) {
		t.Parallel()
		var got k8sEventObject
		var gotPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &got)
			w.WriteHeader(http.StatusCreated)
		}))
		defer srv.Close()

		rec := NewK8sEventRecorder(newTestK8sClient(srv), "allodium-updater", "verifier-pod-0", fixedNow)
		if err := rec.Record(context.Background(), "Warning", "ReleaseRefused", "release-1.0.0", "signature failed"); err != nil {
			t.Fatalf("Record: %v", err)
		}
		if gotPath != "/api/v1/namespaces/allodium-updater/events" {
			t.Errorf("path = %q", gotPath)
		}
		if got.APIVersion != "v1" || got.Kind != "Event" {
			t.Errorf("GVK = %s %s", got.APIVersion, got.Kind)
		}
		if got.InvolvedObject.APIVersion != APIVersion || got.InvolvedObject.Kind != ReleaseKind ||
			got.InvolvedObject.Name != "release-1.0.0" || got.InvolvedObject.Namespace != "allodium-updater" {
			t.Errorf("involvedObject = %+v", got.InvolvedObject)
		}
		if got.Source.Component != "allodium-release-verifier" || got.Source.Host != "verifier-pod-0" {
			t.Errorf("source = %+v", got.Source)
		}
		if got.Type != "Warning" || got.Reason != "ReleaseRefused" || got.Message != "signature failed" {
			t.Errorf("event = %+v", got)
		}
		if got.FirstTimestamp != "2026-12-13T11:30:00Z" || got.LastTimestamp != "2026-12-13T11:30:00Z" {
			t.Errorf("timestamps = %q / %q", got.FirstTimestamp, got.LastTimestamp)
		}
	})

	t.Run("truncates long message and defaults eventType and clock", func(t *testing.T) {
		t.Parallel()
		var got k8sEventObject
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &got)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		rec := NewK8sEventRecorder(newTestK8sClient(srv), "allodium-updater", "", nil)
		longMsg := strings.Repeat("x", maxEventMessageLen+200)
		if err := rec.Record(context.Background(), "", "ReleaseAvailable", "release-2.0.0", longMsg); err != nil {
			t.Fatalf("Record: %v", err)
		}
		if len(got.Message) != maxEventMessageLen {
			t.Errorf("message len = %d, want %d", len(got.Message), maxEventMessageLen)
		}
		if got.Type != "Normal" {
			t.Errorf("type = %q, want Normal", got.Type)
		}
	})

	t.Run("non-200/201 returns error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()

		rec := NewK8sEventRecorder(newTestK8sClient(srv), "allodium-updater", "pod", fixedNow)
		if err := rec.Record(context.Background(), "Warning", "ReleaseRefused", "release-1", "denied"); err == nil {
			t.Fatal("expected error on 403, got nil")
		}
	})

	t.Run("transport error returns error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		rec := NewK8sEventRecorder(newTestK8sClient(srv), "allodium-updater", "pod", fixedNow)
		if err := rec.Record(context.Background(), "Normal", "ReleaseAvailable", "release-1", "ok"); err == nil {
			t.Fatal("expected transport error, got nil")
		}
	})
}

func TestRBACRulesInvariants(t *testing.T) {
	t.Parallel()

	forbiddenVerbs := []string{"create", "update", "patch", "delete", "deletecollection", "*"}
	wantReadOnlyApprovalVerbs := []string{"get", "list", "watch"}

	updaterRules := UpdaterNamespaceRBACRules()
	if len(updaterRules) != 6 {
		t.Fatalf("UpdaterNamespaceRBACRules len = %d, want 6", len(updaterRules))
	}
	if !slices.Equal(updaterRules[0].APIGroups, []string{APIGroup}) ||
		!slices.Equal(updaterRules[0].Resources, []string{"releases", "releases/status"}) ||
		!slices.Equal(updaterRules[0].Verbs, []string{"get", "list", "watch", "create", "update", "patch", "delete"}) {
		t.Errorf("unexpected release RBAC rule: %+v", updaterRules[0])
	}
	if !slices.Equal(updaterRules[1].APIGroups, []string{APIGroup}) ||
		!slices.Equal(updaterRules[1].Resources, []string{ReleaseApprovalResource}) ||
		!slices.Equal(updaterRules[1].Verbs, wantReadOnlyApprovalVerbs) {
		t.Errorf("unexpected releaseapproval RBAC rule: %+v", updaterRules[1])
	}
	for _, verb := range updaterRules[1].Verbs {
		if slices.Contains(forbiddenVerbs, verb) {
			t.Errorf("updater releaseapproval rule contains forbidden verb %q", verb)
		}
	}
	if !slices.Equal(updaterRules[2].APIGroups, []string{""}) ||
		!slices.Equal(updaterRules[2].Resources, []string{"events"}) ||
		!slices.Equal(updaterRules[2].Verbs, []string{"create", "patch"}) {
		t.Errorf("unexpected events RBAC rule: %+v", updaterRules[2])
	}
	if !slices.Equal(updaterRules[3].APIGroups, []string{APIGroup}) ||
		!slices.Equal(updaterRules[3].Resources, []string{ImageAllowListResource}) ||
		!slices.Equal(updaterRules[3].ResourceNames, []string{AllowListObjectName}) ||
		!slices.Equal(updaterRules[3].Verbs, []string{"get", "update", "patch"}) {
		t.Errorf("unexpected allowlist RBAC rule: %+v", updaterRules[3])
	}
	if !slices.Equal(updaterRules[5].APIGroups, []string{""}) ||
		!slices.Equal(updaterRules[5].Resources, []string{"configmaps"}) ||
		!slices.Equal(updaterRules[5].ResourceNames, []string{"install-config"}) ||
		!slices.Equal(updaterRules[5].Verbs, []string{"get"}) {
		t.Errorf("unexpected install-config RBAC rule: %+v", updaterRules[5])
	}
	for _, verb := range updaterRules[5].Verbs {
		if slices.Contains(forbiddenVerbs, verb) {
			t.Errorf("updater install-config rule contains forbidden verb %q", verb)
		}
	}
	if !slices.Equal(updaterRules[4].APIGroups, []string{APIGroup}) ||
		!slices.Equal(updaterRules[4].Resources, []string{PlatformStateResource}) ||
		!slices.Equal(updaterRules[4].ResourceNames, []string{PlatformStateObjectName}) ||
		!slices.Equal(updaterRules[4].Verbs, []string{"get"}) {
		t.Errorf("unexpected platform state RBAC rule: %+v", updaterRules[4])
	}

	applierRules := ApplierUpdaterNamespaceRBACRules()
	if len(applierRules) != 1 {
		t.Fatalf("ApplierUpdaterNamespaceRBACRules len = %d, want 1", len(applierRules))
	}
	if !slices.Equal(applierRules[0].APIGroups, []string{APIGroup}) ||
		!slices.Equal(applierRules[0].Resources, []string{ReleaseApprovalResource}) ||
		!slices.Equal(applierRules[0].Verbs, wantReadOnlyApprovalVerbs) ||
		len(applierRules[0].ResourceNames) != 0 {
		t.Errorf("unexpected applier releaseapproval RBAC rule: %+v", applierRules[0])
	}
	for _, rule := range applierRules {
		for _, verb := range rule.Verbs {
			if slices.Contains(forbiddenVerbs, verb) {
				t.Errorf("applier rule %+v contains forbidden verb %q", rule, verb)
			}
		}
		for _, res := range rule.Resources {
			if res == "secrets" || res == "*" {
				t.Errorf("applier rule must never grant access to %q", res)
			}
		}
	}

	platformRules := PlatformReadOnlyRBACRules()
	if len(platformRules) != 5 {
		t.Fatalf("PlatformReadOnlyRBACRules len = %d, want 5", len(platformRules))
	}
	if !slices.Contains(platformRules[1].Resources, "pods") {
		t.Errorf("core platform rule %+v missing pods", platformRules[1])
	}
	for _, rule := range platformRules {
		if !slices.Equal(rule.Verbs, []string{"get", "list"}) {
			t.Errorf("platform rule %+v verbs = %v, want strictly [get list]", rule.Resources, rule.Verbs)
		}
		for _, verb := range rule.Verbs {
			if slices.Contains(forbiddenVerbs, verb) {
				t.Errorf("platform rule %+v contains forbidden verb %q", rule, verb)
			}
		}
		for _, res := range rule.Resources {
			if res == "secrets" || res == "*" {
				t.Errorf("platform rule must never grant access to %q", res)
			}
		}
	}
}
