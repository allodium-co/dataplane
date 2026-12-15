package releaseverifier

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

type stubReleaseStore struct {
	items  map[string]Release
	getErr error
}

func (s *stubReleaseStore) Get(_ context.Context, name string) (Release, bool, error) {
	if s.getErr != nil {
		return Release{}, false, s.getErr
	}
	rel, ok := s.items[name]
	return rel, ok, nil
}

func (s *stubReleaseStore) List(_ context.Context) ([]Release, error) {
	return nil, nil
}

func (s *stubReleaseStore) Upsert(_ context.Context, rel Release) (Release, error) {
	return rel, nil
}

func (s *stubReleaseStore) Delete(_ context.Context, _ string) error {
	return nil
}

type stubApprovalStore struct {
	items     map[string]ReleaseApproval
	getErr    error
	createErr error
}

func (s *stubApprovalStore) Get(_ context.Context, name string) (ReleaseApproval, bool, error) {
	if s.getErr != nil {
		return ReleaseApproval{}, false, s.getErr
	}
	a, ok := s.items[name]
	return a, ok, nil
}

func (s *stubApprovalStore) List(_ context.Context) ([]ReleaseApproval, error) {
	out := make([]ReleaseApproval, 0, len(s.items))
	for _, a := range s.items {
		out = append(out, a)
	}
	return out, nil
}

func (s *stubApprovalStore) Create(_ context.Context, approval ReleaseApproval) (ReleaseApproval, error) {
	if s.createErr != nil {
		return ReleaseApproval{}, s.createErr
	}
	if s.items == nil {
		s.items = make(map[string]ReleaseApproval)
	}
	if _, exists := s.items[approval.Metadata.Name]; exists {
		return ReleaseApproval{}, ErrApprovalAlreadyExists
	}
	approval.APIVersion = APIVersion
	approval.Kind = ReleaseApprovalKind
	approval.Metadata.Namespace = "allodium-updater"
	s.items[approval.Metadata.Name] = approval
	return approval, nil
}

func TestK8sReleaseApprovalStore_Get(t *testing.T) {
	t.Parallel()

	t.Run("empty name returns error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		if _, _, err := store.Get(context.Background(), ""); err == nil {
			t.Fatal("expected error for empty name, got nil")
		}
	})

	t.Run("found", func(t *testing.T) {
		t.Parallel()
		want := ReleaseApproval{
			APIVersion: APIVersion,
			Kind:       ReleaseApprovalKind,
			Metadata:   ObjectMeta{Name: "approval-1.2.0", Namespace: "allodium-updater"},
			Spec: ReleaseApprovalSpec{
				Version:  "1.2.0",
				Digest:   testDigest("a"),
				SkipSoak: true,
				Reason:   "urgent security fix",
			},
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("method = %s, want GET", r.Method)
			}
			if r.URL.Path != "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releaseapprovals/approval-1.2.0" {
				t.Errorf("path = %s", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(want)
		}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		got, found, err := store.Get(context.Background(), "approval-1.2.0")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if !found || got.Spec != want.Spec {
			t.Errorf("got = (%+v, %v), want (%+v, true)", got, found, want)
		}
	})

	t.Run("not found", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		_, found, err := store.Get(context.Background(), "approval-missing")
		if err != nil || found {
			t.Fatalf("Get = (%v, %v), want (false, nil)", found, err)
		}
	})

	t.Run("http 500", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		if _, _, err := store.Get(context.Background(), "approval-err"); err == nil {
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

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		if _, _, err := store.Get(context.Background(), "approval-bad"); err == nil {
			t.Fatal("expected decode error, got nil")
		}
	})

	t.Run("transport error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		if _, _, err := store.Get(context.Background(), "approval-1.0.0"); err == nil {
			t.Fatal("expected transport error, got nil")
		}
	})
}

func TestK8sReleaseApprovalStore_List(t *testing.T) {
	t.Parallel()

	t.Run("sorted by name", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releaseapprovals" {
				t.Errorf("path = %s", r.URL.Path)
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(ReleaseApprovalList{
				Items: []ReleaseApproval{
					{Metadata: ObjectMeta{Name: "approval-2.0.0"}},
					{Metadata: ObjectMeta{Name: "approval-1.0.0"}},
					{Metadata: ObjectMeta{Name: "approval-1.0.0-skip-soak"}},
				},
			})
		}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		items, err := store.List(context.Background())
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		got := []string{items[0].Metadata.Name, items[1].Metadata.Name, items[2].Metadata.Name}
		want := []string{"approval-1.0.0", "approval-1.0.0-skip-soak", "approval-2.0.0"}
		if !slices.Equal(got, want) {
			t.Errorf("names = %v, want %v", got, want)
		}
	})

	t.Run("http 500", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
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

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.List(context.Background()); err == nil {
			t.Fatal("expected decode error, got nil")
		}
	})

	t.Run("transport error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.List(context.Background()); err == nil {
			t.Fatal("expected transport error, got nil")
		}
	})
}

func TestK8sReleaseApprovalStore_Create(t *testing.T) {
	t.Parallel()

	t.Run("creates approval with GVK and namespace", func(t *testing.T) {
		t.Parallel()
		var gotBody ReleaseApproval
		var gotPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("method = %s, want POST", r.Method)
			}
			gotPath = r.URL.Path
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &gotBody)
			w.WriteHeader(http.StatusCreated)
		}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		created, err := store.Create(context.Background(), ReleaseApproval{
			Metadata: ObjectMeta{Name: "approval-1.2.0"},
			Spec:     ReleaseApprovalSpec{Version: "1.2.0", Digest: testDigest("a"), Reason: "ok"},
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if gotPath != "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/releaseapprovals" {
			t.Errorf("path = %q", gotPath)
		}
		if created.APIVersion != APIVersion || created.Kind != ReleaseApprovalKind || created.Metadata.Namespace != "allodium-updater" {
			t.Errorf("created GVK/metadata = %+v", created)
		}
		if gotBody.APIVersion != APIVersion || gotBody.Kind != ReleaseApprovalKind || gotBody.Spec.Digest != testDigest("a") {
			t.Errorf("posted body = %+v", gotBody)
		}
	})

	t.Run("empty name errors", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.Create(context.Background(), ReleaseApproval{}); err == nil {
			t.Fatal("expected error for empty metadata.name, got nil")
		}
	})

	t.Run("http 409 returns ErrApprovalAlreadyExists", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
		}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		_, err := store.Create(context.Background(), ReleaseApproval{Metadata: ObjectMeta{Name: "approval-1.2.0"}})
		if !errors.Is(err, ErrApprovalAlreadyExists) {
			t.Fatalf("Create 409 err = %v, want ErrApprovalAlreadyExists", err)
		}
	})

	t.Run("http 422 returns error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnprocessableEntity)
		}))
		defer srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		_, err := store.Create(context.Background(), ReleaseApproval{Metadata: ObjectMeta{Name: "approval-1.2.0"}})
		if err == nil || errors.Is(err, ErrApprovalAlreadyExists) || !strings.Contains(err.Error(), "422") {
			t.Fatalf("Create 422 err = %v", err)
		}
	})

	t.Run("transport error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()

		store := NewK8sReleaseApprovalStore(newTestK8sClient(srv), "allodium-updater")
		if _, err := store.Create(context.Background(), ReleaseApproval{Metadata: ObjectMeta{Name: "approval-1.2.0"}}); err == nil {
			t.Fatal("expected transport error, got nil")
		}
	})
}

func TestFindMatchingApproval(t *testing.T) {
	t.Parallel()

	digestA := release.Digest(testDigest("a"))
	digestB := release.Digest(testDigest("b"))

	approvals := []ReleaseApproval{
		{Metadata: ObjectMeta{Name: "approval-b"}, Spec: ReleaseApprovalSpec{Version: "1.2.0", Digest: string(digestA)}},
		{Metadata: ObjectMeta{Name: "approval-a"}, Spec: ReleaseApprovalSpec{Version: "1.2.0", Digest: string(digestA)}},
		{Metadata: ObjectMeta{Name: "approval-other"}, Spec: ReleaseApprovalSpec{Version: "1.1.0", Digest: string(digestB), SkipSoak: true}},
	}

	if _, ok := FindMatchingApproval(approvals, ""); ok {
		t.Error("expected empty digest to return false")
	}
	if _, ok := FindMatchingApproval(approvals, release.Digest(testDigest("c"))); ok {
		t.Error("expected unmatched digest to return false")
	}

	got, ok := FindMatchingApproval(approvals, digestA)
	if !ok || got.Metadata.Name != "approval-a" {
		t.Errorf("tie-break without skipSoak = (%q, %v), want approval-a", got.Metadata.Name, ok)
	}

	withSkip := append(slices.Clone(approvals),
		ReleaseApproval{Metadata: ObjectMeta{Name: "approval-z-skip"}, Spec: ReleaseApprovalSpec{Version: "1.2.0", Digest: string(digestA), SkipSoak: true}},
		ReleaseApproval{Metadata: ObjectMeta{Name: "approval-m-skip"}, Spec: ReleaseApprovalSpec{Version: "1.2.0", Digest: string(digestA), SkipSoak: true}},
	)
	got, ok = FindMatchingApproval(withSkip, digestA)
	if !ok || !got.Spec.SkipSoak || got.Metadata.Name != "approval-m-skip" {
		t.Errorf("skipSoak preference + tie-break = (%+v, %v), want approval-m-skip", got, ok)
	}
}

func TestApproveRelease(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	firstVerified := fixedNow.Add(-2 * time.Hour).Format(time.RFC3339)
	digestA := testDigest("a")

	t.Run("approves verified release and computes soak remaining", func(t *testing.T) {
		t.Parallel()
		releases := &stubReleaseStore{items: map[string]Release{
			"release-1.2.0": {
				Metadata: ObjectMeta{Name: "release-1.2.0"},
				Status: ReleaseStatus{
					Phase:                 PhaseAvailable,
					Verified:              true,
					Version:               "1.2.0",
					Digest:                digestA,
					PinnedRootFingerprint: testDigest("e"),
					FirstVerifiedAt:       firstVerified,
				},
			},
		}}
		approvals := &stubApprovalStore{}

		res, err := ApproveRelease(context.Background(), releases, approvals, ApproveOptions{
			Version: "1.2.0",
			Reason:  "  approved for prod  ",
			Now:     func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("ApproveRelease: %v", err)
		}
		if res.Approval.Metadata.Name != "approval-1.2.0" {
			t.Errorf("name = %q, want approval-1.2.0", res.Approval.Metadata.Name)
		}
		if res.Approval.Spec.Version != "1.2.0" || res.Approval.Spec.Digest != digestA || res.Approval.Spec.SkipSoak || res.Approval.Spec.Reason != "approved for prod" {
			t.Errorf("spec = %+v", res.Approval.Spec)
		}
		if !res.SoakKnown || res.SoakRemaining != 70*time.Hour {
			t.Errorf("soak = (%v, %v), want (70h, true)", res.SoakRemaining, res.SoakKnown)
		}
		if res.FirstVerifiedAt != firstVerified || res.SoakEndsAt != fixedNow.Add(70*time.Hour).Format(time.RFC3339) {
			t.Errorf("timestamps = first:%q ends:%q", res.FirstVerifiedAt, res.SoakEndsAt)
		}
		if res.Held || res.HoldReason != "" {
			t.Errorf("unexpected hold info: held=%v reason=%q", res.Held, res.HoldReason)
		}
	})

	t.Run("explicit zero soak overrides default 72h", func(t *testing.T) {
		t.Parallel()
		releases := &stubReleaseStore{items: map[string]Release{
			"release-1.2.0": {
				Metadata: ObjectMeta{Name: "release-1.2.0"},
				Status: ReleaseStatus{
					Phase:                 PhaseAvailable,
					Verified:              true,
					Version:               "1.2.0",
					Digest:                digestA,
					PinnedRootFingerprint: testDigest("e"),
					FirstVerifiedAt:       firstVerified,
				},
			},
		}}
		approvals := &stubApprovalStore{}

		res, err := ApproveRelease(context.Background(), releases, approvals, ApproveOptions{
			Version: "1.2.0",
			Soak:    0,
			SoakSet: true,
			Now:     func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("ApproveRelease with explicit 0s soak: %v", err)
		}
		if !res.SoakKnown || res.SoakRemaining != 0 || res.SoakEndsAt != firstVerified {
			t.Errorf("soak = (%v, %v, %q), want (0s, true, %q)", res.SoakRemaining, res.SoakKnown, res.SoakEndsAt, firstVerified)
		}
	})

	t.Run("skip-soak creates companion approval when standard approval exists for same digest", func(t *testing.T) {
		t.Parallel()
		releases := &stubReleaseStore{items: map[string]Release{
			"release-1.2.0": {
				Metadata: ObjectMeta{Name: "release-1.2.0"},
				Status: ReleaseStatus{
					Phase:                 PhaseAvailable,
					Verified:              true,
					Version:               "1.2.0",
					Digest:                digestA,
					PinnedRootFingerprint: testDigest("e"),
					FirstVerifiedAt:       firstVerified,
					Hold:                  &HoldInfo{Digest: digestA, Reason: "known regression"},
				},
			},
		}}
		approvals := &stubApprovalStore{items: map[string]ReleaseApproval{
			"approval-1.2.0": {
				Metadata: ObjectMeta{Name: "approval-1.2.0"},
				Spec:     ReleaseApprovalSpec{Version: "1.2.0", Digest: digestA, SkipSoak: false, PinnedRootFingerprint: testDigest("e")},
			},
		}}

		res, err := ApproveRelease(context.Background(), releases, approvals, ApproveOptions{
			Version:  "1.2.0",
			SkipSoak: true,
			Soak:     24 * time.Hour,
			Now:      func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("ApproveRelease --skip-soak: %v", err)
		}
		if res.Approval.Metadata.Name != "approval-1.2.0-skip-soak" || !res.Approval.Spec.SkipSoak {
			t.Errorf("approval = %+v", res.Approval)
		}
		if res.SoakRemaining != 22*time.Hour || !res.Held || res.HoldReason != "known regression" {
			t.Errorf("result = %+v", res)
		}
	})

	t.Run("skip-soak uses base name when no prior approval exists", func(t *testing.T) {
		t.Parallel()
		releases := &stubReleaseStore{items: map[string]Release{
			"release-1.2.0": {
				Metadata: ObjectMeta{Name: "release-1.2.0"},
				Status: ReleaseStatus{
					Phase:                 PhaseAvailable,
					Verified:              true,
					Version:               "1.2.0",
					Digest:                digestA,
					PinnedRootFingerprint: testDigest("e"),
					FirstVerifiedAt:       fixedNow.Add(-100 * time.Hour).Format(time.RFC3339),
				},
			},
		}}
		approvals := &stubApprovalStore{}

		res, err := ApproveRelease(context.Background(), releases, approvals, ApproveOptions{
			Version:  "1.2.0",
			SkipSoak: true,
		})
		if err != nil {
			t.Fatalf("ApproveRelease: %v", err)
		}
		if res.Approval.Metadata.Name != "approval-1.2.0" || !res.Approval.Spec.SkipSoak {
			t.Errorf("approval = %+v", res.Approval)
		}
		if !res.SoakKnown || res.SoakRemaining != 0 {
			t.Errorf("elapsed soak = (%v, %v), want (0s, true)", res.SoakRemaining, res.SoakKnown)
		}
	})

	t.Run("missing or invalid FirstVerifiedAt reports SoakKnown false", func(t *testing.T) {
		t.Parallel()
		for _, ts := range []string{"", "not-a-timestamp"} {
			releases := &stubReleaseStore{items: map[string]Release{
				"release-1.2.0": {
					Metadata: ObjectMeta{Name: "release-1.2.0"},
					Status: ReleaseStatus{
						Phase:                 PhaseAvailable,
						Verified:              true,
						Version:               "1.2.0",
						Digest:                digestA,
						PinnedRootFingerprint: testDigest("e"),
						FirstVerifiedAt:       ts,
					},
				},
			}}
			res, err := ApproveRelease(context.Background(), releases, &stubApprovalStore{}, ApproveOptions{
				Version: "1.2.0",
				Now:     func() time.Time { return fixedNow },
			})
			if err != nil {
				t.Fatalf("ApproveRelease (ts=%q): %v", ts, err)
			}
			if res.SoakKnown || res.SoakRemaining != 0 || res.SoakEndsAt != "" {
				t.Errorf("ts=%q soak = (%v, %v, %q), want unknown", ts, res.SoakKnown, res.SoakRemaining, res.SoakEndsAt)
			}
		}
	})

	t.Run("validation and store error cases", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name      string
			releases  *stubReleaseStore
			approvals *stubApprovalStore
			opts      ApproveOptions
			wantErr   string
		}{
			{
				name:      "empty version",
				releases:  &stubReleaseStore{},
				approvals: &stubApprovalStore{},
				opts:      ApproveOptions{},
				wantErr:   "version is required",
			},
			{
				name:      "negative soak",
				releases:  &stubReleaseStore{},
				approvals: &stubApprovalStore{},
				opts:      ApproveOptions{Version: "1.2.0", Soak: -time.Second},
				wantErr:   "non-negative",
			},
			{
				name:      "release lookup error",
				releases:  &stubReleaseStore{getErr: errors.New("boom")},
				approvals: &stubApprovalStore{},
				opts:      ApproveOptions{Version: "1.2.0"},
				wantErr:   "lookup release",
			},
			{
				name:      "release not found",
				releases:  &stubReleaseStore{},
				approvals: &stubApprovalStore{},
				opts:      ApproveOptions{Version: "1.2.0"},
				wantErr:   "not found",
			},
			{
				name: "release not verified",
				releases: &stubReleaseStore{items: map[string]Release{
					"release-1.2.0": {
						Metadata: ObjectMeta{Name: "release-1.2.0"},
						Status:   ReleaseStatus{Phase: PhaseRefused, Verified: false, Reason: "tampered"},
					},
				}},
				approvals: &stubApprovalStore{},
				opts:      ApproveOptions{Version: "1.2.0"},
				wantErr:   "not verified",
			},
			{
				name: "invalid verified digest",
				releases: &stubReleaseStore{items: map[string]Release{
					"release-1.2.0": {
						Metadata: ObjectMeta{Name: "release-1.2.0"},
						Status:   ReleaseStatus{Phase: PhaseAvailable, Verified: true, Digest: "sha256:bad"},
					},
				}},
				approvals: &stubApprovalStore{},
				opts:      ApproveOptions{Version: "1.2.0"},
				wantErr:   "invalid verified digest",
			},
			{
				name: "version mismatch",
				releases: &stubReleaseStore{items: map[string]Release{
					"release-1.2.0": {
						Metadata: ObjectMeta{Name: "release-1.2.0"},
						Status:   ReleaseStatus{Phase: PhaseAvailable, Verified: true, Version: "1.2.1", Digest: digestA, PinnedRootFingerprint: testDigest("e")},
					},
				}},
				approvals: &stubApprovalStore{},
				opts:      ApproveOptions{Version: "1.2.0"},
				wantErr:   "does not match",
			},
			{
				name: "skip-soak existing lookup error",
				releases: &stubReleaseStore{items: map[string]Release{
					"release-1.2.0": {
						Metadata: ObjectMeta{Name: "release-1.2.0"},
						Status:   ReleaseStatus{Phase: PhaseAvailable, Verified: true, Version: "1.2.0", Digest: digestA, PinnedRootFingerprint: testDigest("e")},
					},
				}},
				approvals: &stubApprovalStore{getErr: errors.New("forbidden")},
				opts:      ApproveOptions{Version: "1.2.0", SkipSoak: true},
				wantErr:   "check existing release approval",
			},
			{
				name: "create already exists",
				releases: &stubReleaseStore{items: map[string]Release{
					"release-1.2.0": {
						Metadata: ObjectMeta{Name: "release-1.2.0"},
						Status:   ReleaseStatus{Phase: PhaseAvailable, Verified: true, Version: "1.2.0", Digest: digestA, PinnedRootFingerprint: testDigest("e")},
					},
				}},
				approvals: &stubApprovalStore{items: map[string]ReleaseApproval{
					"approval-1.2.0": {Metadata: ObjectMeta{Name: "approval-1.2.0"}, Spec: ReleaseApprovalSpec{PinnedRootFingerprint: testDigest("e")}},
				}},
				opts:    ApproveOptions{Version: "1.2.0"},
				wantErr: ErrApprovalAlreadyExists.Error(),
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := ApproveRelease(context.Background(), tc.releases, tc.approvals, tc.opts)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ApproveRelease err = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})
}

func TestApproveReleaseBindsTheApprovalToThePinnedRoot(t *testing.T) {
	t.Parallel()
	digest, oldRoot, newRoot := testDigest("a"), testDigest("d"), testDigest("e")
	releaseUnder := func(root string) *stubReleaseStore {
		return &stubReleaseStore{items: map[string]Release{"release-1.2.0": {
			Metadata: ObjectMeta{Name: "release-1.2.0"},
			Status:   ReleaseStatus{Phase: PhaseAvailable, Verified: true, Version: "1.2.0", Digest: digest, PinnedRootFingerprint: root},
		}}}
	}
	approvals := &stubApprovalStore{items: map[string]ReleaseApproval{}}

	if _, err := ApproveRelease(context.Background(), releaseUnder(""), approvals, ApproveOptions{Version: "1.2.0"}); err == nil || !strings.Contains(err.Error(), "pinned root") {
		t.Fatalf("approving a release without a recorded pinned root: err = %v", err)
	}
	for root, name := range map[string]string{oldRoot: "approval-1.2.0", newRoot: "approval-1.2.0-" + strings.Repeat("e", 12)} {
		approvals.items = map[string]ReleaseApproval{}
		if root == newRoot {
			approvals.items["approval-1.2.0"] = ReleaseApproval{Spec: ReleaseApprovalSpec{Version: "1.2.0", Digest: digest, PinnedRootFingerprint: oldRoot}}
		}
		res, err := ApproveRelease(context.Background(), releaseUnder(root), approvals, ApproveOptions{Version: "1.2.0"})
		if err != nil {
			t.Fatalf("ApproveRelease: %v", err)
		}
		if res.Approval.Metadata.Name != name || res.Approval.Spec.PinnedRootFingerprint != root {
			t.Errorf("approval = %+v, want %s bound to %s", res.Approval, name, root)
		}
	}
}
