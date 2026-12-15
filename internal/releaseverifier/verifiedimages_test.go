package releaseverifier

import (
	"context"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func signingKeyRelease(sequence int64, issuerDigest string) VerifiedRelease {
	return VerifiedRelease{Sequence: sequence, Images: map[string][]string{"tenant-issuer__issuer": {issuerDigest}}}
}

func promotionOf(sequence int64, digest, image string, promoted bool) verifiedReleasePromotion {
	manifest := sampleManifest("1.0.0", sequence, nil)
	manifest.Components[0].Images = []release.Image{{Name: "issuer", Digest: release.Digest(image)}}
	return verifiedReleasePromotion{
		manifest: manifest,
		digest:   release.Digest(digest),
		rendered: []RenderedObject{renderedWorkload("apps/v1", "Deployment", "tenant-issuer", map[string]any{"template": podTemplate(
			map[string]any{"app.kubernetes.io/component": "issuer"},
			map[string]any{"containers": containerList("r/issuer@" + image)},
		)})},
		decision:      PolicyGateDecision{SoakSatisfied: promoted, Approved: promoted, Cosigned: promoted},
		decisionReady: true,
	}
}

func TestVerifiedReleasesLeaveOnlyOnAPositiveAnswer(t *testing.T) {
	t.Parallel()
	older, installed, next := testDigest("a"), testDigest("b"), testDigest("c")
	stored := map[string]VerifiedRelease{
		older:     signingKeyRelease(7, testDigest("1")),
		installed: signingKeyRelease(8, testDigest("2")),
	}
	for name, tc := range map[string]struct {
		installed   []verifiedReleasePromotion
		promotions  []verifiedReleasePromotion
		revoked     []release.Revocation
		wantDigests []string
	}{
		"installed release unknown":          {wantDigests: []string{older, installed}},
		"promoted beside an unknown install": {promotions: []verifiedReleasePromotion{promotionOf(9, next, testDigest("3"), true)}, wantDigests: []string{older, installed, next}},
		"not promoted":                       {promotions: []verifiedReleasePromotion{promotionOf(9, next, testDigest("3"), false)}, wantDigests: []string{older, installed}},
		"newer release applied":              {installed: []verifiedReleasePromotion{promotionOf(8, installed, testDigest("2"), true)}, wantDigests: []string{installed}},
		"older release still applied":        {installed: []verifiedReleasePromotion{promotionOf(7, older, testDigest("1"), true)}, wantDigests: []string{older, installed}},
		"revoked":                            {revoked: []release.Revocation{{Digest: release.Digest(installed)}}, wantDigests: []string{older}},
	} {
		v := &Verifier{
			cfg:         Config{Render: RenderOptions{NamespaceMap: testNamespaceMap()}},
			installed:   tc.installed,
			revocations: release.RevocationList{Revoked: tc.revoked},
		}
		got, err := v.verifiedReleases(context.Background(), stored, tc.promotions)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if digests := slices.Sorted(maps.Keys(got)); !slices.Equal(digests, tc.wantDigests) {
			t.Errorf("%s: releases = %v, want %v", name, digests, tc.wantDigests)
		}
	}
	if len(stored) != 2 {
		t.Errorf("the stored releases changed: %v", stored)
	}
}

func TestVerifiedImagesNeverComeFromPodsComponentsOrExtras(t *testing.T) {
	t.Parallel()
	valkey, extra, issuer := testDigest("1"), testDigest("2"), testDigest("3")
	key := "tenant-issuer__issuer"
	v := &Verifier{cfg: Config{
		RunningVersion:      "1.0.0",
		ExtraAllowedDigests: []string{extra},
		Render:              RenderOptions{NamespaceMap: testNamespaceMap()},
	}}
	mislabelled := []PodSummary{{
		Namespace: "tenant-issuer", Labels: map[string]string{"app.kubernetes.io/component": "issuer"},
		Containers: []PodContainerSummary{{Name: "valkey", Image: "r/valkey@" + valkey}},
	}}
	for name, baseline := range map[string]string{"captured now": "", "captured before": "1.0.0"} {
		current := ImageAllowListSpec{BaselineVersion: baseline, Components: map[string][]string{key: {valkey}}}
		spec, err := v.computeDesiredAllowList(context.Background(), current, mislabelled, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(spec.Components[key], valkey) {
			t.Errorf("%s: control: components = %v, want the mislabelled pod's image", name, spec.Components)
		}
		if len(spec.Verified) != 0 {
			t.Errorf("%s: verified = %v before any release was promoted", name, spec.Verified)
		}
		spec, err = v.computeDesiredAllowList(context.Background(), current, mislabelled, []verifiedReleasePromotion{promotionOf(1, testDigest("a"), issuer, true)})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(spec.Verified[key], []string{issuer}) {
			t.Errorf("%s: verified = %v, want only the promoted issuer", name, spec.Verified)
		}
	}
}

func TestEqualAllowListSpecSeesVerifiedChanges(t *testing.T) {
	t.Parallel()
	spec := func(sequence int64, image string) ImageAllowListSpec {
		releases := map[string]VerifiedRelease{testDigest("a"): signingKeyRelease(sequence, image)}
		return ImageAllowListSpec{Verified: verifiedImages(releases), VerifiedReleases: releases}
	}
	base := spec(1, testDigest("1"))
	if !equalAllowListSpec(base, spec(1, testDigest("1"))) {
		t.Error("the same releases compare unequal")
	}
	onlyMap := base
	onlyMap.VerifiedReleases = nil
	for name, other := range map[string]ImageAllowListSpec{
		"sequence": spec(2, testDigest("1")), "image": spec(1, testDigest("2")), "releases missing": onlyMap, "empty": {},
	} {
		if equalAllowListSpec(base, other) {
			t.Errorf("%s: compares equal", name)
		}
	}
}

func TestRevokedReleaseLeavesTheListOnAnUpToDatePoll(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	feed.publish(twoMinorTestManifest("1.4.2", 8, release.KindFeature, 1, "a"), true, feed.targetKeys[:2])
	revoked, kept := testDigest("b"), testDigest("c")
	store := newMemAllowListStore(ImageAllowListSpec{VerifiedReleases: map[string]VerifiedRelease{
		revoked: signingKeyRelease(7, testDigest("1")),
		kept:    signingKeyRelease(8, testDigest("2")),
	}})
	feed.writeRevocations(release.RevocationList{
		Schema: release.CurrentSchemaVersion, Version: 2, Expires: now.Add(48 * time.Hour).Format(time.RFC3339),
		Revoked: []release.Revocation{{Digest: release.Digest(revoked), Version: "1.4.1", Reason: "cve", RevokedAt: now.Format(time.RFC3339), MinReplacementSequence: 8}},
	})
	v, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, RunningVersion: "1.4.2", CurrentSequence: 8,
		PolicyGate: U1PolicyGate{}, PlatformNamespaces: []string{"tenant-compute"},
		Render: RenderOptions{NamespaceMap: testNamespaceMap()}, AllowList: store, Pods: &memPodReader{},
		Now: func() time.Time { return now },
	}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	spec, _, _ := store.Get(context.Background())
	if got := slices.Sorted(maps.Keys(spec.VerifiedReleases)); !slices.Equal(got, []string{kept}) {
		t.Errorf("releases = %v, want the revoked one gone", got)
	}
	if got := spec.Verified["tenant-issuer__issuer"]; !slices.Equal(got, []string{testDigest("2")}) {
		t.Errorf("verified = %v, want only the kept issuer", got)
	}
}

func TestReleaseIsNotPromotedBeforeItsImagesAreListed(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	feed.publish(twoMinorTestManifest("1.5.0", 9, release.KindFeature, 1, "a"), true, feed.targetKeys[:2])
	allowList := newMemAllowListStore(ImageAllowListSpec{BaselineVersion: "1.4.2"})
	releases := newMemReleaseStore()
	poll := func() error {
		v, err := NewVerifier(Config{
			PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, RunningVersion: "1.4.2",
			PolicyGate:         &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}},
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: testNamespaceMap()}, AllowList: allowList, Pods: &memPodReader{},
			Now: func() time.Time { return now },
		}, feed.fsRepo(), nil, releases, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.PollOnce(context.Background())
		return err
	}
	promoted := func() bool {
		items, _ := releases.List(context.Background())
		return slices.ContainsFunc(items, func(r Release) bool { return r.Status.Gate != nil && r.Status.Gate.Promoted })
	}

	allowList.updateErr = context.DeadlineExceeded
	if err := poll(); err == nil || promoted() {
		t.Fatalf("poll = %v, promoted = %v, want neither success nor a promotion while the list cannot be written", err, promoted())
	}
	allowList.updateErr = nil
	if err := poll(); err != nil || !promoted() || len(allowList.spec.Verified) == 0 {
		t.Fatalf("poll = %v, promoted = %v, verified = %v, want a promoted release with its images listed", err, promoted(), allowList.spec.Verified)
	}
}
