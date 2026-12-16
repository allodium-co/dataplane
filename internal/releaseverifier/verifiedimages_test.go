package releaseverifier

import (
	"context"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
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
	otherRoot := spec(1, testDigest("1"))
	otherRoot.VerifiedReleases = map[string]VerifiedRelease{testDigest("a"): {
		PinnedRootFingerprint: testDigest("9"), Sequence: 1, Images: otherRoot.Verified,
	}}
	onlyMap := base
	onlyMap.VerifiedReleases = nil
	for name, other := range map[string]ImageAllowListSpec{
		"sequence": spec(2, testDigest("1")), "image": spec(1, testDigest("2")), "releases missing": onlyMap, "root": otherRoot, "empty": {},
	} {
		if equalAllowListSpec(base, other) {
			t.Errorf("%s: compares equal", name)
		}
	}
}

type verifiedFeed struct {
	*testFeedRepo
	now      time.Time
	list     *memAllowListStore
	releases *memReleaseStore
}

func newVerifiedFeed(t *testing.T) *verifiedFeed {
	t.Helper()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	return &verifiedFeed{
		testFeedRepo: newTestFeedRepo(t, now), now: now,
		list: newMemAllowListStore(ImageAllowListSpec{}), releases: newMemReleaseStore(),
	}
}

func (f *verifiedFeed) offer(version string, sequence int64, image string) release.Digest {
	target := f.publish(twoMinorTestManifest(version, sequence, 0, image), true, f.targetKeys[:2])
	return target.Digest()
}

func (f *verifiedFeed) revoke(digest release.Digest, version string, sequence int64) {
	f.writeRevocations(release.RevocationList{
		Schema: release.CurrentSchemaVersion, Version: 2, Expires: f.now.Add(48 * time.Hour).Format(time.RFC3339),
		Revoked: []release.Revocation{{Digest: digest, Version: version, Reason: "cve", RevokedAt: f.now.Format(time.RFC3339), MinReplacementSequence: sequence + 1}},
	})
}

func (f *verifiedFeed) poll(configure ...func(*Config)) Release {
	f.t.Helper()
	cfg := Config{
		PinnedRoot: f.pinnedRoot, Channel: release.ChannelStable, RunningVersion: "1.4.1",
		PolicyGate:         &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}},
		PlatformNamespaces: []string{"tenant-compute"}, Render: RenderOptions{NamespaceMap: testNamespaceMap()},
		AllowList: f.list, Pods: &memPodReader{}, Now: func() time.Time { return f.now },
	}
	for _, change := range configure {
		change(&cfg)
	}
	v, err := NewVerifier(cfg, f.fsRepo(), nil, f.releases, nil, nil, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	rel, err := v.PollOnce(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return rel
}

func (f *verifiedFeed) wantListed(step string, want ...release.Digest) {
	f.t.Helper()
	wanted := make([]string, 0, len(want))
	for _, digest := range want {
		wanted = append(wanted, string(digest))
	}
	slices.Sort(wanted)
	if got := slices.Sorted(maps.Keys(f.list.spec.VerifiedReleases)); !slices.Equal(got, wanted) {
		f.t.Errorf("%s: releases = %v, want %v", step, got, wanted)
	}
	if (len(f.list.spec.Verified) > 0) != (len(want) > 0) {
		f.t.Errorf("%s: verified = %v with releases %v", step, f.list.spec.Verified, wanted)
	}
}

func TestRevokedReleaseLeavesTheListEvenWhenNothingReplacesIt(t *testing.T) {
	t.Parallel()
	pinned := func(cfg *Config) { cfg.UpdatePolicy, cfg.ReleaseVersion = UpdatePolicyManual, "1.4.2" }
	followsChannel := func(cfg *Config) { cfg.UpdatePolicy = UpdatePolicyAuto }
	for name, policy := range map[string]func(*Config){"pinned version": pinned, "channel": followsChannel} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newVerifiedFeed(t)
			only := f.offer("1.4.2", 8, "a")
			f.poll(policy)
			f.wantListed("promoted", only)
			f.revoke(only, "1.4.2", 8)
			if rel := f.poll(policy); rel.Status.Reason != string(releasetrust.ReasonRevoked) {
				t.Fatalf("poll = %+v, want it refused as revoked", rel.Status)
			}
			f.wantListed("revoked")
		})
	}
}

func TestRevocationIsAppliedWhileTheOnlyCandidateIsHeld(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	older := f.offer("1.4.2", 8, "a")
	f.poll()
	newer := f.offer("1.4.3", 9, "b")
	f.poll()
	f.wantListed("both promoted", older, newer)
	f.writeHold(older, "halt")
	f.writeHold(newer, "halt")
	if rel := f.poll(); rel.Status.Reason != string(releasetrust.ReasonHeld) {
		t.Fatalf("poll = %+v, want it refused as held", rel.Status)
	}
	f.wantListed("held", older, newer)
	f.revoke(older, "1.4.2", 8)
	f.poll()
	f.wantListed("older one revoked", newer)
}

func TestOnlyPromotedCandidatesAreListed(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	approved := f.offer("1.5.0", 8, "a")
	f.offer("1.5.1", 9, "b")
	patch := f.offer("1.4.2", 10, "c")
	immediately := time.Duration(0)
	approvals := stubApprovalReader{}
	patchAuto := func(cfg *Config) {
		cfg.UpdatePolicy, cfg.PolicyGate = UpdatePolicyPatchAuto, nil
		cfg.Soak, cfg.MinorSoak, cfg.Approvals = &immediately, &immediately, approvals
	}
	f.poll(patchAuto)
	f.wantListed("no approval", patch)

	approvals.items = []ReleaseApproval{{Spec: ReleaseApprovalSpec{
		Version: "1.5.0", Digest: string(approved), PinnedRootFingerprint: pinnedRootFingerprint(f.pinnedRoot),
	}}}
	f.poll(patchAuto)
	f.wantListed("the older minor approved", patch, approved)
}

func TestUnverifiedRevocationListChangesNothing(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	only := f.offer("1.4.2", 8, "a")
	f.poll()
	f.files[releasetrust.RevocationListPath(1)] = []byte("{}")
	if rel := f.poll(); rel.Status.Verified {
		t.Fatalf("poll = %+v, want the broken revocation list refused", rel.Status)
	}
	f.wantListed("revocation list broken", only)
}

func TestReleasesOfAnotherPinnedRootLeaveTheList(t *testing.T) {
	t.Parallel()
	f := newVerifiedFeed(t)
	staging := f.offer("1.9.0", 50, "a")
	f.poll()
	f.wantListed("first root", staging)
	f.testFeedRepo = newTestFeedRepo(t, f.now)
	production := f.offer("1.4.2", 8, "b")
	f.poll(func(cfg *Config) { cfg.PolicyGate = U1PolicyGate{} })
	f.wantListed("second root, nothing promoted yet")
	f.poll()
	f.wantListed("second root", production)
}

func TestReleaseIsNotPromotedBeforeItsImagesAreListed(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	feed.publish(twoMinorTestManifest("1.5.0", 9, 0, "a"), true, feed.targetKeys[:2])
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
