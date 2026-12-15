package symptom

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"

	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const holdFileSizeLimit = 64 << 10

type heldFeedFixture struct {
	now      time.Time
	repo     *testReleaseRepo
	target   release.Target
	holdPath string
	req      releasetrust.Request
}

func newHeldFeedFixture(t *testing.T) heldFeedFixture {
	t.Helper()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newTestReleaseRepo(t, now)
	target := repo.publishRelease(sampleManifest("1.4.2", 10, release.KindFeature, 1), repo.targetKeys[:2], true)
	holdPath, err := releasetrust.HoldPath(target.Digest())
	if err != nil {
		t.Fatalf("hold path: %v", err)
	}
	return heldFeedFixture{
		now:      now,
		repo:     repo,
		target:   target,
		holdPath: holdPath,
		req: releasetrust.Request{
			PinnedRoot:     repo.pinnedRoot,
			MinSequence:    10,
			Channel:        release.ChannelStable,
			RunningUpdater: 1,
			Now:            func() time.Time { return now },
		},
	}
}

func (f heldFeedFixture) holdFor(reason string, issuedAt, expires time.Time) releasetrust.Hold {
	return releasetrust.Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   f.target.Digest(),
		Reason:   reason,
		IssuedAt: issuedAt.Format(time.RFC3339),
		Expires:  expires.Format(time.RFC3339),
	}
}

func (f heldFeedFixture) signedHold(t *testing.T, reason string) []byte {
	t.Helper()
	raw, err := releasetrust.SignHold(f.holdFor(reason, f.now.Add(-time.Hour), f.now.Add(24*time.Hour)), f.repo.targetKeys[0].signer)
	if err != nil {
		t.Fatalf("sign hold: %v", err)
	}
	return raw
}

func (f heldFeedFixture) signedEnvelopeOutsideHoldRules(t *testing.T, hold releasetrust.Hold) []byte {
	t.Helper()
	raw, err := releasetrust.SignEnvelope(hold, f.repo.targetKeys[0].signer)
	if err != nil {
		t.Fatalf("sign hold envelope: %v", err)
	}
	return raw
}

func assertHeldWithoutVerifiedHold(t *testing.T, err error) {
	t.Helper()
	ref := assertRefusal(t, err, releasetrust.ReasonHeld)
	if ref.Hold != nil {
		t.Fatalf("hold that could not be verified must not report hold details, got %+v", ref.Hold)
	}
}

func TestReleaseTrustRefusesReleaseWhoseIndexedHoldIsStrippedOrSubstituted(t *testing.T) {
	t.Run("index lists the release and the hold file is missing", func(t *testing.T) {
		f := newHeldFeedFixture(t)
		f.repo.placeListedHold(f.target.Digest(), f.signedHold(t, "halt rollout"))
		delete(f.repo.files, f.holdPath)
		assertHeldWithoutVerifiedHold(t, mustVerifyErr(f.repo.httpRepo(), f.req))
	})

	t.Run("index lists the release and the hold file is padded past the size limit", func(t *testing.T) {
		f := newHeldFeedFixture(t)
		raw := f.signedHold(t, "halt rollout")
		f.repo.placeListedHold(f.target.Digest(), raw)
		f.repo.files[f.holdPath] = append(append([]byte(nil), raw...), bytes.Repeat([]byte(" "), holdFileSizeLimit)...)
		assertHeldWithoutVerifiedHold(t, mustVerifyErr(f.repo.httpRepo(), f.req))
	})

	t.Run("index lists the release and the hold file is a different signed hold", func(t *testing.T) {
		f := newHeldFeedFixture(t)
		f.repo.placeListedHold(f.target.Digest(), f.signedHold(t, "halt rollout"))
		f.repo.files[f.holdPath] = f.signedHold(t, "a hold the publisher never listed")
		assertHeldWithoutVerifiedHold(t, mustVerifyErr(f.repo.httpRepo(), f.req))
	})

	t.Run("index lists a hold longer than seven days", func(t *testing.T) {
		f := newHeldFeedFixture(t)
		tooLong := f.holdFor("too long", f.now.Add(-time.Hour), f.now.Add(releasetrust.MaxHoldDuration))
		f.repo.placeListedHold(f.target.Digest(), f.signedEnvelopeOutsideHoldRules(t, tooLong))
		assertHeldWithoutVerifiedHold(t, mustVerifyErr(f.repo.httpRepo(), f.req))
	})

	t.Run("index lists a hold issued beyond the clock skew", func(t *testing.T) {
		f := newHeldFeedFixture(t)
		future := f.holdFor("future", f.now.Add(releasetrust.MaxHoldClockSkew+time.Minute), f.now.Add(24*time.Hour))
		f.repo.placeListedHold(f.target.Digest(), f.signedEnvelopeOutsideHoldRules(t, future))
		assertHeldWithoutVerifiedHold(t, mustVerifyErr(f.repo.httpRepo(), f.req))
	})

	t.Run("index lists the release and the hold file matches", func(t *testing.T) {
		f := newHeldFeedFixture(t)
		f.repo.placeListedHold(f.target.Digest(), f.signedHold(t, "halt rollout"))
		ref := assertRefusal(t, mustVerifyErr(f.repo.httpRepo(), f.req), releasetrust.ReasonHeld)
		if ref.Hold == nil || ref.Hold.Reason != "halt rollout" || ref.Hold.Digest != f.target.Digest() {
			t.Fatalf("verified listed hold details = %+v", ref.Hold)
		}
		afterExpiry := f.req
		afterExpiry.Now = func() time.Time { return f.now.Add(25 * time.Hour) }
		if _, err := releasetrust.Verify(context.Background(), f.repo.httpRepo(), afterExpiry); err != nil {
			t.Fatalf("listed hold past its expiry must no longer block: %v", err)
		}
	})

	t.Run("index omits the release and a valid signed hold is published", func(t *testing.T) {
		f := newHeldFeedFixture(t)
		f.repo.files[f.holdPath] = f.signedHold(t, "published before the index was re-signed")
		ref := assertRefusal(t, mustVerifyErr(f.repo.httpRepo(), f.req), releasetrust.ReasonHeld)
		if ref.Hold == nil || ref.Hold.Reason != "published before the index was re-signed" {
			t.Fatalf("unlisted signed hold details = %+v", ref.Hold)
		}
	})

	t.Run("index omits the release and an oversized hold file is published", func(t *testing.T) {
		f := newHeldFeedFixture(t)
		f.repo.files[f.holdPath] = bytes.Repeat([]byte(" "), holdFileSizeLimit+1)
		assertHeldWithoutVerifiedHold(t, mustVerifyErr(f.repo.httpRepo(), f.req))
	})

	t.Run("control: empty index and no hold verifies", func(t *testing.T) {
		f := newHeldFeedFixture(t)
		res, err := releasetrust.Verify(context.Background(), f.repo.httpRepo(), f.req)
		if err != nil {
			t.Fatalf("feed with an empty holds index refused: %v", err)
		}
		if res.Digest != f.target.Digest() {
			t.Fatalf("verified digest = %s, want %s", res.Digest, f.target.Digest())
		}
	})
}

func TestReleaseTrustRefusesFeedWhoseHoldsIndexIsNotBoundBySnapshot(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(f heldFeedFixture)
	}{
		{name: "snapshot does not list the holds index", tamper: func(f heldFeedFixture) {
			f.repo.holdsIndex.omitMeta = true
			f.repo.signTargetsSnapshotTimestamp(f.repo.targetKeys[:2], f.now.Add(180*24*time.Hour), f.now.Add(30*24*time.Hour), f.now.Add(7*24*time.Hour))
		}},
		{name: "holds index file missing", tamper: func(f heldFeedFixture) {
			delete(f.repo.files, releasetrust.HoldsIndexPath(f.repo.snapVersion))
		}},
		{name: "holds index length differs from snapshot", tamper: func(f heldFeedFixture) {
			path := releasetrust.HoldsIndexPath(f.repo.snapVersion)
			f.repo.files[path] = append(append([]byte(nil), f.repo.files[path]...), ' ')
		}},
		{name: "holds index hash differs from snapshot at the same length", tamper: func(f heldFeedFixture) {
			path := releasetrust.HoldsIndexPath(f.repo.snapVersion)
			f.repo.files[path] = bytes.Replace(f.repo.files[path], []byte(`"schema":1`), []byte(`"schema":2`), 1)
		}},
		{name: "holds index carries an unknown key", tamper: func(f heldFeedFixture) {
			f.repo.holdsIndex.replaceBytes = []byte(`{"schema":1,"holds":{},"unlisted":{}}`)
			f.repo.signTargetsSnapshotTimestamp(f.repo.targetKeys[:2], f.now.Add(180*24*time.Hour), f.now.Add(30*24*time.Hour), f.now.Add(7*24*time.Hour))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newHeldFeedFixture(t)
			tc.tamper(f)
			assertRefusal(t, mustVerifyErr(f.repo.httpRepo(), f.req), releasetrust.ReasonInvalidHoldsIndex)
		})
	}
}

func TestReleaseVerifierShowsUnboundHoldsIndexAndStrippedHoldOnReleaseStatus(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)
	now := time.Now().UTC().Truncate(time.Second)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	store := releaseverifier.NewK8sReleaseStore(saClient, updaterNS)
	cluster := releaseverifier.NewK8sClusterReader(saClient)

	pollFeed := func(t *testing.T, repo *testReleaseRepo) {
		t.Helper()
		_, hRepo := newLiveFeedServer(t, repo)
		v, err := releaseverifier.NewVerifier(
			releaseverifier.Config{
				PinnedRoot: repo.pinnedRoot,
				Channel:    release.ChannelStable,
				Render:     releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
				Now:        func() time.Time { return now },
			},
			hRepo,
			releaseverifier.NewRepoChartSource(hRepo, "charts"),
			store,
			cluster,
			releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", func() time.Time { return now }),
			releaseverifier.NewMetrics(),
		)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}
		if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
	}
	newFeed := func(t *testing.T) (*testReleaseRepo, release.Target) {
		t.Helper()
		repo := newTestReleaseRepo(t, now)
		repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
		target := repo.publishRelease(verifierManifest("1.2.1", 11, chartMeta), repo.targetKeys[:2], true)
		return repo, target
	}

	t.Run("control: feed with an empty holds index is available", func(t *testing.T) {
		repo, _ := newFeed(t)
		pollFeed(t, repo)
		got := getReleaseFromEnvtest(t, updaterNS, "release-1.2.1")
		if got.Status.Phase != releaseverifier.PhaseAvailable || !got.Status.Verified {
			t.Fatalf("release-1.2.1 status = %+v, want Available", got.Status)
		}
	})

	t.Run("snapshot without holds index is refused as invalid_holds_index", func(t *testing.T) {
		repo, _ := newFeed(t)
		repo.holdsIndex.omitMeta = true
		repo.signTargetsSnapshotTimestamp(repo.targetKeys[:2], now.Add(180*24*time.Hour), now.Add(30*24*time.Hour), now.Add(7*24*time.Hour))
		pollFeed(t, repo)
		got := getReleaseFromEnvtest(t, updaterNS, "feed-stable")
		if got.Status.Phase != releaseverifier.PhaseRefused || got.Status.Verified || got.Status.Reason != string(releasetrust.ReasonInvalidHoldsIndex) {
			t.Fatalf("feed-stable status = %+v, want Refused/invalid_holds_index", got.Status)
		}
		if len(got.Status.Checks) != 1 || got.Status.Checks[0].Name != "hold" {
			t.Fatalf("feed-stable checks = %+v, want the hold check failed", got.Status.Checks)
		}
	})

	t.Run("indexed hold stripped from the feed refuses the feed and the verified release", func(t *testing.T) {
		repo, target := newFeed(t)
		pollFeed(t, repo)
		before := getReleaseFromEnvtest(t, updaterNS, "release-1.2.1")
		if before.Status.Phase != releaseverifier.PhaseAvailable || !before.Status.Verified {
			t.Fatalf("release-1.2.1 before the hold = %+v, want Available", before.Status)
		}
		holdRaw, err := releasetrust.SignHold(releasetrust.Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   target.Digest(),
			Reason:   "halt rollout",
			IssuedAt: now.Add(-time.Hour).Format(time.RFC3339),
			Expires:  now.Add(24 * time.Hour).Format(time.RFC3339),
		}, repo.targetKeys[0].signer)
		if err != nil {
			t.Fatalf("SignHold: %v", err)
		}
		repo.placeListedHold(target.Digest(), holdRaw)
		holdPath, err := releasetrust.HoldPath(target.Digest())
		if err != nil {
			t.Fatalf("HoldPath: %v", err)
		}
		delete(repo.files, holdPath)
		pollFeed(t, repo)
		got := getReleaseFromEnvtest(t, updaterNS, "feed-stable")
		if got.Status.Phase != releaseverifier.PhaseRefused || got.Status.Verified || got.Status.Reason != string(releasetrust.ReasonHeld) {
			t.Fatalf("feed-stable status = %+v, want Refused/held", got.Status)
		}
		held := getReleaseFromEnvtest(t, updaterNS, "release-1.2.1")
		if held.Status.Phase != releaseverifier.PhaseRefused || held.Status.Verified || held.Status.Reason != string(releasetrust.ReasonHeld) {
			t.Fatalf("release-1.2.1 after its indexed hold was stripped = %+v, want Refused/held and not verified", held.Status)
		}
		_, approveErr := releaseverifier.ApproveRelease(timeout(t, 15*time.Second), store, releaseverifier.NewK8sReleaseApprovalStore(saClient, updaterNS), releaseverifier.ApproveOptions{
			Version: "1.2.1",
			Reason:  "approve a release whose hold was stripped",
			Now:     func() time.Time { return now },
		})
		if approveErr == nil || !strings.Contains(approveErr.Error(), "not verified") {
			t.Fatalf("approval of release-1.2.1 under a stripped hold = %v, want refused as not verified", approveErr)
		}
	})
}
