package symptom

import (
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/allodium-co/contract/release"

	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const invalidRevocationList = "invalid_revocation_list"

func isRevocationListFile(path string) bool {
	return path == "revocations.json" || strings.HasSuffix(path, ".revocations.json")
}

func (h *cliFeedHarness) readRevocations() []byte {
	h.t.Helper()
	raw, err := fs.ReadFile(os.DirFS(h.repoDir), "revocations.json")
	if err != nil {
		h.t.Fatalf("read revocations.json: %v", err)
	}
	return raw
}

func (h *cliFeedHarness) mirrorServingRevocations(list []byte) releasetrust.Repository {
	h.t.Helper()
	feed := os.DirFS(h.repoDir)
	mirror := make(fstest.MapFS)
	replaced := 0
	err := fs.WalkDir(feed, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		raw, err := fs.ReadFile(feed, path)
		if isRevocationListFile(path) {
			raw = list
			replaced++
		}
		mirror[path] = &fstest.MapFile{Data: raw}
		return err
	})
	if err != nil {
		h.t.Fatalf("copy the feed: %v", err)
	}
	if replaced < 2 {
		h.t.Fatalf("the mirror replaced %d revocation list files, want the top-level file and the versioned copies", replaced)
	}
	return releasetrust.NewFSRepository(mirror)
}

func (r *testReleaseRepo) mirrorServingRevocations(list []byte) *testReleaseRepo {
	mirror := r.clone()
	for path := range mirror.files {
		if isRevocationListFile(path) {
			mirror.files[path] = list
		}
	}
	return mirror
}

func pollFromAFreshInstall(t *testing.T, feed releasetrust.Repository, pinnedRoot []byte, now time.Time) map[string]releaseverifier.Release {
	t.Helper()
	updaterNS, computeNS := k8stest.Namespace(t), k8stest.Namespace(t)
	client, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)
	store := releaseverifier.NewK8sReleaseStore(client, updaterNS)
	v, err := releaseverifier.NewVerifier(releaseverifier.Config{
		PinnedRoot: pinnedRoot,
		Channel:    release.ChannelStable,
		Render:     releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
		Now:        func() time.Time { return now },
	}, feed, nil, store, nil, nil, releaseverifier.NewMetrics())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	return listEnvtestReleases(t, store)
}

func assertFeedRefusedOnRevocations(t *testing.T, releases map[string]releaseverifier.Release, reason, message string) {
	t.Helper()
	status := releases["feed-stable"].Status
	if status.Phase != releaseverifier.PhaseRefused || status.Verified || status.Reason != reason || !strings.Contains(status.Message, message) {
		t.Fatalf("feed-stable status = %+v, want Refused/%s saying %q; releases = %+v", status, reason, message, releases)
	}
	if len(status.Checks) != 1 || status.Checks[0].Name != "revocations" || status.Checks[0].Status != releaseverifier.CheckFailed {
		t.Fatalf("feed-stable checks = %+v, want the revocations check failed", status.Checks)
	}
	for name, rel := range releases {
		if rel.Status.Verified || rel.Status.Phase == releaseverifier.PhaseAvailable {
			t.Fatalf("%s is offered from a refused feed: %+v", name, rel.Status)
		}
	}
}

func TestFreshInstallRefusesACurrentFeedServedWithAnOlderRevocationList(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	h := newCLIFeedHarness(t, now)
	digest := h.publish(twoMinorVerifierManifest("1.4.2", 10, 0, "sha256:"+strings.Repeat("a", 64)))
	beforeRevocation := h.readRevocations()
	h.revoke(digest, "1.4.2", 10, 11, "compromised build")
	h.verifyRepo()
	mirror := h.mirrorServingRevocations(beforeRevocation)
	neverPolled := h.requestFor("", releasetrust.State{})

	t.Run("control: the honest feed reports the release revoked", func(t *testing.T) {
		assertRefusal(t, mustVerifyErr(h.fsRepo(), neverPolled), releasetrust.ReasonRevoked)
		assertFeedRefusedOnRevocations(t, pollFromAFreshInstall(t, h.fsRepo(), h.pinnedRoot, now), "revoked", "1.4.2")
	})

	t.Run("the mirror offers nothing", func(t *testing.T) {
		res, err := releasetrust.Verify(t.Context(), mirror, neverPolled)
		assertRefusal(t, err, invalidRevocationList)
		if len(res.Candidates) != 0 || res.Digest != "" || res.State.RevocationList != nil || res.Versions.Revocations != 0 {
			t.Fatalf("refused feed left candidates %+v, digest %q, list %+v, recorded list version %d",
				res.Candidates, res.Digest, res.State.RevocationList, res.Versions.Revocations)
		}
	})

	t.Run("the Release status names the revocation list", func(t *testing.T) {
		assertFeedRefusedOnRevocations(t, pollFromAFreshInstall(t, mirror, h.pinnedRoot, now), invalidRevocationList, "match snapshot")
	})
}

func TestInstallRefusesAFeedWhoseSnapshotDoesNotListTheRevocationList(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newTestReleaseRepo(t, now)
	repo.publishRelease(twoMinorVerifierManifest("1.4.2", 10, 0, "sha256:"+strings.Repeat("a", 64)), repo.targetKeys[:2], true)

	listed := pollFromAFreshInstall(t, repo.fsRepo(), repo.pinnedRoot, now)
	if status := listed["release-1.4.2"].Status; status.Phase != releaseverifier.PhaseAvailable || !status.Verified {
		t.Fatalf("control: release-1.4.2 status = %+v, want Available from a snapshot that lists the revocation list", status)
	}

	repo.omitRevocationsMeta = true
	repo.signSnapshotTimestamp(now.Add(30*24*time.Hour), now.Add(7*24*time.Hour))
	assertFeedRefusedOnRevocations(t, pollFromAFreshInstall(t, repo.fsRepo(), repo.pinnedRoot, now), invalidRevocationList, "does not list revocations.json")
}

func TestFreshApplierAppliesNothingFromAFeedServedWithAnOlderRevocationList(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	digest := h.offer("1.0.0", 1)
	beforeRevocation := h.repo.revocationsRaw
	h.changeFeed(func(repo *testReleaseRepo) { repo.revoke(digest) })

	h.serve(h.repo.mirrorServingRevocations(beforeRevocation))
	h.wantRefused(invalidRevocationList)
	h.wantEmptyPlatform()

	h.serve(h.repo)
	h.wantRefused("revoked")
	h.wantEmptyPlatform()
}

func TestApplierKeepsItsRecordedRevocationsVersionWhenTheServedListIsOlderThanTheSnapshotLists(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	wantRecordedVersion := func(want int64) {
		t.Helper()
		records := h.status().FeedRecords
		if len(records) != 1 || records[0].RevocationsVersion != want {
			t.Fatalf("feed records = %+v, want one with revocationsVersion %d", records, want)
		}
	}
	wantRecordedVersion(1)
	before := h.platform()
	olderList := h.repo.revocationsRaw
	h.changeFeed(func(repo *testReleaseRepo) { repo.revoke() })
	h.offer("1.1.0", 2)

	h.serve(h.repo.mirrorServingRevocations(olderList))
	h.wantRefused(invalidRevocationList)
	wantRecordedVersion(1)
	h.wantPlatform(before)

	h.serve(h.repo)
	h.wantApplied("1.1.0")
	wantRecordedVersion(2)
}
