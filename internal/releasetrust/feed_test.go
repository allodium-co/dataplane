package releasetrust

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func publishPatches(repo *unitRepo, count int64) map[string]release.Target {
	targets := make(map[string]release.Target)
	for patch := range count {
		version := fmt.Sprintf("1.0.%d", patch)
		targets[version] = repo.publish(unitManifest(release.ChannelStable, version, patch+1), true)
	}
	return targets
}

func TestFeedHoldsTheReleasesTheInstallMayMoveTo(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	for name, pinned := range map[string]string{"channel": "", "pinned": "releases/stable/1.0.4.json"} {
		t.Run(name, func(t *testing.T) {
			repo := newUnitRepo(t, now)
			targets := publishPatches(repo, 5)
			repo.writeRevocations(revocationOf(targets["1.0.3"], now), repo.rootKeys[:2])
			res, err := Verify(t.Context(), repo.fsRepo(), Request{
				PinnedRoot: repo.pinnedRoot, Channel: release.ChannelStable, RunningVersion: "1.0.1", TargetPath: pinned,
				Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			var versions []string
			for _, target := range res.Feed.Releases() {
				versions = append(versions, target.Custom.Version)
			}
			if want := []string{"1.0.4", "1.0.3", "1.0.2"}; !slices.Equal(versions, want) {
				t.Fatalf("releases = %v, want %v", versions, want)
			}
			cand, err := res.Feed.Verify(t.Context(), targets["1.0.2"])
			if err != nil || cand.Manifest.Version != "1.0.2" || cand.Digest != targets["1.0.2"].Digest() {
				t.Errorf("Verify(1.0.2) = %s %s, %v", cand.Manifest.Version, cand.Digest, err)
			}
			if _, err := res.Feed.Verify(t.Context(), targets["1.0.3"]); !PassedOverBySignedData(err) {
				t.Errorf("Verify(1.0.3) = %v, want it passed over as revoked", err)
			}
			for _, version := range []string{"1.0.0", "1.0.1"} {
				if _, err := res.Feed.Verify(t.Context(), targets[version]); err == nil || PassedOverBySignedData(err) {
					t.Errorf("Verify(%s) = %v, want a refusal", version, err)
				}
			}
		})
	}
}

func TestOnlySignedDataPassesOverARelease(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	const version = "1.0.1"
	type feedChange func(t *testing.T, repo *unitRepo, files map[string][]byte, target release.Target)
	proof, err := release.SigsumProofPath(release.ChannelStable, version)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := func(target release.Target) string {
		return "targets/releases/stable/" + target.Hashes[release.HashSHA256] + "." + version + ".json"
	}
	signedHold := func(t *testing.T, repo *unitRepo, target release.Target) (string, []byte) {
		t.Helper()
		path, err := HoldPath(target.Digest())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := SignHold(Hold{
			Schema: release.CurrentSchemaVersion, Digest: target.Digest(), Reason: "pause",
			IssuedAt: now.Add(-time.Hour).Format(time.RFC3339), Expires: now.Add(time.Hour).Format(time.RFC3339),
		}, repo.targetKeys[0].signer)
		if err != nil {
			t.Fatal(err)
		}
		return path, raw
	}
	cases := map[string]struct {
		updater int
		change  feedChange
		reason  Reason
		passed  bool
	}{
		"a newer updater": {99, func(*testing.T, *unitRepo, map[string][]byte, release.Target) {}, ReasonUpdaterTooOld, true},
		"a listed hold": {1, func(t *testing.T, repo *unitRepo, _ map[string][]byte, target release.Target) {
			_, raw := signedHold(t, repo, target)
			repo.placeListedHold(target.Digest(), raw)
		}, ReasonHeld, true},
		"a hold the index does not list": {1, func(t *testing.T, repo *unitRepo, files map[string][]byte, target release.Target) {
			path, raw := signedHold(t, repo, target)
			files[path] = raw
		}, ReasonHeld, false},
		"a listed hold replaced": {1, func(t *testing.T, repo *unitRepo, files map[string][]byte, target release.Target) {
			path, raw := signedHold(t, repo, target)
			repo.placeListedHold(target.Digest(), raw)
			files[path] = []byte("{}")
		}, ReasonHeld, false},
		"a proof withheld": {1, func(_ *testing.T, _ *unitRepo, files map[string][]byte, _ release.Target) {
			delete(files, "targets/"+proof)
		}, ReasonMissingLogProof, false},
		"an altered proof": {1, func(_ *testing.T, _ *unitRepo, files map[string][]byte, _ release.Target) {
			files["targets/"+proof] = []byte("no proof")
		}, ReasonInvalidLogProof, false},
		"an altered manifest": {1, func(_ *testing.T, _ *unitRepo, files map[string][]byte, target release.Target) {
			files[manifestPath(target)] = []byte("{}")
		}, ReasonTampered, false},
		"a manifest withheld": {1, func(_ *testing.T, _ *unitRepo, files map[string][]byte, target release.Target) {
			delete(files, manifestPath(target))
		}, ReasonTampered, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			repo := newUnitRepo(t, now)
			manifest := unitManifest(release.ChannelStable, version, 2)
			manifest.Requires.Updater = tc.updater
			target := repo.publish(manifest, true)
			repo.publish(unitManifest(release.ChannelStable, "1.0.2", 3), true)
			tc.change(t, repo, repo.files, target)
			res, err := Verify(t.Context(), repo.fsRepo(), Request{
				PinnedRoot: repo.pinnedRoot, Channel: release.ChannelStable, RunningVersion: "1.0.0", Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = res.Feed.Verify(t.Context(), target)
			if reason, _ := ReasonOf(err); reason != tc.reason || PassedOverBySignedData(err) != tc.passed {
				t.Errorf("Verify = %v, passed over = %t, want %s and %t", err, PassedOverBySignedData(err), tc.reason, tc.passed)
			}
		})
	}
}

func TestPassedOverBySignedData(t *testing.T) {
	digest := release.DigestBytes([]byte("revoked"))
	revoked := checkCandidatePreconditions(
		targetCandidate{target: release.Target{Hashes: map[string]string{release.HashSHA256: digest.Hex()}}},
		release.RevocationList{Revoked: []release.Revocation{{Digest: digest}}},
	)
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"no error":          {nil, false},
		"no refusal":        {fs.ErrNotExist, false},
		"a bare refusal":    {refuse(ReasonHeld, "held", nil), false},
		"revoked":           {revoked, true},
		"a wrapped refusal": {fmt.Errorf("verify: %w", refuseBySignedData(ReasonUpdaterTooOld, "old", errors.New("cause"))), true},
	} {
		if got := PassedOverBySignedData(tc.err); got != tc.want {
			t.Errorf("%s: passed over = %t, want %t", name, got, tc.want)
		}
	}
}
