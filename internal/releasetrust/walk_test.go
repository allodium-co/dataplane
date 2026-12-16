package releasetrust

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

type failingPathRepo struct {
	Repository
	failPath string
	err      error
}

func (r failingPathRepo) Fetch(ctx context.Context, relPath string, maxBytes int64) ([]byte, error) {
	if relPath == r.failPath {
		return nil, r.err
	}
	return r.Repository.Fetch(ctx, relPath, maxBytes)
}

func TestWalkRulesForPatchesMinorsUnknownInstallsAndExplicitTargets(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	t.Run("held and missing proof on newest patch stops poll with refusal populated", func(t *testing.T) {
		t.Parallel()
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.2.5", 10), true)
		repo.publish(unitManifest(release.ChannelStable, "1.2.6", 11), true)
		t127 := repo.publish(unitManifest(release.ChannelStable, "1.2.7", 12), true)
		repo.publish(unitManifest(release.ChannelStable, "1.3.0", 13), true)
		repo.placeListedHold(t127.Digest(), signedHold(t, repo, t127.Digest(), now))
		repo.resignOnline(repo.targetKeys[:2])
		delete(repo.files, "targets/"+t127.Custom.SigsumProof)

		res, err := Verify(t.Context(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.2.5",
			Now:            func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonMissingLogProof {
			t.Fatalf("Verify = %v, want %s", err, ReasonMissingLogProof)
		}
		if len(res.Refusals) != 1 || res.Refusals[0].Target.Custom.Version != "1.2.7" {
			t.Fatalf("refusals = %+v, want [1.2.7]", res.Refusals)
		}
	})

	t.Run("approved older patch survives unproven hold on newest patch", func(t *testing.T) {
		t.Parallel()
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.2.5", 10), true)
		t126 := repo.publish(unitManifest(release.ChannelStable, "1.2.6", 11), true)
		t127 := repo.publish(unitManifest(release.ChannelStable, "1.2.7", 12), true)
		holdPath, err := HoldPath(t127.Digest())
		if err != nil {
			t.Fatal(err)
		}
		repo.files[holdPath] = bytes.Repeat([]byte(" "), maxHoldBytes+1)

		res, err := Verify(t.Context(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.2.5",
			Approved:       []release.Digest{t126.Digest()},
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if len(res.Candidates) != 1 || res.Candidates[0].Manifest.Version != "1.2.6" {
			t.Fatalf("candidates = %+v, want [1.2.6]", res.Candidates)
		}
		if res.PatchWalkEnded != "1.2.7" || res.NewestPatch != t127.Digest() {
			t.Fatalf("PatchWalkEnded=%q NewestPatch=%s, want 1.2.7 / %s", res.PatchWalkEnded, res.NewestPatch, t127.Digest())
		}
	})

	t.Run("higher minor walks past listed hold and stops at file fault", func(t *testing.T) {
		t.Parallel()
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.2.5", 10), true)
		repo.publish(unitManifest(release.ChannelStable, "1.3.0", 11), true)
		t131 := repo.publish(unitManifest(release.ChannelStable, "1.3.1", 12), true)
		t132 := repo.publish(unitManifest(release.ChannelStable, "1.3.2", 13), true)
		repo.placeListedHold(t132.Digest(), signedHold(t, repo, t132.Digest(), now))
		repo.resignOnline(repo.targetKeys[:2])

		res, err := Verify(t.Context(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.2.5",
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if res.NextMinor == nil || res.NextMinor.Manifest.Version != "1.3.1" {
			t.Fatalf("NextMinor = %+v, want 1.3.1", res.NextMinor)
		}

		delete(repo.files, "targets/"+t131.Custom.SigsumProof)
		res, err = Verify(t.Context(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.2.5",
			Now:            func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonHeld {
			t.Fatalf("Verify = %v, want %s", err, ReasonHeld)
		}
		var refused []string
		for _, r := range res.Refusals {
			refused = append(refused, r.Target.Custom.Version)
		}
		if !slices.Equal(refused, []string{"1.3.2", "1.3.1"}) {
			t.Fatalf("refused = %v, want [1.3.2 1.3.1] (1.3.0 must not be tried)", refused)
		}
	})

	t.Run("no known running version does not walk down and stops on file fault on newest", func(t *testing.T) {
		t.Parallel()
		repo := newUnitRepo(t, now)
		t126 := repo.publish(unitManifest(release.ChannelStable, "1.2.6", 11), true)
		t127 := repo.publish(unitManifest(release.ChannelStable, "1.2.7", 12), true)
		repo.placeListedHold(t127.Digest(), signedHold(t, repo, t127.Digest(), now))
		repo.resignOnline(repo.targetKeys[:2])

		res, err := Verify(t.Context(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonHeld {
			t.Fatalf("Verify = %v, want %s (no walk down without running version)", err, ReasonHeld)
		}
		if len(res.Refusals) != 1 || res.Refusals[0].Target.Custom.Version != "1.2.7" {
			t.Fatalf("refusals = %+v, want [1.2.7]", res.Refusals)
		}

		res, err = Verify(t.Context(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Approved:   []release.Digest{t126.Digest()},
			Now:        func() time.Time { return now },
		})
		if err != nil || len(res.Candidates) != 1 || res.Candidates[0].Manifest.Version != "1.2.6" {
			t.Fatalf("approved 1.2.6 beside held 1.2.7 = (%+v, %v), want [1.2.6]", res.Candidates, err)
		}

		delete(repo.files, "targets/"+t127.Custom.SigsumProof)
		res, err = Verify(t.Context(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Approved:   []release.Digest{t126.Digest()},
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonMissingLogProof {
			t.Fatalf("file fault on newest without running version = %v, want %s", err, ReasonMissingLogProof)
		}
		if len(res.Refusals) != 1 || res.Refusals[0].Target.Custom.Version != "1.2.7" {
			t.Fatalf("refusals = %+v, want [1.2.7]", res.Refusals)
		}
	})

	t.Run("transport error on any target returns empty refusals", func(t *testing.T) {
		t.Parallel()
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.2.5", 10), true)
		repo.publish(unitManifest(release.ChannelStable, "1.2.6", 11), true)
		t130 := repo.publish(unitManifest(release.ChannelStable, "1.3.0", 12), true)
		t131 := repo.publish(unitManifest(release.ChannelStable, "1.3.1", 13), true)
		repo.placeListedHold(t131.Digest(), signedHold(t, repo, t131.Digest(), now))
		repo.resignOnline(repo.targetKeys[:2])

		for name, failPath := range map[string]string{
			"patch walk":  "targets/releases/stable/1.2.6.json.proof",
			"minor walk":  "targets/" + t130.Custom.SigsumProof,
			"extra check": "targets/releases/stable/1.3.0.json.proof",
		} {
			t.Run(name, func(t *testing.T) {
				req := Request{
					PinnedRoot:     repo.pinnedRoot,
					Channel:        release.ChannelStable,
					RunningVersion: "1.2.5",
					Now:            func() time.Time { return now },
				}
				if name == "extra check" {
					req.RunningVersion = ""
					req.Approved = []release.Digest{t130.Digest()}
				}
				feed := failingPathRepo{Repository: repo.fsRepo(), failPath: failPath, err: errors.New("connection reset")}
				res, err := Verify(t.Context(), feed, req)
				if !FeedUnreachable(err) {
					t.Fatalf("Verify = %v, want unreachable", err)
				}
				if len(res.Refusals) != 0 {
					t.Fatalf("refusals = %+v, want empty on transport error", res.Refusals)
				}
			})
		}
	})

	t.Run("explicit target populates refusals on release fault and empty on transport", func(t *testing.T) {
		t.Parallel()
		repo := newUnitRepo(t, now)
		t126 := repo.publish(unitManifest(release.ChannelStable, "1.2.6", 11), true)
		delete(repo.files, "targets/"+t126.Custom.SigsumProof)

		res, err := Verify(t.Context(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			TargetPath: t126.Path,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonMissingLogProof {
			t.Fatalf("Verify = %v, want %s", err, ReasonMissingLogProof)
		}
		if len(res.Refusals) != 1 || res.Refusals[0].Target.Custom.Version != "1.2.6" {
			t.Fatalf("refusals = %+v, want [1.2.6]", res.Refusals)
		}

		feed := failingPathRepo{Repository: repo.fsRepo(), failPath: "targets/" + t126.Custom.SigsumProof, err: errors.New("timeout")}
		res, err = Verify(t.Context(), feed, Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			TargetPath: t126.Path,
			Now:        func() time.Time { return now },
		})
		if !FeedUnreachable(err) || len(res.Refusals) != 0 {
			t.Fatalf("transport explicit = (%+v, %v), want unreachable with empty refusals", res.Refusals, err)
		}
	})
}
