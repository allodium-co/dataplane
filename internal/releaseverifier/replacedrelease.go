package releaseverifier

import (
	"cmp"
	"context"
	"fmt"
	"reflect"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type replacement struct {
	installed releasetrust.SemVer
	sequence  int64
	next      string
	offered   []release.Digest
}

func (v *Verifier) markReplaced(ctx context.Context, res releasetrust.Result) error {
	r, ok := v.replacementAfter(res.RunningSequence)
	if !ok {
		return nil
	}
	r.next = newestHigherMinor(r.installed, res.Candidates)
	for _, cand := range res.Candidates {
		r.offered = append(r.offered, cand.Digest)
	}
	return v.replaceStored(ctx, r, PhaseAvailable, PhaseBlocked, PhaseReplaced)
}

func (v *Verifier) markReplacedWithoutCandidates(ctx context.Context) error {
	installed, _ := v.install.Known()
	r, ok := v.replacementAfter(installed.Sequence)
	if !ok || v.knownRevoked(installed.Digest) {
		return nil
	}
	return v.replaceStored(ctx, r, PhaseAvailable, PhaseBlocked)
}

func (v *Verifier) knownRevoked(digest release.Digest) bool {
	return v.state.RevocationList != nil && v.state.RevocationList.IsRevoked(digest)
}

func (v *Verifier) replacementAfter(sequence int64) (replacement, bool) {
	installed, known := v.install.Known()
	if !known || sequence <= 0 || v.store == nil {
		return replacement{}, false
	}
	version, err := releasetrust.ParseRunningVersion(installed.Version)
	return replacement{installed: version, sequence: sequence}, err == nil
}

func newestHigherMinor(installed releasetrust.SemVer, candidates []releasetrust.Candidate) string {
	newest := installed
	for _, cand := range candidates {
		version, err := releasetrust.ParseSemVer(cand.Manifest.Version)
		if err != nil || releasetrust.SameMinor(installed, version) {
			continue
		}
		if releasetrust.CompareSemVer(version, newest) > 0 {
			newest = version
		}
	}
	if newest == installed {
		return ""
	}
	return newest.String()
}

func (v *Verifier) replaceStored(ctx context.Context, r replacement, phases ...Phase) error {
	items, err := v.store.List(ctx)
	if err != nil {
		return fmt.Errorf("list releases to mark as replaced: %w", err)
	}
	for _, item := range items {
		if !v.isReplacedBy(item, r, phases) {
			continue
		}
		replaced := r.apply(item)
		if reflect.DeepEqual(replaced.Status, item.Status) {
			continue
		}
		if _, err := v.store.Upsert(ctx, replaced); err != nil {
			return fmt.Errorf("mark release %s as replaced: %w", item.Metadata.Name, err)
		}
	}
	return nil
}

func (v *Verifier) isReplacedBy(item Release, r replacement, phases []Phase) bool {
	return slices.Contains(phases, item.Status.Phase) &&
		item.Spec.Channel == string(v.cfg.Channel) &&
		item.Status.Sequence > 0 && item.Status.Sequence < r.sequence &&
		!slices.Contains(r.offered, release.Digest(item.Status.Digest)) &&
		!verifiedUnderAnotherPinnedRoot(item.Status, pinnedRootFingerprint(v.cfg.PinnedRoot))
}

func (r replacement) apply(item Release) Release {
	item.Status.Phase = PhaseReplaced
	item.Status.Reason = ""
	item.Status.ReplacedBy, item.Status.Message = r.explain(item.Status.Version)
	if item.Status.Gate != nil {
		gate := *item.Status.Gate
		gate.Promoted = false
		gate.WaitingFor = nil
		item.Status.Gate = &gate
	}
	return item
}

func (r replacement) explain(version string) (string, string) {
	if stored, err := releasetrust.ParseSemVer(version); err == nil && releasetrust.CompareSemVer(stored, r.installed) <= 0 {
		return r.installed.String(), fmt.Sprintf("release %s is replaced by release %s, which is installed", version, r.installed)
	}
	if r.next == "" {
		return "", fmt.Sprintf("release %s was published before release %s, which is installed; no later release replaces it yet", version, r.installed)
	}
	return r.next, fmt.Sprintf("release %s was published before release %s, which is installed; install %s instead", version, r.installed, r.next)
}

type settledReplacements map[release.Digest]bool

func (v *Verifier) settledReplacements(ctx context.Context, runningSequence int64) (settledReplacements, error) {
	if v.store == nil || v.install.Fresh() || runningSequence > 0 {
		return nil, nil
	}
	items, err := v.store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list replaced releases: %w", err)
	}
	settled := make(settledReplacements)
	for _, item := range items {
		if v.isSettledReplacement(item) {
			settled[release.Digest(item.Status.Digest)] = true
		}
	}
	return settled, nil
}

func (v *Verifier) isSettledReplacement(item Release) bool {
	return item.Status.Phase == PhaseReplaced &&
		!verifiedUnderAnotherPinnedRoot(item.Status, pinnedRootFingerprint(v.cfg.PinnedRoot))
}

func (s settledReplacements) without(candidates []releasetrust.Candidate) []releasetrust.Candidate {
	var open []releasetrust.Candidate
	for _, cand := range candidates {
		if !s[cand.Digest] {
			open = append(open, cand)
		}
	}
	return open
}

func replacedRefusal(rel Release) error {
	return fmt.Errorf("release %s cannot be approved, replaced by %s: %s",
		rel.Metadata.Name, cmp.Or(rel.Status.ReplacedBy, "no later release yet"), rel.Status.Message)
}

func offeredDigests(candidates []releasetrust.Candidate) []release.Digest {
	digests := make([]release.Digest, 0, len(candidates))
	for _, cand := range candidates {
		digests = append(digests, cand.Digest)
	}
	return digests
}

func (v *Verifier) withdrawStalePromotions(ctx context.Context, offered []release.Digest) error {
	if v.store == nil {
		return nil
	}
	items, err := v.store.List(ctx)
	if err != nil {
		return fmt.Errorf("list releases to withdraw stale promotions: %w", err)
	}
	for _, item := range items {
		if !v.isStalePromotion(item, offered) {
			continue
		}
		if _, err := v.store.Upsert(ctx, withdrawPromotion(item)); err != nil {
			return fmt.Errorf("withdraw stale promotion on release %s: %w", item.Metadata.Name, err)
		}
	}
	return nil
}

func (v *Verifier) isStalePromotion(item Release, offered []release.Digest) bool {
	if item.Status.Gate == nil || !item.Status.Gate.Promoted {
		return false
	}
	if cmp.Or(item.Spec.Channel, item.Status.Channel) != string(v.cfg.Channel) {
		return false
	}
	if verifiedUnderAnotherPinnedRoot(item.Status, pinnedRootFingerprint(v.cfg.PinnedRoot)) {
		return false
	}
	if slices.Contains(offered, release.Digest(item.Status.Digest)) {
		return false
	}
	return !v.isInstalledRelease(item)
}

func (v *Verifier) isInstalledRelease(item Release) bool {
	installed, known := v.install.Known()
	if !known {
		return false
	}
	if installed.Digest != "" {
		return release.Digest(item.Status.Digest) == installed.Digest
	}
	return installed.Version != "" && item.Status.Version == installed.Version
}

func withdrawPromotion(item Release) Release {
	gate := *item.Status.Gate
	gate.Promoted = false
	gate.WaitingFor = nil
	item.Status.Gate = &gate
	item.Status.Message = fmt.Sprintf("release %s is no longer offered by the latest check of the feed", item.Status.Version)
	return item
}
