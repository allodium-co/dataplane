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

func (v *Verifier) withoutSettledReplacements(ctx context.Context, res releasetrust.Result) (releasetrust.Result, error) {
	if v.store == nil || v.install.Fresh() || res.RunningSequence > 0 {
		return res, nil
	}
	var open []releasetrust.Candidate
	for _, cand := range res.Candidates {
		stored, found, err := v.store.Get(ctx, ReleaseObjectName(cand.Manifest.Version))
		if err != nil {
			return releasetrust.Result{}, err
		}
		if !found || !v.isSettledReplacement(stored, cand) {
			open = append(open, cand)
		}
	}
	res.Candidates = open
	return res, nil
}

func (v *Verifier) isSettledReplacement(stored Release, cand releasetrust.Candidate) bool {
	return stored.Status.Phase == PhaseReplaced &&
		stored.Status.Digest == string(cand.Digest) &&
		!verifiedUnderAnotherPinnedRoot(stored.Status, pinnedRootFingerprint(v.cfg.PinnedRoot))
}

func replacedRefusal(rel Release) error {
	return fmt.Errorf("release %s cannot be approved, replaced by %s: %s",
		rel.Metadata.Name, cmp.Or(rel.Status.ReplacedBy, "no later release yet"), rel.Status.Message)
}
