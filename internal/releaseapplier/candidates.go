package releaseapplier

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

var reasonsAboutOneRelease = []string{
	ReasonApprovalMissing,
	ReasonCosignatureMissing,
	ReasonRequirementsUnmet,
	ReasonRequiresVersion,
	ReasonOperationIncomplete,
	ReasonPointOfNoReturn,
	string(releasetrust.ReasonHeld),
	string(releasetrust.ReasonRevoked),
	string(releasetrust.ReasonUpdaterTooOld),
}

func newestFirst(a, b work) int {
	return cmp.Or(
		compareVersions(b.version, a.version),
		cmp.Compare(b.sequence, a.sequence),
		cmp.Compare(a.digest, b.digest),
	)
}

func compareVersions(a, b string) int {
	return releasetrust.CompareSemVer(unparseableLowest(a), unparseableLowest(b))
}

func unparseableLowest(raw string) releasetrust.SemVer {
	version, err := releasetrust.ParseSemVer(raw)
	if err != nil {
		return releasetrust.SemVer{Major: -1}
	}
	return version
}

func (w work) isNewerThan(version string, sequence int64) bool {
	return w.sequence > sequence && compareVersions(w.version, version) >= 0
}

func (v verifiedRelease) work() work {
	return work{version: v.manifest.Version, sequence: v.manifest.Sequence, digest: v.digest}
}

func (s *session) candidates(sel selection) []work {
	return slices.DeleteFunc(slices.Clone(sel.fresh), s.behindApplied)
}

func (s *session) behindApplied(w work) bool {
	applied := s.state.Status.Applied
	if applied == nil {
		return false
	}
	if w.digest == applied.Digest {
		return true
	}
	if s.cfg.Policy == releaseverifier.UpdatePolicyManual {
		return false
	}
	if !appliedUnderRoot(s.state.Status, s.pinned) {
		return s.isBelowAppliedVersion(w)
	}
	return !w.isNewerThan(applied.Version, applied.Sequence)
}

func (s *session) earlierReplacements(sel selection) []work {
	status := s.state.Status
	if s.cfg.Policy == releaseverifier.UpdatePolicyManual || !appliedUnderRoot(status, s.pinned) {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(sel.fresh), func(w work) bool {
		return w.digest == status.Applied.Digest ||
			w.sequence > status.Applied.Sequence ||
			compareVersions(w.version, status.Applied.Version) < 0
	})
}

func (s *session) installEarlierReplacement(ctx context.Context, sel selection) (outcome, bool, error) {
	replacements := slices.DeleteFunc(s.earlierReplacements(sel), func(w work) bool {
		return s.refusedAsRollback(ctx, w)
	})
	if len(replacements) == 0 {
		return outcome{}, false, nil
	}
	result, err := s.installPromoted(ctx, replacements)
	return result, true, err
}

func (s *session) refusedAsRollback(ctx context.Context, w work) bool {
	_, err := s.verify(ctx, w)
	var refusal *blockedError
	if !errors.As(err, &refusal) || refusal.reason != string(releasetrust.ReasonRollback) {
		return false
	}
	s.feedRead = false
	return true
}

func (s *session) replacementsFor(unfinished work, sel selection) []work {
	return slices.DeleteFunc(slices.Concat(s.candidates(sel), s.earlierReplacements(sel)), func(w work) bool {
		return w.sequence <= unfinished.sequence || s.guardHalfInstalled(w) != nil
	})
}

func (s *session) tryInOrder(ctx context.Context, candidates []work) (outcome, error) {
	var newest outcome
	for i, candidate := range candidates {
		if s.alreadyFailed(candidate) {
			return s.failedOutcome(), nil
		}
		result, err := s.execute(ctx, candidate)
		if err != nil || !result.refusesOneRelease {
			return result, err
		}
		if i == 0 {
			newest = result
		}
	}
	return newest, nil
}

func (s *session) guardHalfInstalled(w work) error {
	op, partial := s.halfInstalledRelease()
	if !partial || w.digest == op.Digest {
		return nil
	}
	if !operationUnderRoot(s.state.Status, op, s.pinned) {
		return blocked(ReasonOperationIncomplete, "release %s is half-installed under another pinned root, so release %s is refused: only %s itself (%s) may be installed until it is complete", op.Version, w.version, op.Version, op.Digest)
	}
	if !w.isNewerThan(op.Version, op.Sequence) {
		return blocked(ReasonOperationIncomplete, "release %s is half-installed, so release %s is refused: an older release is never installed over a half-installed newer one", op.Version, w.version)
	}
	return nil
}

func (s *session) halfInstalledRelease() (Operation, bool) {
	rollback := s.state.Status.Rollback
	if rollback == nil || !s.rollbackInFlight() {
		return s.partlyAppliedRelease()
	}
	return Operation{
		Version:         rollback.Version,
		Sequence:        rollback.Sequence,
		Digest:          rollback.Digest,
		RootFingerprint: rollback.RootFingerprint,
	}, true
}

func operationUnderRoot(status PlatformStatus, op Operation, pinned string) bool {
	status.Applied = &AppliedRelease{RootFingerprint: op.RootFingerprint}
	return appliedUnderRoot(status, pinned)
}
