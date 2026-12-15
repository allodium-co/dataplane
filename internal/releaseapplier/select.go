package releaseapplier

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const maxFutureSkew = 5 * time.Minute

type work struct {
	trigger  Trigger
	version  string
	sequence int64
	digest   string
	resume   bool
}

func (w work) target() *Target {
	return &Target{Version: w.version, Digest: w.digest}
}

type selection struct {
	fresh []work
	stale []work
	other []work
}

type releaseFilter struct {
	channel        release.Channel
	policy         releaseverifier.UpdatePolicy
	releaseVersion string
	pinned         string
	maxAge         time.Duration
	now            time.Time
}

func (f releaseFilter) choose(releases []releaseverifier.Release) selection {
	var sel selection
	for _, rel := range releases {
		if !f.matches(rel.Status) || !isPromoted(rel.Status) {
			continue
		}
		candidate := work{
			trigger:  TriggerRelease,
			version:  rel.Status.Version,
			sequence: rel.Status.Sequence,
			digest:   rel.Status.Digest,
		}
		switch {
		case rel.Status.PinnedRootFingerprint != f.pinned:
			sel.other = append(sel.other, candidate)
		case f.isFresh(rel.Status):
			sel.fresh = append(sel.fresh, candidate)
		default:
			sel.stale = append(sel.stale, candidate)
		}
	}
	slices.SortFunc(sel.fresh, newestFirst)
	slices.SortFunc(sel.stale, newestFirst)
	slices.SortFunc(sel.other, newestFirst)
	return sel
}

func newestFirst(a, b work) int {
	return cmp.Or(cmp.Compare(b.sequence, a.sequence), cmp.Compare(a.digest, b.digest))
}

func (f releaseFilter) matches(status releaseverifier.ReleaseStatus) bool {
	if status.Channel != string(f.channel) || status.Version == "" || !release.Digest(status.Digest).Valid() {
		return false
	}
	return f.policy != releaseverifier.UpdatePolicyManual || status.Version == f.releaseVersion
}

func isPromoted(status releaseverifier.ReleaseStatus) bool {
	return status.Verified &&
		status.Phase == releaseverifier.PhaseAvailable &&
		status.Gate != nil && status.Gate.Promoted
}

func (f releaseFilter) isFresh(status releaseverifier.ReleaseStatus) bool {
	checked, ok := parseTime(status.LastCheckedAt)
	if !ok {
		return false
	}
	age := f.now.Sub(checked)
	return age <= f.maxAge && age >= -maxFutureSkew
}

func (s selection) newerThan(sequence int64) (work, bool) {
	if len(s.fresh) == 0 || s.fresh[0].sequence <= sequence {
		return work{}, false
	}
	return s.fresh[0], true
}

func (s selection) staleSuccessor(applied *AppliedRelease, floor int64, manual bool) (work, bool) {
	if len(s.fresh) > 0 || len(s.stale) == 0 {
		return work{}, false
	}
	candidate := s.stale[0]
	if applied != nil && candidate.digest == applied.Digest {
		return work{}, false
	}
	return candidate, manual || candidate.sequence > floor
}

func (s selection) onlyUnderAnotherRoot(applied *AppliedRelease) (work, bool) {
	if len(s.fresh)+len(s.stale) > 0 || len(s.other) == 0 {
		return work{}, false
	}
	candidate := s.other[0]
	return candidate, applied == nil || candidate.digest != applied.Digest
}

func (s *session) chooseWork(sel selection) (work, bool, error) {
	applied := s.state.Status.Applied
	if len(sel.fresh) > 0 && (applied == nil || sel.fresh[0].digest != applied.Digest) {
		return sel.fresh[0], true, nil
	}
	manual := s.cfg.Policy == releaseverifier.UpdatePolicyManual
	if stale, found := sel.staleSuccessor(applied, s.appliedSequence(), manual); found {
		return stale, false, blocked(ReasonReleaseStale, "release %s was last checked more than %s ago or in the future", stale.version, s.cfg.ReleaseMaxAge)
	}
	if other, found := sel.onlyUnderAnotherRoot(applied); found {
		return other, false, blocked(ReasonOtherPinnedRoot, "release %s was verified under another pinned root", other.version)
	}
	if op, found := s.partlyAppliedRelease(); found {
		return operationWork(op), false, blocked(ReasonOperationIncomplete, "release %s is only partly applied and no promoted release can replace it", op.Version)
	}
	facts, found := s.factsWork()
	return facts, found, nil
}

func (s *session) partlyAppliedRelease() (Operation, bool) {
	status := s.state.Status
	if status.Operation == nil {
		return Operation{}, false
	}
	return *status.Operation, status.Applied == nil || status.Operation.Digest != status.Applied.Digest
}

func (s *session) factsWork() (work, bool) {
	status := s.state.Status
	if status.Applied == nil || (status.Applied.ConfigHash == s.facts.Hash && status.Operation == nil) {
		return work{}, false
	}
	return work{
		trigger:  TriggerFacts,
		version:  status.Applied.Version,
		sequence: status.Applied.Sequence,
		digest:   status.Applied.Digest,
	}, true
}

func (s *session) appliedSequence() int64 {
	if !appliedUnderRoot(s.state.Status, s.pinned) {
		return 0
	}
	return s.state.Status.Applied.Sequence
}

func operationWork(op Operation) work {
	return work{trigger: op.Trigger, version: op.Version, sequence: op.Sequence, digest: op.Digest, resume: true}
}

func (s *session) resumableOperation() (work, bool) {
	status := s.state.Status
	if status.Operation == nil || status.Failure != nil || status.Operation.ConfigHash != s.facts.Hash {
		return work{}, false
	}
	return operationWork(*status.Operation), true
}

func (s *session) alreadyFailed(w work) bool {
	failure := s.state.Status.Failure
	if failure == nil || failure.Digest != w.digest || failure.ConfigHash != s.facts.Hash {
		return false
	}
	token := s.retryToken()
	return token == "" || token == failure.RetryToken
}

func (s *session) retryToken() string {
	return s.state.Metadata.Annotations[RetryAnnotation]
}

func (f releaseFilter) idleMessage(applied *AppliedRelease) string {
	if f.policy != releaseverifier.UpdatePolicyManual || f.releaseVersion == "" {
		return ""
	}
	if applied != nil && applied.Version == f.releaseVersion {
		return ""
	}
	return fmt.Sprintf("waiting for release %s to be verified and promoted", f.releaseVersion)
}
