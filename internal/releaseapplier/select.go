package releaseapplier

import (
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
	promoted bool
}

func (w work) target() *Target {
	return &Target{Version: w.version, Digest: w.digest}
}

type selection struct {
	fresh []work
	stale []work
	other []work

	whyNamedIsBlocked string
}

type releaseFilter struct {
	channel        release.Channel
	policy         releaseverifier.UpdatePolicy
	freshInstall   bool
	releaseVersion string
	pinned         string
	maxAge         time.Duration
	now            time.Time
}

func (f releaseFilter) choose(releases []releaseverifier.Release) selection {
	sel := selection{whyNamedIsBlocked: f.whyNamedIsBlocked(releases)}
	for _, rel := range releases {
		if !f.matches(rel.Status) || !isPromoted(rel.Status) {
			continue
		}
		candidate := work{
			trigger:  TriggerRelease,
			version:  rel.Status.Version,
			sequence: rel.Status.Sequence,
			digest:   rel.Status.Digest,
			promoted: true,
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

func (f releaseFilter) whyNamedIsBlocked(releases []releaseverifier.Release) string {
	named := slices.IndexFunc(releases, func(rel releaseverifier.Release) bool {
		return f.matches(rel.Status) && rel.Status.Version == f.releaseVersion &&
			rel.Status.Phase == releaseverifier.PhaseBlocked && rel.Status.PinnedRootFingerprint == f.pinned
	})
	if named < 0 {
		return ""
	}
	return releases[named].Status.Message
}

func (f releaseFilter) matches(status releaseverifier.ReleaseStatus) bool {
	if status.Channel != string(f.channel) || status.Version == "" || !release.Digest(status.Digest).Valid() {
		return false
	}
	return !f.onlyReleaseVersion() || status.Version == f.releaseVersion
}

func (f releaseFilter) onlyReleaseVersion() bool {
	return f.freshInstall || f.policy == releaseverifier.UpdatePolicyManual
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

func (s *session) workWithoutCandidates(sel selection) (work, bool, error) {
	applied := s.state.Status.Applied
	manual := s.cfg.Policy == releaseverifier.UpdatePolicyManual
	if stale, found := sel.staleSuccessor(applied, s.appliedSequence(), manual); found {
		return stale, false, blocked(ReasonReleaseStale, "release %s was last checked more than %s ago or in the future", stale.version, s.cfg.ReleaseMaxAge)
	}
	if other, found := sel.onlyUnderAnotherRoot(applied); found {
		return other, false, blocked(ReasonOtherPinnedRoot, "release %s was verified under another pinned root", other.version)
	}
	if op, found := s.partlyAppliedRelease(); found {
		return operationWork(op), false, s.nothingCompletes(op)
	}
	facts, found := s.factsWork()
	return facts, found, nil
}

func (s *session) nothingCompletes(op Operation) error {
	if s.abandonedFirstInstall(op) {
		return blocked(ReasonOperationIncomplete, "release %s is only partly applied: set release_version to it or to a newer promoted release", op.Version)
	}
	return blocked(ReasonOperationIncomplete, "release %s is only partly applied and no promoted release can replace it", op.Version)
}

func (s *session) abandonedFirstInstall(op Operation) bool {
	return s.state.Status.Applied == nil && op.Version != s.cfg.ReleaseVersion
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
	return s.appliedWork(), true
}

func (s *session) appliedWork() work {
	applied := s.state.Status.Applied
	return work{trigger: TriggerFacts, version: applied.Version, sequence: applied.Sequence, digest: applied.Digest}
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
	if status.Operation == nil || status.Failure != nil || status.Operation.ConfigHash != s.facts.Hash || s.abandonedFirstInstall(*status.Operation) {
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

func (f releaseFilter) idleMessage(applied *AppliedRelease, whyBlocked string) string {
	if f.freshInstall && f.releaseVersion == "" {
		return "nothing is installed yet: set release_version to the release to install first"
	}
	if !f.onlyReleaseVersion() || f.releaseVersion == "" {
		return ""
	}
	if applied != nil && applied.Version == f.releaseVersion {
		return ""
	}
	return joinSentences(fmt.Sprintf("waiting for release %s to be verified and promoted", f.releaseVersion), whyBlocked)
}
