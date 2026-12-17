package releaseapplier

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const sentenceSeparator = ". "

const (
	ReasonInstallConfigInvalid  = "install_config_invalid"
	ReasonHandoffNotReady       = "handoff_not_ready"
	ReasonOtherPinnedRoot       = "other_pinned_root"
	ReasonReleaseStale          = "release_stale"
	ReasonOperationIncomplete   = "operation_incomplete"
	ReasonVerificationFailed    = "verification_failed"
	ReasonDigestMismatch        = "digest_mismatch"
	ReasonSigsumNotRequired     = "sigsum_not_required"
	ReasonNotPromoted           = "not_promoted"
	ReasonApprovalMissing       = "approval_missing"
	ReasonCosignatureMissing    = "cosignature_missing"
	ReasonRequirementsUnmet     = "requirements_unmet"
	ReasonRequiresVersion       = "requires_version"
	ReasonRenderFailed          = "render_failed"
	ReasonObjectRefused         = "object_refused"
	ReasonImageNotAllowed       = "image_not_allowed"
	ReasonNotAdopted            = "not_adopted"
	ReasonNotAdoptable          = "not_adoptable"
	ReasonWriteRefused          = "write_refused"
	ReasonTrustRecordUnreadable = "trust_record_unreadable"
	ReasonRecordContradicted    = "record_contradicted"

	ReasonPodsRefused     = "pods_refused"
	ReasonUnschedulable   = "unschedulable"
	ReasonImagePullFailed = "image_pull_failed"

	ReasonStepTimeout   = "step_timeout"
	ReasonJobFailed     = "job_failed"
	ReasonRolloutFailed = "rollout_failed"
	ReasonUnhealthy     = "unhealthy"

	ReasonPointOfNoReturn = "point_of_no_return"
	ReasonOriginNotShown  = "origin_not_shown"
	ReasonRolledBack      = "rolled_back"
	ReasonRollbackFailed  = "rollback_failed"
)

type outcomeKind int

const (
	kindByPhase outcomeKind = iota
	kindRolledBack
	kindRollbackHalted
	kindRollbackFailed
)

type outcome struct {
	kind    outcomeKind
	phase   Phase
	reason  string
	message string
	hint    string
	target  *Target

	refusesOneRelease bool
}

type blockedError struct {
	reason  string
	message string
	hint    string

	statedBySignedData bool
}

func (e *blockedError) Error() string {
	return fmt.Sprintf("blocked (%s): %s", e.reason, e.message)
}

func blocked(reason, format string, args ...any) error {
	return &blockedError{reason: reason, message: fmt.Sprintf(format, args...)}
}

type stepError struct {
	reason  string
	message string
}

func (e *stepError) Error() string {
	return fmt.Sprintf("step failed (%s): %s", e.reason, e.message)
}

func stepFailed(reason, format string, args ...any) error {
	return &stepError{reason: reason, message: fmt.Sprintf(format, args...)}
}

func (s *session) statusMessage(message, hint string) string {
	tail := joinSentences(s.unneededResetNotice(), hint)
	if tail == "" {
		return truncateMessage(message)
	}
	room := maxMessageLen - len(sentenceSeparator) - len(tail)
	return joinSentences(strings.ToValidUTF8(message[:min(len(message), room)], ""), tail)
}

func joinSentences(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(part string) bool { return part == "" }), sentenceSeparator)
}

func blockedOutcome(err error, target *Target) (outcome, error) {
	var block *blockedError
	if errors.As(err, &block) {
		return outcome{phase: PhaseBlocked, reason: block.reason, message: block.message, hint: block.hint, target: target}, nil
	}
	var refused *WriteRefusedError
	if errors.As(err, &refused) {
		return outcome{phase: PhaseBlocked, reason: ReasonWriteRefused, message: refused.Error(), target: target}, nil
	}
	return outcome{}, err
}

func refusedBeforeBegin(cause error, target *Target) (outcome, error) {
	result, err := blockedOutcome(cause, target)
	result.refusesOneRelease = slices.Contains(reasonsAboutOneRelease, result.reason) || isStatedBySignedData(cause)
	return result, err
}

func isStatedBySignedData(err error) bool {
	var refusal *blockedError
	return errors.As(err, &refusal) && refusal.statedBySignedData
}
