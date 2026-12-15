package releaseapplier

import (
	"errors"
	"fmt"
	"slices"
)

const (
	ReasonInstallConfigInvalid = "install_config_invalid"
	ReasonHandoffNotReady      = "handoff_not_ready"
	ReasonOtherPinnedRoot      = "other_pinned_root"
	ReasonReleaseStale         = "release_stale"
	ReasonOperationIncomplete  = "operation_incomplete"
	ReasonVerificationFailed   = "verification_failed"
	ReasonDigestMismatch       = "digest_mismatch"
	ReasonSigsumNotRequired    = "sigsum_not_required"
	ReasonApprovalMissing      = "approval_missing"
	ReasonCosignatureMissing   = "cosignature_missing"
	ReasonRequirementsUnmet    = "requirements_unmet"
	ReasonRequiresVersion      = "requires_version"
	ReasonRenderFailed         = "render_failed"
	ReasonObjectRefused        = "object_refused"
	ReasonImageNotAllowed      = "image_not_allowed"
	ReasonNotAdopted           = "not_adopted"
	ReasonWriteRefused         = "write_refused"

	ReasonStepTimeout   = "step_timeout"
	ReasonJobFailed     = "job_failed"
	ReasonRolloutFailed = "rollout_failed"
)

type outcome struct {
	phase   Phase
	reason  string
	message string
	target  *Target

	refusesOneRelease bool
}

type blockedError struct {
	reason  string
	message string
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

func blockedOutcome(err error, target *Target) (outcome, error) {
	var block *blockedError
	if errors.As(err, &block) {
		return outcome{phase: PhaseBlocked, reason: block.reason, message: truncateMessage(block.message), target: target}, nil
	}
	var refused *WriteRefusedError
	if errors.As(err, &refused) {
		return outcome{phase: PhaseBlocked, reason: ReasonWriteRefused, message: truncateMessage(refused.Error()), target: target}, nil
	}
	return outcome{}, err
}

func refusedBeforeBegin(err error, target *Target) (outcome, error) {
	result, err := blockedOutcome(err, target)
	result.refusesOneRelease = slices.Contains(reasonsAboutOneRelease, result.reason)
	return result, err
}
