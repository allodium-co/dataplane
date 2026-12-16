package releasetrust

import (
	"errors"
	"fmt"

	"github.com/allodium-co/contract/release"
)

type Reason string

const (
	ReasonStale                  Reason = "stale"
	ReasonInsufficientSignatures Reason = "insufficient_signatures"
	ReasonTampered               Reason = "tampered"
	ReasonRollback               Reason = "rollback"
	ReasonMissingLogProof        Reason = "missing_log_proof"
	ReasonInvalidLogProof        Reason = "invalid_log_proof"
	ReasonBrokenRootChain        Reason = "broken_root_chain"
	ReasonRevoked                Reason = "revoked"
	ReasonInvalidRevocationList  Reason = "invalid_revocation_list"
	ReasonHeld                   Reason = "held"
	ReasonInvalidHoldsIndex      Reason = "invalid_holds_index"
	ReasonUpdaterTooOld          Reason = "updater_too_old"
	ReasonInvalidManifest        Reason = "invalid_manifest"
	ReasonUnmappedNamespace      Reason = "unmapped_namespace"
	ReasonNoRelease              Reason = "no_release"
	ReasonRepositoryUnavailable  Reason = "repository_unavailable"
)

type RefusalError struct {
	Reason Reason
	Detail string
	Hold   *Hold
	Digest release.Digest
	Cause  error

	StatedBySignedData bool
}

type Warning struct {
	Reason Reason
	Detail string
	Cause  error
}

func (e *RefusalError) Error() string {
	if e.Detail != "" && e.Cause != nil {
		return fmt.Sprintf("release refused (%s): %s: %v", e.Reason, e.Detail, e.Cause)
	}
	if e.Detail != "" {
		return fmt.Sprintf("release refused (%s): %s", e.Reason, e.Detail)
	}
	if e.Cause != nil {
		return fmt.Sprintf("release refused (%s): %v", e.Reason, e.Cause)
	}
	return fmt.Sprintf("release refused (%s)", e.Reason)
}

func (e *RefusalError) Unwrap() error {
	return e.Cause
}

func refuse(reason Reason, detail string, cause error) error {
	return &RefusalError{
		Reason: reason,
		Detail: detail,
		Cause:  cause,
	}
}

func refuseBySignedData(reason Reason, detail string, cause error) error {
	return &RefusalError{
		Reason:             reason,
		Detail:             detail,
		Cause:              cause,
		StatedBySignedData: true,
	}
}

func PassedOverBySignedData(err error) bool {
	var r *RefusalError
	return errors.As(err, &r) && r.StatedBySignedData
}

func ReasonOf(err error) (Reason, bool) {
	var r *RefusalError
	if errors.As(err, &r) {
		return r.Reason, true
	}
	return "", false
}

func IsStale(err error) bool {
	reason, ok := ReasonOf(err)
	return ok && reason == ReasonStale
}
