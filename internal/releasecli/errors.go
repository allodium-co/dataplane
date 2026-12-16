package releasecli

import "errors"

var (
	ErrHardwareSignerRequired = errors.New("signing requires a hardware token (PIV); software keys are refused unless the root is marked dev or staging")
	ErrRepositoryInitialized  = errors.New("repository is already initialized; change its root with root rotate, or initialize an empty directory")
	ErrEnvironmentLoosened    = errors.New("a root environment can only be tightened (dev to staging to production)")
	ErrUnauthorizedKey        = errors.New("signing key is not authorized for this role")
	ErrInvalidThreshold       = errors.New("invalid role threshold")
	ErrKeyReuseAcrossRoles    = errors.New("root, targets, and online roles must use distinct keys")
	ErrReturningKey           = errors.New("an online key that was replaced cannot come back; use a new key")
	ErrMissingSigsumPolicy    = errors.New("root metadata does not contain a sigsum policy")
	ErrMissingSigsumProof     = errors.New("manifest is missing a required sigsum proof")
	ErrInvalidSigsumProof     = errors.New("sigsum proof verification failed")
	ErrInvalidHold            = errors.New("invalid hold")
	ErrInvalidHoldsIndex      = errors.New("invalid holds index")
	ErrInvalidRevocation      = errors.New("invalid revocation envelope")
	ErrRevocationsNotCovered  = errors.New("the snapshot does not cover the revocation list")
	ErrStaleMetadata          = errors.New("TUF metadata is expired (stale)")
	ErrSequenceRegression     = errors.New("release sequence must be greater than existing releases")
	ErrBreaksOlderUpdaters    = errors.New("an older updater would reject the whole channel instead of only this release")
	ErrStrandedRelease        = errors.New("installs could never reach a release that needs an earlier one")
	ErrDuplicateRelease       = errors.New("release target already exists")
	ErrPIVUnavailable         = errors.New("PIV hardware signing is unavailable")
	ErrPIVKeyNotFound         = errors.New("no matching YubiKey PIV token found")
)
