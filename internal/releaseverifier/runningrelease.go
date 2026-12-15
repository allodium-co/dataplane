package releaseverifier

import "github.com/allodium-co/dataplane/internal/releasetrust"

func (v *Verifier) diffOptionsFor(version string) DiffOptions {
	opts := v.cfg.Diff
	opts.MissingIsDrift = sameRelease(version, v.cfg.RunningVersion)
	return opts
}

func sameRelease(a, b string) bool {
	verA, errA := releasetrust.ParseRunningVersion(a)
	verB, errB := releasetrust.ParseRunningVersion(b)
	return errA == nil && errB == nil && releasetrust.CompareSemVer(verA, verB) == 0
}
