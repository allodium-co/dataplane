package releaseverifier

import "github.com/allodium-co/dataplane/internal/releasetrust"

func (v *Verifier) diffOptionsFor(version string) DiffOptions {
	opts := v.cfg.Diff
	installed, known := v.install.Known()
	opts.MissingIsDrift = known && sameRelease(version, installed.Version)
	return opts
}

func compareRunning(a, b string) int {
	verA, errA := releasetrust.ParseRunningVersion(a)
	verB, errB := releasetrust.ParseRunningVersion(b)
	if errA != nil || errB != nil {
		return 0
	}
	return releasetrust.CompareSemVer(verA, verB)
}

func sameRelease(a, b string) bool {
	verA, errA := releasetrust.ParseRunningVersion(a)
	verB, errB := releasetrust.ParseRunningVersion(b)
	return errA == nil && errB == nil && releasetrust.CompareSemVer(verA, verB) == 0
}
