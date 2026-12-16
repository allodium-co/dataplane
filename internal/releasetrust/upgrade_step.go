package releasetrust

import "github.com/allodium-co/contract/release"

func HighestFromVersion(migrations []release.Migration) string {
	highest := ""
	for _, migration := range migrations {
		if candidate := migration.RequiresFromVersion; candidate != "" && !VersionMeets(highest, candidate) {
			highest = candidate
		}
	}
	return highest
}

func VersionMeets(have, needed string) bool {
	got, errGot := ParseRunningVersion(have)
	want, errWant := ParseSemVer(needed)
	return errGot == nil && errWant == nil && CompareSemVer(got, want) >= 0
}

func NeedsEarlierRelease(manifest release.Manifest) bool {
	return manifest.Requires.UpgradeFromSequence > 0 || HighestFromVersion(manifest.Migrations) != ""
}

func LeadsTo(version string, sequence int64, next release.Manifest) bool {
	if sequence >= next.Sequence || sequence < next.Requires.UpgradeFromSequence {
		return false
	}
	from := HighestFromVersion(next.Migrations)
	return !VersionMeets(version, next.Version) && (from == "" || VersionMeets(version, from))
}
