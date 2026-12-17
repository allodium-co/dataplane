package releaseverifier

import (
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type InstalledRelease struct {
	Version  string         `json:"version"`
	Sequence int64          `json:"sequence"`
	Digest   release.Digest `json:"digest"`

	RootFingerprint string `json:"rootFingerprint,omitempty"`
}

type Install struct {
	fresh      bool
	known      *InstalledRelease
	migrations release.Installed

	newestRunning string
}

func UnknownInstall() Install {
	return Install{}
}

func FreshInstall() Install {
	return Install{fresh: true, migrations: release.FreshInstall()}
}

func KnownInstall(rel InstalledRelease, manifest *release.Manifest) Install {
	if manifest == nil {
		return Install{known: &rel, migrations: release.UnknownInstall()}
	}
	return Install{known: &rel, migrations: release.KnownInstall(*manifest)}
}

func (i Install) withManifest(manifest *release.Manifest) Install {
	if i.known == nil {
		return i
	}
	return KnownInstall(*i.known, manifest).besideRunning(i.newestRunning)
}

func (i Install) besideRunning(newest string) Install {
	i.newestRunning = newest
	return i
}

func (i Install) runsNewerThan(version string) bool {
	return i.newestRunning != "" && compareRunning(i.newestRunning, version) > 0
}

func (i Install) Fresh() bool {
	return i.fresh
}

func (i Install) Known() (InstalledRelease, bool) {
	if i.known == nil {
		return InstalledRelease{}, false
	}
	return *i.known, true
}

func (i Install) IsPatch(version string) bool {
	rel, known := i.Known()
	if !known {
		return false
	}
	installed, errInstalled := releasetrust.ParseRunningVersion(rel.Version)
	candidate, errCandidate := releasetrust.ParseSemVer(version)
	return errInstalled == nil && errCandidate == nil && releasetrust.IsPatch(installed, candidate)
}

func ReleaseNeedsApproval(policy UpdatePolicy, installed Install, candidate release.Manifest) bool {
	if installed.runsNewerThan(candidate.Version) {
		return true
	}
	if slices.ContainsFunc(candidate.PendingMigrations(installed.migrations), CannotBeUndone) {
		return true
	}
	switch policy {
	case UpdatePolicyManual, UpdatePolicyAuto:
		return false
	case UpdatePolicyPatchAuto:
		return !installed.Fresh() && !installed.IsPatch(candidate.Version)
	default:
		return true
	}
}

func CannotBeUndone(migration release.Migration) bool {
	return migration.Class == release.MigrationIrreversible || migration.Class == release.MigrationContract
}
