package releaseverifier

import (
	"context"
	"errors"
	"log/slog"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type installStatus struct {
	applied  *InstalledRelease
	everRead bool
}

func (v *Verifier) resolveInstall(ctx context.Context) {
	v.install = v.readInstall(ctx)
	installed, _ := v.install.Known()
	v.metrics.SetRunningVersion(installed.Version)
}

func (v *Verifier) readInstall(ctx context.Context) Install {
	v.status.applied = nil
	if v.cfg.Installed == nil {
		return v.configuredInstall(UnknownInstall())
	}
	applied, found, err := v.cfg.Installed.InstalledRelease(ctx)
	switch {
	case errors.Is(err, ErrInstalledReleaseForbidden) && !v.status.everRead:
		return v.configuredInstall(UnknownInstall())
	case err != nil:
		slog.Warn("release verifier could not read the installed release", "err", err)
		return UnknownInstall()
	case !found && v.status.everRead:
		slog.Warn("release verifier no longer finds the installed release in the platform state")
		return UnknownInstall()
	case !found:
		return v.configuredInstall(FreshInstall())
	}
	return v.statusInstall(ctx, applied)
}

func (v *Verifier) statusInstall(ctx context.Context, applied InstalledRelease) Install {
	v.status.everRead = true
	if _, err := releasetrust.ParseRunningVersion(applied.Version); err != nil {
		slog.Warn("release verifier could not read the installed release", "err", err)
		return UnknownInstall()
	}
	running, err := v.readRunningWorkloads(ctx)
	if err != nil {
		slog.Warn("release verifier could not check the recorded release against what runs", "recorded", applied.Version, "err", err)
		return UnknownInstall()
	}
	if !v.confirms(ctx, running, applied) {
		slog.Warn("release verifier does not count the recorded release as installed, because the running workloads do not show it",
			"recorded", applied.Version, "running", running.versions, "updated_from", running.origins)
		return UnknownInstall()
	}
	if running.show(applied.Version) || v.alreadyLists(ctx, applied.Digest) {
		v.status.applied = &applied
	}
	return KnownInstall(v.underPinnedRoot(applied), nil).besideRunning(running.newest())
}

func (v *Verifier) underPinnedRoot(applied InstalledRelease) InstalledRelease {
	if applied.RootFingerprint != "" && applied.RootFingerprint != pinnedRootFingerprint(v.cfg.PinnedRoot) {
		return InstalledRelease{Version: applied.Version, Digest: applied.Digest}
	}
	return applied
}

func (v *Verifier) configuredInstall(otherwise Install) Install {
	if v.cfg.RunningVersion == "" {
		return otherwise
	}
	return KnownInstall(InstalledRelease{Version: v.cfg.RunningVersion, Sequence: v.cfg.CurrentSequence}, nil)
}

func (v *Verifier) approvedDigests(ctx context.Context) []release.Digest {
	if v.cfg.Approvals == nil {
		return nil
	}
	approvals, err := v.cfg.Approvals.List(ctx)
	if err != nil {
		slog.Warn("release verifier could not read the release approvals", "err", err)
		return nil
	}
	var digests []release.Digest
	for _, approval := range ApprovalsUnderPinnedRoot(approvals, pinnedRootFingerprint(v.cfg.PinnedRoot)) {
		if digest := release.Digest(approval.Spec.Digest); digest.Valid() {
			digests = append(digests, digest)
		}
	}
	return digests
}
