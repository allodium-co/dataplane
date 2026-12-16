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
	if !v.runningWorkloadsConfirm(ctx, applied) {
		return UnknownInstall()
	}
	v.status.applied = &applied
	if applied.RootFingerprint != "" && applied.RootFingerprint != pinnedRootFingerprint(v.cfg.PinnedRoot) {
		return KnownInstall(InstalledRelease{Version: applied.Version, Digest: applied.Digest}, nil)
	}
	return KnownInstall(applied, nil)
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
