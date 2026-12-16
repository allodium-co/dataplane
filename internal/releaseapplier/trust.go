package releaseapplier

import (
	"context"
	"fmt"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

type verifiedRelease struct {
	manifest          release.Manifest
	digest            string
	activeRoot        string
	installedManifest *release.Manifest
}

func (s *session) verify(ctx context.Context, w work) (verifiedRelease, error) {
	path, err := release.TargetPath(s.cfg.Channel, w.version)
	if err != nil {
		return verifiedRelease{}, blocked(ReasonVerificationFailed, "release %q: %v", w.version, err)
	}
	res, err := releasetrust.Verify(ctx, s.deps.Repo, s.trustRequest(path))
	if err != nil {
		return verifiedRelease{}, trustRefusal(err)
	}
	s.trusted = res.State
	verified := verifiedRelease{
		manifest:          res.Manifest,
		digest:            string(res.Digest),
		activeRoot:        s.pinned,
		installedManifest: res.InstalledManifest,
	}
	if len(res.State.Root) > 0 {
		verified.activeRoot = string(release.DigestBytes(res.State.Root))
	}
	if err := s.checkVerified(w, verified, res.SigsumMode); err != nil {
		return verifiedRelease{}, err
	}
	s.state.Status.Floors = trackActiveRoot(s.state.Status.Floors, s.pinned, verified.activeRoot)
	return verified, nil
}

func (s *session) trustRequest(targetPath string) releasetrust.Request {
	req := releasetrust.Request{
		PinnedRoot:  s.cfg.PinnedRoot,
		MinSequence: s.cfg.MinSequence,
		Channel:     s.cfg.Channel,
		TargetPath:  targetPath,
		State:       s.trusted,
		Now:         s.cfg.Now,
	}
	req.State.LastSeenSequence = 0
	req.State.LastSeenDigest = ""
	status := s.state.Status
	if floor, found := floorFor(status.Floors, s.pinned); found {
		req.State.LastSeenSequence = floor.Sequence
		req.State.LastSeenDigest = release.Digest(floor.Digest)
	}
	if status.Applied != nil {
		req.RunningVersion = status.Applied.Version
		req.RunningDigest = release.Digest(status.Applied.Digest)
	}
	if appliedUnderRoot(status, s.pinned) {
		req.RunningSequence = status.Applied.Sequence
	} else {
		req.MinSequence = max(req.MinSequence, req.State.LastSeenSequence)
	}
	return req
}

func trustRefusal(err error) error {
	reason, ok := releasetrust.ReasonOf(err)
	if !ok {
		return blocked(ReasonVerificationFailed, "%v", err)
	}
	return blocked(string(reason), "%v", err)
}

func (s *session) checkVerified(w work, verified verifiedRelease, mode releasetrust.LogProofMode) error {
	if verified.digest != w.digest {
		return blocked(ReasonDigestMismatch, "release %s is signed with digest %s, not %s", w.version, verified.digest, w.digest)
	}
	sequence := verified.manifest.Sequence
	if floor, violated := violatesActiveRootFloor(s.state.Status.Floors, s.pinned, verified.activeRoot, sequence, verified.digest); violated {
		return blocked(string(releasetrust.ReasonRollback), "release %s sequence %d is below floor %d recorded for the active root", w.version, sequence, floor.Sequence)
	}
	if mode != releasetrust.LogProofRequired && !s.cfg.AllowUnenforcedSigsum {
		return blocked(ReasonSigsumNotRequired, "the trusted root does not require sigsum log proofs (mode %q)", mode)
	}
	return nil
}

func (s *session) checkApproval(ctx context.Context, w work, verified verifiedRelease) error {
	if w.trigger != TriggerRelease {
		return nil
	}
	needsApproval := releaseverifier.ReleaseNeedsApproval(s.cfg.Policy, s.currentInstall(verified.installedManifest), verified.manifest)
	needsCosignature := len(s.cfg.CosignPublicKeys) > 0
	if !needsApproval && !needsCosignature {
		return nil
	}
	approvals, err := s.deps.Approvals.List(ctx)
	if err != nil {
		return fmt.Errorf("read release approvals: %w", err)
	}
	approvals = releaseverifier.ApprovalsUnderPinnedRoot(approvals, s.pinned)
	if needsApproval {
		if err := requireApproval(approvals, verified); err != nil {
			return err
		}
	}
	if needsCosignature {
		return s.requireCosignature(approvals, verified)
	}
	return nil
}

func requireApproval(approvals []releaseverifier.ReleaseApproval, verified verifiedRelease) error {
	if _, found := releaseverifier.FindMatchingApproval(approvals, release.Digest(verified.digest)); !found {
		return blocked(ReasonApprovalMissing, "release %s (%s) needs a ReleaseApproval given under the pinned root", verified.manifest.Version, verified.digest)
	}
	return nil
}

func (s *session) requireCosignature(approvals []releaseverifier.ReleaseApproval, verified verifiedRelease) error {
	if !releaseverifier.HasValidCosignature(approvals, release.Digest(verified.digest), verified.manifest.Sequence, s.cfg.CosignPublicKeys) {
		return blocked(ReasonCosignatureMissing, "release %s (%s) needs a ReleaseApproval with a valid cosignature", verified.manifest.Version, verified.digest)
	}
	return nil
}

func (s *session) currentInstall(manifest *release.Manifest) releaseverifier.Install {
	applied := s.state.Status.Applied
	if applied == nil {
		return releaseverifier.FreshInstall()
	}
	return releaseverifier.KnownInstall(releaseverifier.InstalledRelease{
		Version:  applied.Version,
		Sequence: applied.Sequence,
		Digest:   release.Digest(applied.Digest),
	}, manifest)
}

func (s *session) checkRequirements(manifest release.Manifest) error {
	running := releaseverifier.Config{
		RunningUpdater:      releasetrust.UpdaterVersion,
		CurrentConfigSchema: s.facts.Config.SchemaVersion,
		CurrentKubeVersion:  s.cfg.Render.KubeVersion,
	}
	applied := s.state.Status.Applied
	if applied != nil {
		running.CurrentSequence = applied.Sequence
	}
	if reqs := releaseverifier.EvaluateRequirements(manifest.Requires, running); !reqs.Met {
		return blocked(ReasonRequirementsUnmet, "release %s has unmet requirements: %v", manifest.Version, reqs.BlockedBy)
	}
	if applied == nil {
		return nil
	}
	return checkMigrationBase(manifest.Migrations, applied.Version)
}

func checkMigrationBase(migrations []release.Migration, appliedVersion string) error {
	required, err := releasetrust.ParseRunningVersion(appliedVersion)
	if err != nil {
		return blocked(ReasonRequiresVersion, "applied version %q is not a semantic version", appliedVersion)
	}
	missing := ""
	for _, migration := range migrations {
		if migration.RequiresFromVersion == "" {
			continue
		}
		base, err := releasetrust.ParseSemVer(migration.RequiresFromVersion)
		if err != nil {
			return blocked(ReasonRequiresVersion, "migration %s: %v", migration.ID, err)
		}
		if releasetrust.CompareSemVer(base, required) > 0 {
			required = base
			missing = migration.RequiresFromVersion
		}
	}
	if missing != "" {
		return blocked(ReasonRequiresVersion, "apply %s first", missing)
	}
	return nil
}
