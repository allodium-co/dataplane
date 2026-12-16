package releaseapplier

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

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
	s.announceReset(ctx)
	recordsBefore := s.state.Status.FeedRecords
	res, refusal := releasetrust.Verify(ctx, s.deps.Repo, s.trustRequest(path))
	if err := s.rememberFeed(ctx, res); err != nil {
		return verifiedRelease{}, err
	}
	if refusal != nil {
		return verifiedRelease{}, s.trustRefusal(w, refusal)
	}
	if err := checkActiveRootRecords(recordsBefore, s.pinned, res.Versions); err != nil {
		return verifiedRelease{}, err
	}
	verified := verifiedRelease{
		manifest:          res.Manifest,
		digest:            string(res.Digest),
		activeRoot:        string(res.Versions.RootDigest),
		installedManifest: res.InstalledManifest,
	}
	return verified, s.checkVerified(w, verified, res.SigsumMode)
}

func (s *session) rememberFeed(ctx context.Context, res releasetrust.Result) error {
	s.feedRead = true
	s.trusted = res.State
	return s.recordFeed(ctx, res.Versions)
}

func (s *session) readFeedWithoutRelease(ctx context.Context) (*blockedError, error) {
	res, refusal := releasetrust.Refresh(ctx, s.deps.Repo, s.trustRequest(""))
	err := s.rememberFeed(ctx, res)
	if err == nil && refusal != nil {
		err = s.feedRefusal(refusal)
	}
	var problem *blockedError
	if errors.As(err, &problem) {
		slog.Warn("release applier did not accept the feed while it had no release to verify", "err", err)
		return problem, nil
	}
	return nil, err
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
	status := s.state.Status
	history := s.history()
	req.Floor = versionsKnownTo(status.FeedRecords, s.pinned)
	req.Carried = history.carried
	req.State.LastSeenSequence = history.floor.Sequence
	req.State.LastSeenDigest = release.Digest(history.floor.Digest)
	if status.Applied != nil {
		req.RunningVersion = status.Applied.Version
		req.RunningDigest = release.Digest(status.Applied.Digest)
	}
	if history.applied != nil {
		req.RunningSequence = history.applied.Sequence
	}
	if req.RunningSequence < history.floor.Sequence {
		req.MinSequence = max(req.MinSequence, history.floor.Sequence)
	}
	return req
}

func (s *session) trustRefusal(w work, err error) error {
	refusal := s.feedRefusal(err)
	if s.isBelowAppliedVersion(w) {
		refusal.hint = ""
	}
	return refusal
}

func (s *session) feedRefusal(err error) *blockedError {
	reason, ok := releasetrust.ReasonOf(err)
	if !ok {
		return &blockedError{reason: ReasonVerificationFailed, message: err.Error()}
	}
	refusal := &blockedError{reason: string(reason), message: err.Error()}
	if reason == releasetrust.ReasonRollback || errors.Is(err, release.ErrRevocationReplay) {
		refusal.hint = s.foreignRootHint()
	}
	return refusal
}

func (s *session) isBelowAppliedVersion(w work) bool {
	applied := s.state.Status.Applied
	return applied != nil && compareVersions(w.version, applied.Version) < 0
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
