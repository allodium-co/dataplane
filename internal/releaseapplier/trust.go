package releaseapplier

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

type verifiedRelease struct {
	manifest          release.Manifest
	digest            string
	activeRoot        string
	installedManifest *release.Manifest
	runningSequence   int64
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
	if err := checkActiveRootRecords(recordsBefore, s.pinned, res.Served); err != nil {
		return verifiedRelease{}, err
	}
	verified := verifiedRelease{
		manifest:          res.Manifest,
		digest:            string(res.Digest),
		activeRoot:        string(res.Versions.RootDigest),
		installedManifest: res.InstalledManifest,
		runningSequence:   res.RunningSequence,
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
	refusal := &blockedError{reason: string(reason), message: err.Error(), statedBySignedData: releasetrust.PassedOverBySignedData(err)}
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
	if floor, violated := violatesActiveRootFloor(s.floorsFor(verified.digest), s.pinned, verified.activeRoot, sequence, verified.digest); violated {
		return blocked(string(releasetrust.ReasonRollback), "release %s sequence %d is below floor %d recorded for the active root", w.version, sequence, floor.Sequence)
	}
	if mode != releasetrust.LogProofRequired && !s.cfg.AllowUnenforcedSigsum {
		return blocked(ReasonSigsumNotRequired, "the trusted root does not require sigsum log proofs (mode %q)", mode)
	}
	return nil
}

func (s *session) checkApproval(ctx context.Context, verified verifiedRelease) error {
	approvals, err := s.deps.Approvals.List(ctx)
	if err != nil {
		return fmt.Errorf("read release approvals: %w", err)
	}
	underPinnedRoot := releaseverifier.ApprovalsUnderPinnedRoot(approvals, s.pinned)
	if _, approved := releaseverifier.FindMatchingApproval(underPinnedRoot, release.Digest(verified.digest)); !approved {
		if err := s.checkNeedsNoApproval(ctx, verified); err != nil {
			return err
		}
	}
	if s.isReapply(verified) {
		return s.requireCosignature(approvals, verified)
	}
	return s.requireCosignature(underPinnedRoot, verified)
}

func (s *session) isReapply(verified verifiedRelease) bool {
	applied := s.state.Status.Applied
	return applied != nil && verified.digest == applied.Digest
}

func (s *session) checkNeedsNoApproval(ctx context.Context, verified verifiedRelease) error {
	running, err := s.runningVersions(ctx)
	if err != nil {
		return err
	}
	version := verified.manifest.Version
	switch {
	case s.isReapply(verified):
		if running.isOnly(version) {
			return nil
		}
		return approvalMissing(verified, "is recorded as installed, but %s. To install it again", running)
	case running.includeNewerThan(version):
		return approvalMissing(verified, "is older than what runs: %s", running)
	case s.cfg.Policy == releaseverifier.UpdatePolicyManual && version != s.cfg.ReleaseVersion:
		return approvalMissing(verified, "is not the one release_version names (%q)", s.cfg.ReleaseVersion)
	case releaseverifier.ReleaseNeedsApproval(s.cfg.Policy, s.installShownBy(running, verified), verified.manifest):
		return approvalMissing(verified, "may not be installed on its own under the %s policy", s.cfg.Policy)
	default:
		return nil
	}
}

func approvalMissing(verified verifiedRelease, finding string, args ...any) error {
	return blocked(ReasonApprovalMissing, "release %s (%s) %s: approve it with a ReleaseApproval given under the pinned root", verified.manifest.Version, verified.digest, fmt.Sprintf(finding, args...))
}

func (s *session) installShownBy(running runningVersions, verified verifiedRelease) releaseverifier.Install {
	applied := s.state.Status.Applied
	consistent := running.includeNoneBut(verified.manifest.Version)
	if applied != nil {
		consistent = running.areAllAtLeast(applied.Version)
	}
	if !consistent {
		return releaseverifier.UnknownInstall()
	}
	return s.currentInstall(verified.installedManifest)
}

func (s *session) requireCosignature(approvals []releaseverifier.ReleaseApproval, verified verifiedRelease) error {
	if len(s.cfg.CosignPublicKeys) == 0 {
		return nil
	}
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

func (s *session) checkRequirements(ctx context.Context, verified verifiedRelease, running runningVersions) error {
	kubeVersion, err := releaseverifier.ReadKubeVersion(ctx, s.deps.KubeVersion, verified.manifest)
	if err != nil {
		return err
	}
	install, hint := s.installToUpgradeFrom(verified, running)
	install.KubeVersion = kubeVersion
	reqs := releaseverifier.EvaluateRequirements(verified.manifest, install)
	if reqs.Status.Met {
		return nil
	}
	reason := ReasonRequirementsUnmet
	if slices.Equal(reqs.Status.BlockedBy, []string{releaseverifier.RequirementFromVersion}) {
		reason = ReasonRequiresVersion
	}
	return &blockedError{reason: reason, message: reqs.Message(verified.manifest.Version), hint: hint}
}

func (s *session) installToUpgradeFrom(verified verifiedRelease, running runningVersions) (releaseverifier.RunningInstall, string) {
	recorded := releaseverifier.NewRunningInstall(s.facts, s.currentInstall(verified.installedManifest), verified.runningSequence)
	if op, partial := s.partlyAppliedRelease(); partial && recorded.Fresh && op.Digest != verified.digest {
		recorded.Fresh = false
		recorded.HalfInstalledFirst = op.Version
		return recorded, ""
	}
	if s.recordAgreesWith(running, verified) {
		return recorded, ""
	}
	lowest := running.ascending[0]
	shown := releaseverifier.KnownInstall(releaseverifier.InstalledRelease{Version: lowest}, nil)
	return releaseverifier.NewRunningInstall(s.facts, shown, 0), s.howToRecord(lowest)
}

func (s *session) recordAgreesWith(running runningVersions, verified verifiedRelease) bool {
	installing := verified.manifest.Version
	if running.includeNoneBut(installing) {
		return true
	}
	applied := s.state.Status.Applied
	if applied == nil {
		return running.areAllAtLeast(installing)
	}
	return running.areAllAtLeast(applied.Version) || verified.recordIsSigned() && running.onlyOrigin() == applied.Digest
}

func (v verifiedRelease) recordIsSigned() bool {
	return v.runningSequence > 0
}

func (s *session) howToRecord(lowest string) string {
	applied := s.state.Status.Applied
	if applied == nil {
		return fmt.Sprintf("No release is recorded as installed, but release %s runs: set release_version to %s so that it is recorded first", lowest, lowest)
	}
	return fmt.Sprintf("Release %s is recorded as installed, but release %s still runs: the PlatformState has to be repaired first", applied.Version, lowest)
}

func (s *session) checkPromoted(ctx context.Context, w work, verified verifiedRelease) error {
	if w.promoted {
		return nil
	}
	allowed, _, err := s.deps.AllowList.Get(ctx)
	if err != nil {
		return fmt.Errorf("read promoted releases: %w", err)
	}
	if allowed.VerifiedReleases[verified.digest].PinnedRootFingerprint == s.pinned {
		return nil
	}
	running, err := s.runningVersions(ctx)
	if err != nil {
		return err
	}
	version := verified.manifest.Version
	if s.isReapply(verified) && running.isOnly(version) {
		return nil
	}
	return blocked(ReasonNotPromoted, "release %s (%s) is named by the PlatformState, but the release verifier has not promoted it under the pinned root: it is installed on its own once the verifier promotes it", version, verified.digest)
}
