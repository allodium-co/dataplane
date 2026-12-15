package releasetrust

import (
	"fmt"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type channelFeed struct {
	targets    []targetCandidate
	newest     targetCandidate
	runningSeq int64
	floor      installFloor
}

type installFloor struct {
	minimum    int64
	installed  int64
	version    SemVer
	hasVersion bool
	revoked    bool
}

func resolveChannelFeed(
	targets map[string]*metadata.TargetFiles,
	vreq validatedRequest,
	revocations release.RevocationList,
) (channelFeed, error) {
	channel, err := parseChannelTargets(targets, vreq.channel, vreq.runningUpdater)
	if err != nil {
		return channelFeed{}, err
	}
	if len(channel) == 0 {
		return channelFeed{}, refuse(ReasonNoRelease, fmt.Sprintf("no releases found for channel %q", vreq.channel), nil)
	}
	revocation, revoked := detectInstalledRevocation(channel, vreq, revocations)
	runningSeq := resolveRunningSequence(channel, vreq)
	if err := checkFeedAntiRollback(channel, vreq, feedFloorAfter(runningSeq, revocation, revoked), revocations); err != nil {
		return channelFeed{}, err
	}
	return channelFeed{
		targets:    channel,
		newest:     pickHighestSequence(channel),
		runningSeq: runningSeq,
		floor:      newInstallFloor(vreq, runningSeq, revocation, revoked),
	}, nil
}

func feedFloorAfter(sequence int64, revocation release.Revocation, revoked bool) int64 {
	if !revoked {
		return sequence
	}
	return min(sequence, revocation.MinReplacementSequence)
}

func (f channelFeed) plan(candidates []targetCandidate) selectionPlan {
	return selectionPlan{candidates: candidates, newest: f.newest, runningSeq: f.runningSeq}
}

func (f channelFeed) checkRecoverable() error {
	if len(f.targets) == 0 {
		return refuse(ReasonRevoked, "all available releases on channel are revoked", nil)
	}
	if !slices.ContainsFunc(f.targets, f.floor.admits) {
		return refuse(ReasonRollback, fmt.Sprintf("no replacement release >= %s meets minimum sequence %d", f.floor.version, f.floor.minimum), nil)
	}
	return nil
}

func (f channelFeed) checkExplicitTarget(cand targetCandidate, vreq validatedRequest) error {
	if isRunningTarget(cand, vreq, f.runningSeq) || f.floor.admits(cand) {
		return nil
	}
	return f.floor.refusal(cand)
}

func isRunningTarget(cand targetCandidate, vreq validatedRequest, runningSeq int64) bool {
	if vreq.runningDigest != "" {
		return cand.target.Digest() == vreq.runningDigest
	}
	return vreq.hasRunningVer &&
		CompareSemVer(cand.ver, vreq.runningVer) == 0 &&
		cand.target.Custom.Sequence == runningSeq
}

func newInstallFloor(vreq validatedRequest, runningSeq int64, revocation release.Revocation, revoked bool) installFloor {
	floor := installFloor{
		minimum:    vreq.minSequence,
		version:    vreq.runningVer,
		hasVersion: vreq.hasRunningVer,
		revoked:    revoked,
	}
	switch {
	case revoked:
		floor.minimum = max(floor.minimum, revocation.MinReplacementSequence)
	case vreq.hasRunningVer:
		floor.installed = runningSeq
	default:
		floor.minimum = max(floor.minimum, runningSeq)
	}
	return floor
}

func (f installFloor) admits(cand targetCandidate) bool {
	sequence := cand.target.Custom.Sequence
	if sequence < f.minimum || sequence <= f.installed {
		return false
	}
	if !f.hasVersion {
		return true
	}
	order := CompareSemVer(cand.ver, f.version)
	return order > 0 || order == 0 && f.mayReissueVersion()
}

func (f installFloor) mayReissueVersion() bool {
	return f.revoked || f.installed > 0
}

func (f installFloor) refusal(cand targetCandidate) error {
	sequence := cand.target.Custom.Sequence
	floor := max(f.minimum, f.installed)
	switch {
	case f.hasVersion && CompareSemVer(cand.ver, f.version) < 0:
		return refuse(ReasonRollback, fmt.Sprintf("target version %s is older than running version %s", cand.ver, f.version), nil)
	case sequence < floor:
		return refuse(ReasonRollback, fmt.Sprintf("release sequence %d is below floor %d", sequence, floor), nil)
	default:
		return refuse(ReasonRollback, fmt.Sprintf("release %s with sequence %d does not follow the running release", cand.ver, sequence), nil)
	}
}

func selectCandidates(feed channelFeed, vreq validatedRequest, revocations release.RevocationList) []targetCandidate {
	eligible := slices.DeleteFunc(slices.Clone(feed.targets), func(c targetCandidate) bool { return !feed.floor.admits(c) })
	return distinctTargets(slices.Concat(
		newestTargets(filterNonRevoked(eligible, revocations), vreq),
		newestTargets(eligible, vreq),
		approvedTargets(eligible, vreq.approved),
	))
}

func newestTargets(eligible []targetCandidate, vreq validatedRequest) []targetCandidate {
	if vreq.hasRunningVer {
		return selectTwoMinorBuckets(eligible, vreq.runningVer)
	}
	if len(eligible) == 0 {
		return nil
	}
	return []targetCandidate{pickHighestSequence(eligible)}
}

func approvedTargets(eligible []targetCandidate, approved []release.Digest) []targetCandidate {
	var out []targetCandidate
	for _, c := range eligible {
		if slices.Contains(approved, c.target.Digest()) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b targetCandidate) int { return CompareSemVer(b.ver, a.ver) })
	return out
}

func distinctTargets(candidates []targetCandidate) []targetCandidate {
	seen := make(map[string]bool, len(candidates))
	return slices.DeleteFunc(candidates, func(c targetCandidate) bool {
		duplicate := seen[c.path]
		seen[c.path] = true
		return duplicate
	})
}
