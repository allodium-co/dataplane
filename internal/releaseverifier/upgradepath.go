package releaseverifier

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

const maxNamedConsidered = 3

type releaseFeed interface {
	Releases() []release.Target
	Verify(ctx context.Context, target release.Target) (releasetrust.Candidate, error)
}

type installOffer struct {
	running RunningInstall
	hints   map[release.Digest]string
}

func (o installOffer) requirements(cand releasetrust.Candidate) Requirements {
	reqs := EvaluateRequirements(cand.Manifest, o.running)
	reqs.earlierRelease = o.hints[cand.Digest]
	return reqs
}

type verification struct {
	cand releasetrust.Candidate
	err  error
}

type stepState int

const (
	stepPassedOver stepState = iota
	stepReady
	stepNeedsEarlier
	stepUnverifiable
)

type pathStep struct {
	state stepState
	cand  releasetrust.Candidate
	why   string
}

type upgradePath struct {
	steps      []releasetrust.Candidate
	considered []string
	ended      bool
}

func (p upgradePath) settled() bool {
	return p.ended || len(p.steps) > 0
}

func (p upgradePath) stepsNeedingEarlier() []releasetrust.Candidate {
	if len(p.steps) == 0 {
		return nil
	}
	return p.steps[1:]
}

func (p upgradePath) considering(releases ...string) upgradePath {
	named := slices.Clone(p.considered)
	for _, considered := range releases {
		if len(named) < maxNamedConsidered && !slices.Contains(named, considered) {
			named = append(named, considered)
		}
	}
	p.considered = named
	return p
}

func (p upgradePath) through(step releasetrust.Candidate, earlier upgradePath) upgradePath {
	p = p.considering(earlier.considered...)
	p.ended = earlier.ended
	if len(earlier.steps) > 0 {
		p.steps = append(slices.Clone(earlier.steps), step)
	}
	return p
}

func (p upgradePath) hint(policy UpdatePolicy) string {
	switch {
	case len(p.steps) > 0 && policy == UpdatePolicyManual:
		return fmt.Sprintf("set release_version to %s first", p.steps[0].Manifest.Version)
	case len(p.steps) > 0:
		return fmt.Sprintf("release %s is offered first", p.steps[0].Manifest.Version)
	case len(p.considered) > 0:
		return fmt.Sprintf("no release on this feed that leads to it can be installed now (%s)", strings.Join(p.considered, "; "))
	default:
		return "no release on this feed that leads to it can be installed now"
	}
}

type pathSearch struct {
	feed     releaseFeed
	releases []release.Target
	running  RunningInstall
	kube     KubeVersionReader

	install          Install
	patchWalkEnded   string
	patchWalkStopVer releasetrust.SemVer
	hasPatchStop     bool
	exempt           map[release.Digest]bool

	verified map[release.Digest]verification
	paths    map[release.Digest]upgradePath
	refusals []releasetrust.CandidateRefusal
}

func newPathSearch(feed releaseFeed, res releasetrust.Result, running RunningInstall, kube KubeVersionReader) *pathSearch {
	s := &pathSearch{
		feed:     feed,
		releases: feed.Releases(),
		running:  running,
		kube:     kube,
		verified: make(map[release.Digest]verification),
		paths:    make(map[release.Digest]upgradePath),
	}
	for _, cand := range res.Candidates {
		s.verified[cand.Digest] = verification{cand: cand}
	}
	for _, refusal := range res.Refusals {
		s.verified[refusal.Target.Digest()] = verification{err: refusal.Err}
	}
	return s
}

func (s *pathSearch) pathTo(ctx context.Context, next releasetrust.Candidate) (upgradePath, error) {
	if path, searched := s.paths[next.Digest]; searched {
		return path, nil
	}
	path, err := s.search(ctx, next.Manifest)
	if err != nil {
		return upgradePath{}, err
	}
	s.paths[next.Digest] = path
	return path, nil
}

func (s *pathSearch) search(ctx context.Context, next release.Manifest) (upgradePath, error) {
	path, needEarlier, err := s.directPath(ctx, next)
	if err != nil || path.settled() {
		return path, err
	}
	for _, step := range needEarlier {
		earlier, err := s.pathTo(ctx, step)
		if err != nil {
			return upgradePath{}, err
		}
		if path = path.through(step, earlier); path.settled() {
			return path, nil
		}
	}
	return path, nil
}

func (s *pathSearch) directPath(ctx context.Context, next release.Manifest) (upgradePath, []releasetrust.Candidate, error) {
	var path upgradePath
	var needEarlier []releasetrust.Candidate
	for _, target := range s.leadingTo(next) {
		step, err := s.examine(ctx, target)
		if err != nil {
			return upgradePath{}, nil, err
		}
		if step.state == stepReady {
			path.steps = []releasetrust.Candidate{step.cand}
			return path, nil, nil
		}
		path = path.considering(target.Custom.Version + ": " + step.why)
		if step.state == stepUnverifiable {
			path.ended = true
			return path, nil, nil
		}
		if step.state == stepNeedsEarlier {
			needEarlier = append(needEarlier, step.cand)
		}
	}
	return path, needEarlier, nil
}

func (s *pathSearch) leadingTo(next release.Manifest) []release.Target {
	var leading []release.Target
	for _, target := range s.releases {
		if releasetrust.LeadsTo(target.Custom.Version, target.Custom.Sequence, next) {
			leading = append(leading, target)
		}
	}
	return leading
}

func (s *pathSearch) limitPatchWalk(install Install, endedVersion string, offered []releasetrust.Candidate) {
	if endedVersion == "" {
		return
	}
	stopVer, err := releasetrust.ParseSemVer(endedVersion)
	if err != nil {
		return
	}
	s.install = install
	s.patchWalkEnded = endedVersion
	s.patchWalkStopVer = stopVer
	s.hasPatchStop = true
	s.exempt = make(map[release.Digest]bool, len(offered))
	for _, cand := range offered {
		s.exempt[cand.Digest] = true
	}
}

func (s *pathSearch) refuseStep(target release.Target, err error) {
	s.verified[target.Digest()] = verification{err: err}
	s.refusals = append(s.refusals, releasetrust.CandidateRefusal{Target: target, Err: err})
}

func (s *pathSearch) resetPaths() {
	clear(s.paths)
}

func (s *pathSearch) examine(ctx context.Context, target release.Target) (pathStep, error) {
	if s.blockedByPatchWalk(target) {
		return pathStep{state: stepUnverifiable, why: "blocked by " + s.patchWalkEnded}, nil
	}
	checked, err := s.verify(ctx, target)
	if err != nil {
		return pathStep{}, err
	}
	if checked.err != nil {
		return refusedStep(checked.err), nil
	}
	reqs, err := s.requirements(ctx, checked.cand.Manifest)
	if err != nil {
		return pathStep{}, err
	}
	step := pathStep{cand: checked.cand, why: strings.Join(reqs.Status.BlockedBy, ", ")}
	switch {
	case reqs.Status.Met:
		step.state = stepReady
	case reqs.onlyNeedsEarlierRelease():
		step.state = stepNeedsEarlier
	}
	return step, nil
}

func refusedStep(err error) pathStep {
	reason, _ := releasetrust.ReasonOf(err)
	if releasetrust.PassedOverBySignedData(err) {
		return pathStep{state: stepPassedOver, why: string(reason)}
	}
	return pathStep{state: stepUnverifiable, why: string(reason)}
}

func (s *pathSearch) blockedByPatchWalk(target release.Target) bool {
	if !s.hasPatchStop || s.exempt[target.Digest()] || !s.install.IsPatch(target.Custom.Version) {
		return false
	}
	ver, err := releasetrust.ParseSemVer(target.Custom.Version)
	return err == nil && releasetrust.CompareSemVer(ver, s.patchWalkStopVer) < 0
}

func (s *pathSearch) verify(ctx context.Context, target release.Target) (verification, error) {
	digest := target.Digest()
	if known, found := s.verified[digest]; found {
		return known, nil
	}
	cand, err := s.feed.Verify(ctx, target)
	if releasetrust.FeedUnreachable(err) {
		return verification{}, &releasetrust.RefusalError{
			Reason: releasetrust.ReasonRepositoryUnavailable,
			Detail: fmt.Sprintf("verify release %s, which may have to be installed first", target.Custom.Version),
			Cause:  err,
		}
	}
	if err != nil {
		s.refusals = append(s.refusals, releasetrust.CandidateRefusal{Target: target, Err: err})
	}
	s.verified[digest] = verification{cand: cand, err: err}
	return s.verified[digest], nil
}

func (s *pathSearch) requirements(ctx context.Context, manifest release.Manifest) (Requirements, error) {
	if s.running.KubeVersion == "" {
		version, err := ReadKubeVersion(ctx, s.kube, manifest)
		if err != nil {
			return Requirements{}, err
		}
		s.running.KubeVersion = version
	}
	return EvaluateRequirements(manifest, s.running), nil
}

func (s *pathSearch) pathsTo(ctx context.Context, candidates []releasetrust.Candidate) (map[release.Digest]upgradePath, error) {
	paths := make(map[release.Digest]upgradePath)
	for _, cand := range candidates {
		if !EvaluateRequirements(cand.Manifest, s.running).needsEarlierRelease() {
			continue
		}
		path, err := s.pathTo(ctx, cand)
		if err != nil {
			return nil, err
		}
		paths[cand.Digest] = path
	}
	return paths, nil
}

func stepsBeside(candidates []releasetrust.Candidate, paths map[release.Digest]upgradePath) []releasetrust.Candidate {
	offered := make(map[release.Digest]bool)
	for _, cand := range candidates {
		offered[cand.Digest] = true
	}
	var added []releasetrust.Candidate
	for _, cand := range candidates {
		for _, step := range paths[cand.Digest].steps {
			if !offered[step.Digest] {
				offered[step.Digest] = true
				added = append(added, step)
			}
		}
	}
	return added
}

func hintsFor(paths map[release.Digest]upgradePath, policy UpdatePolicy) map[release.Digest]string {
	hints := make(map[release.Digest]string)
	for digest, path := range paths {
		hints[digest] = path.hint(policy)
		for _, step := range path.stepsNeedingEarlier() {
			hints[step.Digest] = path.hint(policy)
		}
	}
	return hints
}
