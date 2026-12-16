package releaseverifier

import (
	"context"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type renderedCache map[release.Digest][]RenderedObject

func (v *Verifier) offerReleases(ctx context.Context, res releasetrust.Result, settled settledReplacements) (offeredReleases, error) {
	facts, render, err := v.readInstallFacts(ctx)
	if err != nil {
		return offeredReleases{}, err
	}
	running, err := v.runningInstall(ctx, facts, res)
	if err != nil {
		return offeredReleases{}, err
	}
	cache := make(renderedCache)
	res, err = v.checkMainCandidates(ctx, res, render, running, cache)
	if err != nil {
		return refusedOffer(res, err), err
	}
	res, offer, err := v.resolveSteps(ctx, res, render, running, settled, cache)
	if err != nil {
		return refusedOffer(res, err), err
	}
	return offeredReleases{
		result:   res,
		offer:    offer,
		rendered: collectRendered(res.Candidates, cache),
	}, nil
}

func refusedOffer(res releasetrust.Result, err error) offeredReleases {
	if releasetrust.FeedUnreachable(err) {
		return offeredReleases{}
	}
	return offeredReleases{result: res}
}

func (v *Verifier) checkMainCandidates(
	ctx context.Context,
	res releasetrust.Result,
	render RenderOptions,
	running RunningInstall,
	cache renderedCache,
) (releasetrust.Result, error) {
	var survivors []releasetrust.Candidate
	for _, cand := range res.Candidates {
		objs, err := v.renderCandidate(ctx, cand, render, running)
		if err == nil {
			cache[cand.Digest] = objs
			survivors = append(survivors, cand)
			continue
		}
		if releasetrust.FeedUnreachable(err) {
			return res, err
		}
		res.Refusals = append(res.Refusals, releasetrust.CandidateRefusal{Target: cand.Target, Err: err})
		res.PatchWalkEnded = v.patchWalkEndedAfterFault(res.PatchWalkEnded, cand.Manifest.Version)
		if cand.Digest == res.NewestPatch {
			return res, err
		}
	}
	res.Candidates = survivors
	if len(survivors) == 0 {
		return res, primaryRefusalErr(res.Refusals)
	}
	return res, nil
}

func (v *Verifier) renderCandidate(
	ctx context.Context,
	cand releasetrust.Candidate,
	render RenderOptions,
	running RunningInstall,
) ([]RenderedObject, error) {
	if err := ValidateManifestNamespaces(cand.Manifest, v.cfg.Render.NamespaceMap); err != nil {
		return nil, wrapNamespaceRefusal(err)
	}
	if cand.Manifest.Requires.ConfigSchema > running.ConfigSchema {
		return nil, nil
	}
	objs, err := v.renderIfNeeded(ctx, cand.Manifest, render)
	if err != nil {
		return nil, wrapChartRefusal(err)
	}
	return objs, nil
}

func (v *Verifier) patchWalkEndedAfterFault(current, failedVersion string) string {
	if !v.install.IsPatch(failedVersion) {
		return current
	}
	if current == "" {
		return failedVersion
	}
	curVer, errCur := releasetrust.ParseSemVer(current)
	failVer, errFail := releasetrust.ParseSemVer(failedVersion)
	if errCur == nil && errFail == nil && releasetrust.CompareSemVer(failVer, curVer) > 0 {
		return failedVersion
	}
	return current
}

func primaryRefusalErr(refusals []releasetrust.CandidateRefusal) error {
	for _, r := range refusals {
		if reason, _ := releasetrust.ReasonOf(r.Err); reason != releasetrust.ReasonRevoked {
			return r.Err
		}
	}
	return refusals[0].Err
}

func (v *Verifier) resolveSteps(
	ctx context.Context,
	res releasetrust.Result,
	render RenderOptions,
	running RunningInstall,
	settled settledReplacements,
	cache renderedCache,
) (releasetrust.Result, installOffer, error) {
	if _, known := v.install.Known(); !known {
		return res, installOffer{running: running}, nil
	}
	search := newPathSearch(res.Feed, res, running, v.cfg.KubeVersion)
	search.releases = slices.DeleteFunc(search.releases, func(target release.Target) bool { return settled[target.Digest()] })
	search.limitPatchWalk(v.install, res.PatchWalkEnded, res.Candidates)
	paths, added, err := v.searchAndRenderSteps(ctx, search, res.Candidates, render, cache)
	if err != nil {
		return res, installOffer{}, err
	}
	res.Candidates = slices.Concat(res.Candidates, added)
	res.Refusals = slices.Concat(res.Refusals, search.refusals)
	return res, installOffer{running: search.running, hints: hintsFor(paths, v.cfg.UpdatePolicy)}, nil
}

func (v *Verifier) searchAndRenderSteps(
	ctx context.Context,
	search *pathSearch,
	survivors []releasetrust.Candidate,
	render RenderOptions,
	cache renderedCache,
) (map[release.Digest]upgradePath, []releasetrust.Candidate, error) {
	for {
		paths, err := search.pathsTo(ctx, survivors)
		if err != nil {
			return nil, nil, err
		}
		if v.cfg.UpdatePolicy == UpdatePolicyManual {
			return paths, nil, nil
		}
		added := stepsBeside(survivors, paths)
		faulty, err := v.checkAddedSteps(ctx, search, added, render, cache)
		if err != nil {
			return nil, nil, err
		}
		if !faulty {
			return paths, added, nil
		}
		search.resetPaths()
	}
}

func (v *Verifier) checkAddedSteps(
	ctx context.Context,
	search *pathSearch,
	added []releasetrust.Candidate,
	render RenderOptions,
	cache renderedCache,
) (bool, error) {
	if v.refuseUnmappedStep(search, added) {
		return true, nil
	}
	for i := len(added) - 1; i >= 0; i-- {
		step := added[i]
		if _, ok := cache[step.Digest]; ok {
			continue
		}
		objs, err := v.renderCandidate(ctx, step, render, search.running)
		if err == nil {
			cache[step.Digest] = objs
			continue
		}
		if releasetrust.FeedUnreachable(err) {
			return false, err
		}
		search.refuseStep(step.Target, err)
		return true, nil
	}
	return false, nil
}

func (v *Verifier) refuseUnmappedStep(search *pathSearch, added []releasetrust.Candidate) bool {
	for _, step := range added {
		if err := ValidateManifestNamespaces(step.Manifest, v.cfg.Render.NamespaceMap); err != nil {
			search.refuseStep(step.Target, wrapNamespaceRefusal(err))
			return true
		}
	}
	return false
}

func collectRendered(candidates []releasetrust.Candidate, cache renderedCache) [][]RenderedObject {
	rendered := make([][]RenderedObject, len(candidates))
	for i, cand := range candidates {
		rendered[i] = cache[cand.Digest]
	}
	return rendered
}
