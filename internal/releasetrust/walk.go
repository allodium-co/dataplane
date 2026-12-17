package releasetrust

import "context"

type planWalker struct {
	repo           Repository
	tc             trustContext
	vreq           validatedRequest
	seen           map[string]bool
	verified       []verifiedCandidate
	refusals       []CandidateRefusal
	patchWalkEnded string
}

func newPlanWalker(repo Repository, tc trustContext, vreq validatedRequest) *planWalker {
	return &planWalker{
		repo: repo,
		tc:   tc,
		vreq: vreq,
		seen: make(map[string]bool),
	}
}

func (w *planWalker) walk(ctx context.Context, plan selectionPlan) (Result, error) {
	if err := w.runSteps(ctx, plan); err != nil {
		return w.failResult(err), err
	}
	if len(w.verified) == 0 && len(w.refusals) > 0 {
		return w.tc.withRefusals(w.refusals), w.refusals[0].Err
	}
	return w.finish(ctx, plan)
}

func (w *planWalker) runSteps(ctx context.Context, plan selectionPlan) error {
	if plan.single != nil {
		if err := w.verifyPrimarySingle(ctx, *plan.single); err != nil {
			return err
		}
	}
	if err := w.walkSeries(ctx, plan.patches, true); err != nil {
		return err
	}
	if err := w.walkSeries(ctx, plan.minors, false); err != nil {
		return err
	}
	return w.verifyExtras(ctx, plan.extras)
}

func (w *planWalker) failResult(err error) Result {
	if FeedUnreachable(err) {
		return w.tc.withoutCandidates()
	}
	return w.tc.withRefusals(w.refusals)
}

func (w *planWalker) verifyPrimarySingle(ctx context.Context, cand targetCandidate) error {
	w.seen[cand.path] = true
	vc, err := verifySingleCandidate(ctx, w.repo, w.tc, cand, w.vreq)
	if err == nil {
		w.verified = append(w.verified, verifiedCandidate{slot: cand.slot, candidate: vc})
		return nil
	}
	if FeedUnreachable(err) {
		return err
	}
	w.refusals = append(w.refusals, CandidateRefusal{Target: cand.target, Err: err})
	if isFileFault(err) {
		return err
	}
	return nil
}

func (w *planWalker) walkSeries(ctx context.Context, series []targetCandidate, isPatches bool) error {
	for i, cand := range series {
		w.seen[cand.path] = true
		vc, err := verifySingleCandidate(ctx, w.repo, w.tc, cand, w.vreq)
		if err == nil {
			w.verified = append(w.verified, verifiedCandidate{slot: cand.slot, candidate: vc})
			return nil
		}
		stop, fail := w.recordSeriesError(cand, i == 0, isPatches, err)
		if fail != nil {
			return fail
		}
		if stop {
			return nil
		}
	}
	return nil
}

func (w *planWalker) recordSeriesError(cand targetCandidate, isNewest, isPatches bool, err error) (bool, error) {
	if FeedUnreachable(err) {
		return true, err
	}
	w.refusals = append(w.refusals, CandidateRefusal{Target: cand.target, Err: err})
	if PassedOverBySignedData(err) {
		return false, nil
	}
	if isPatches {
		w.patchWalkEnded = cand.target.Custom.Version
		if isNewest && isFileFault(err) {
			return true, err
		}
	}
	return true, nil
}

func (w *planWalker) verifyExtras(ctx context.Context, extras []targetCandidate) error {
	for _, cand := range extras {
		if w.seen[cand.path] {
			continue
		}
		w.seen[cand.path] = true
		vc, err := verifySingleCandidate(ctx, w.repo, w.tc, cand, w.vreq)
		if err == nil {
			w.verified = append(w.verified, verifiedCandidate{slot: cand.slot, candidate: vc})
			continue
		}
		if FeedUnreachable(err) {
			return err
		}
		w.refusals = append(w.refusals, CandidateRefusal{Target: cand.target, Err: err})
	}
	return nil
}

func (w *planWalker) finish(ctx context.Context, plan selectionPlan) (Result, error) {
	installed, err := loadInstalledManifest(ctx, w.repo, w.tc, len(w.verified) > 0, w.vreq)
	if err != nil {
		return w.tc.withoutCandidates(), err
	}
	res := buildResult(w.verified, w.refusals, w.tc, plan.newest)
	res.InstalledManifest = installed
	res.RunningSequence = w.tc.signedRunningSequence
	if w.vreq.runningDigest == "" {
		res.RunningSequence = plan.runningSeq
	}
	res.NewestPatch = plan.newestPatch
	res.PatchWalkEnded = w.patchWalkEnded
	res.Feed = newFeed(w.repo, w.tc, w.vreq, plan.admitted)
	return res, nil
}
