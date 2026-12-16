package releasetrust

import (
	"context"
	"fmt"
	"slices"

	"github.com/allodium-co/contract/release"
)

type Feed struct {
	repo     Repository
	trust    trustContext
	request  validatedRequest
	admitted []targetCandidate
}

func newFeed(repo Repository, tc trustContext, vreq validatedRequest, admitted []targetCandidate) Feed {
	return Feed{repo: repo, trust: tc, request: vreq, admitted: slices.SortedFunc(slices.Values(admitted), newestTargetFirst)}
}

func newestTargetFirst(a, b targetCandidate) int {
	if isNewerCandidate(a, b) {
		return -1
	}
	return 1
}

func (f Feed) Releases() []release.Target {
	targets := make([]release.Target, 0, len(f.admitted))
	for _, cand := range f.admitted {
		targets = append(targets, cand.target)
	}
	return targets
}

func (f Feed) Verify(ctx context.Context, target release.Target) (Candidate, error) {
	at := slices.IndexFunc(f.admitted, func(cand targetCandidate) bool {
		return cand.path == target.Path && cand.target.Digest() == target.Digest()
	})
	if at < 0 {
		return Candidate{}, refuse(ReasonNoRelease, fmt.Sprintf("release %s is not one this feed offers", target.Custom.Version), nil)
	}
	return verifySingleCandidate(ctx, f.repo, f.trust, f.admitted[at], f.request)
}
