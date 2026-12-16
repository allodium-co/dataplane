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
	eligible []targetCandidate
}

func newFeed(repo Repository, tc trustContext, vreq validatedRequest, admitted []targetCandidate) Feed {
	eligible := filterNonRevoked(admitted, tc.revocations)
	slices.SortFunc(eligible, newestTargetFirst)
	return Feed{repo: repo, trust: tc, request: vreq, eligible: eligible}
}

func newestTargetFirst(a, b targetCandidate) int {
	if isNewerCandidate(a, b) {
		return -1
	}
	return 1
}

func (f Feed) Releases() []release.Target {
	targets := make([]release.Target, 0, len(f.eligible))
	for _, cand := range f.eligible {
		targets = append(targets, cand.target)
	}
	return targets
}

func (f Feed) Verify(ctx context.Context, target release.Target) (Candidate, error) {
	at := slices.IndexFunc(f.eligible, func(cand targetCandidate) bool {
		return cand.path == target.Path && cand.target.Digest() == target.Digest()
	})
	if at < 0 {
		return Candidate{}, refuse(ReasonNoRelease, fmt.Sprintf("release %s is not one this feed offers", target.Custom.Version), nil)
	}
	return verifySingleCandidate(ctx, f.repo, f.trust, f.eligible[at], f.request)
}
