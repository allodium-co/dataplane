package releaseapplier

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
)

const detailSeparator = "; "

type waitProgress struct {
	done    bool
	waiting string
	health  diagnosis

	stalled   string
	stalledAt string
}

func (p waitProgress) explain() string {
	return joinDetails(p.waiting, p.health.detail)
}

func joinDetails(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(part string) bool { return part == "" }), detailSeparator)
}

func (p waitProgress) showsNoBlock() bool {
	return p.done || (p.health.podsSeen && p.health.blocked == "")
}

func (p waitProgress) severity() int {
	switch {
	case p.health.blocked != "":
		return 3
	case p.stalled != "":
		return 2
	case p.health.crashLooping:
		return 1
	default:
		return 0
	}
}

func (p waitProgress) and(next waitProgress) waitProgress {
	if next.done {
		return p
	}
	if p.done {
		return next
	}
	worst := p
	if next.severity() > p.severity() {
		worst = next
	}
	worst.health.podsSeen = p.health.podsSeen && next.health.podsSeen
	return worst
}

func (s *session) rolloutOf(ctx context.Context, view *clusterView, workloads []objectKey) (waitProgress, error) {
	overall := waitProgress{done: true}
	for _, key := range workloads {
		progress, err := s.workloadProgress(ctx, view, key)
		if err != nil {
			return waitProgress{}, err
		}
		overall = overall.and(progress)
	}
	return overall, nil
}

func (s *session) workloadProgress(ctx context.Context, view *clusterView, key objectKey) (waitProgress, error) {
	live, found, err := view.get(ctx, key)
	if err != nil {
		return waitProgress{}, err
	}
	if !found {
		return waitProgress{waiting: key.String() + " does not exist"}, nil
	}
	progress := rolloutProgress(key, live)
	if progress.done {
		return progress, nil
	}
	progress.health, err = view.diagnose(ctx, key, live)
	if !s.gaveUpDuringThisStep(progress) {
		progress.stalled = ""
	}
	return progress, err
}

func wantedReplicas(live map[string]any) int64 {
	return number(live, 1, "spec", "replicas")
}

func hasUnobservedChange(live map[string]any) bool {
	return number(live, 0, "status", "observedGeneration") < number(live, 1, "metadata", "generation")
}

func rolloutProgress(key objectKey, live map[string]any) waitProgress {
	if wantedReplicas(live) == 0 {
		return waitProgress{done: true}
	}
	if hasUnobservedChange(live) {
		return waitProgress{waiting: key.String() + " has an unobserved change"}
	}
	progress := replicaProgress(key, live)
	if condition, gaveUp := exceededDeadline(live); gaveUp {
		progress.stalled = fmt.Sprintf("%s: %s: %s", key, text(condition, "reason"), text(condition, "message"))
		progress.stalledAt = cmp.Or(text(condition, "lastUpdateTime"), text(condition, "lastTransitionTime"))
	}
	return progress
}

func replicaProgress(key objectKey, live map[string]any) waitProgress {
	replicas := wantedReplicas(live)
	updated := number(live, 0, "status", "updatedReplicas")
	if number(live, 0, "status", "replicas") > updated {
		return waitProgress{waiting: key.String() + " still runs replicas of the previous revision"}
	}
	ready := min(updated, number(live, 0, "status", "readyReplicas"), number(live, 0, "status", "availableReplicas"))
	if ready < replicas {
		return waitProgress{waiting: fmt.Sprintf("%s has %d of %d replicas updated and available", key, ready, replicas)}
	}
	return waitProgress{done: true}
}

func exceededDeadline(live map[string]any) (map[string]any, bool) {
	condition, found := findCondition(live, "Progressing")
	return condition, found && text(condition, "status") == "False" && text(condition, "reason") == "ProgressDeadlineExceeded"
}

func findCondition(live map[string]any, kind string) (map[string]any, bool) {
	for _, condition := range items(live, "status", "conditions") {
		if text(condition, "type") == kind {
			return condition, true
		}
	}
	return nil, false
}

func conditionThatHolds(live map[string]any, kind, reason string) map[string]any {
	condition, _ := findCondition(live, kind)
	if text(condition, "status") != "True" || text(condition, "reason") != reason {
		return nil
	}
	return condition
}
