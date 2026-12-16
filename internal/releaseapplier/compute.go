package releaseapplier

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

type computeKind struct {
	name     string
	list     string
	podLabel string
}

var computeKinds = []computeKind{
	{name: "warehouse", list: "warehouses", podLabel: "warehouse-id"},
	{name: "Spark cluster", list: "sparkClusters", podLabel: "cluster-id"},
}

type computeWorkload struct {
	kind    computeKind
	id      string
	phase   string
	message string
	wanted  bool
}

type computeState struct {
	installed    bool
	reconciledAt string
	workloads    []computeWorkload
}

func (s *session) computeNamespace() string {
	return strings.TrimSpace(s.cfg.Render.NamespaceMap[releaseverifier.NamespaceRoleCompute])
}

func (s *session) readCompute(ctx context.Context) (computeState, error) {
	specs, err := s.deps.Cluster.List(ctx, clusterSpecType, s.computeNamespace())
	if err != nil {
		return computeState{}, err
	}
	state := computeState{installed: len(specs) > 0}
	for _, spec := range specs {
		state.reconciledAt = max(state.reconciledAt, text(spec, "status", "lastReconcileTime"))
		for _, kind := range computeKinds {
			state.workloads = append(state.workloads, kind.observedIn(spec)...)
		}
	}
	return state, nil
}

func (k computeKind) observedIn(spec map[string]any) []computeWorkload {
	var out []computeWorkload
	for _, observed := range items(spec, "status", k.list) {
		id := text(observed, "id")
		out = append(out, computeWorkload{
			kind:    k,
			id:      id,
			phase:   text(observed, "phase"),
			message: text(observed, "message"),
			wanted:  slices.ContainsFunc(items(spec, "spec", k.list), func(desired map[string]any) bool { return text(desired, "id") == id }),
		})
	}
	return out
}

func (s *session) runningCompute(ctx context.Context) ([]string, error) {
	compute, err := s.readCompute(ctx)
	if err != nil {
		return nil, err
	}
	var running []string
	if unfinished := s.state.Status.Operation; unfinished != nil {
		running = slices.Clone(unfinished.RunningCompute)
	}
	for _, workload := range compute.workloads {
		if workload.phase == string(clusterspec.PhaseRunning) {
			running = append(running, workload.id)
		}
	}
	slices.Sort(running)
	return slices.Compact(running), nil
}

func (s *session) computeProgress(ctx context.Context, view *clusterView, compute computeState, objects []releaseverifier.RenderedObject) (waitProgress, error) {
	if !compute.installed || s.noAgentIsExpected(compute, objects) {
		return waitProgress{done: true}, nil
	}
	if compute.reconciledAt == s.state.Status.Operation.AgentReconciledAt {
		return waitProgress{waiting: "the agent has not reconciled the ClusterSpec since the watch period began"}, nil
	}
	overall := waitProgress{done: true}
	for _, workload := range compute.workloads {
		if !s.brokeDuringTheOperation(workload) {
			continue
		}
		progress, err := s.brokenComputeProgress(ctx, view, workload)
		if err != nil {
			return waitProgress{}, err
		}
		overall = overall.and(progress)
	}
	return overall, nil
}

func (s *session) noAgentIsExpected(compute computeState, objects []releaseverifier.RenderedObject) bool {
	inCompute := func(obj releaseverifier.RenderedObject) bool { return obj.Namespace == s.computeNamespace() }
	return compute.reconciledAt == "" && len(scalableKeys(objects, inCompute)) == 0
}

func (s *session) brokeDuringTheOperation(workload computeWorkload) bool {
	return workload.wanted &&
		workload.phase == string(clusterspec.PhaseError) &&
		slices.Contains(s.state.Status.Operation.RunningCompute, workload.id)
}

func (s *session) brokenComputeProgress(ctx context.Context, view *clusterView, workload computeWorkload) (waitProgress, error) {
	deployments, err := view.list(ctx, deploymentType, s.computeNamespace())
	if err != nil {
		return waitProgress{}, err
	}
	var keys []objectKey
	for _, deployment := range deployments {
		if text(deployment, "metadata", "labels", workload.kind.podLabel) == workload.id {
			keys = append(keys, objectKey{apiVersion: deploymentType.apiVersion, kind: deploymentType.kind, namespace: s.computeNamespace(), name: text(deployment, "metadata", "name")})
		}
	}
	progress, err := s.rolloutOf(ctx, view, keys)
	if progress.done {
		progress.health.podsSeen = true
	}
	progress.done = false
	progress.waiting = fmt.Sprintf("%s %s ran before the update and is in error after it: %s", workload.kind.name, workload.id, workload.message)
	return progress, err
}
