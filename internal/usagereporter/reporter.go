// Package usagereporter samples the resource usage of the workloads this agent
// runs and emits periodic, size-limited telemetry frames on the existing
// control-plane stream, feeding billing (epic lakehouse_mvp-cff, issue cff.1).
//
// It is the billing peer of the Status Reporter: a different downstream audience
// (billing, not ops). Reserved-capacity model — it reads each pod's resource
// *requests* and counts pods actually observed Running/Ready, never desired or
// KEDA min/max replica counts, all from the core k8s API (no metrics backend).
// See docs/billing/billing-model.md.
//
// A pod is billed only when it can be attributed to a workload by something
// tenant code cannot forge: the labels the agent stamps on what it creates
// itself, or, for a Spark executor, which the driver creates while running
// tenant code, its owner reference to a driver pod the agent created. A
// Running/Ready pod that cannot be attributed is never billed; it is counted
// instead, logged and sent on the report for the control plane to alert on,
// and that count should be zero.
// The one expected exception is brief: when a driver pod is deleted, its
// executors outlive it until the garbage collector removes them, and a sample
// taken in between counts them as unattributed. A count that stays non-zero
// across samples is the signal.
package usagereporter

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/allodium-co/contract/agentpb"

	"github.com/allodium-co/dataplane/internal/domain"
)

// managedBySelector lists the pods this agent created itself — Trino
// warehouse pods, Spark drivers and tool session pods all carry it — and
// classify decides which workload each belongs to. Spark executors do not
// carry it: the driver creates them, so they are listed by executorSelector.
const managedBySelector = "managed-by=platform-agent"

// executorSelector lists every pod a Spark driver creates: the Spark admission
// policy refuses a driver-created pod without this label, and lets it carry
// no label key outside spark-*. Those labels are written by tenant code, so
// they only find the pods; attributeExecutor decides who pays for one, from
// its owner reference alone.
const executorSelector = "spark-role=executor"

// Billing names for Spark: the workload kind and the two components a cluster
// is metered as.
const (
	sparkKind         = "spark"
	componentDriver   = "driver"
	componentExecutor = "executor"
)

// DefaultInterval is the sampling cadence (~60s per the target architecture).
const DefaultInterval = 60 * time.Second

const maxMissedSamples = 5

// k8sGetter is the read-only k8s surface the reporter needs. *k8sclient.Client
// satisfies it; tests inject a fake.
type k8sGetter interface {
	Get(ctx context.Context, path string) ([]byte, int, error)
}

type Config struct {
	Namespace   string
	AgentID     string
	WorkspaceID string
	Region      string // geo+vendor billing code, e.g. eu-se-1
	Interval    time.Duration
}

type Reporter struct {
	cfg      Config
	k8s      k8sGetter
	now      func() time.Time
	lastBeat atomic.Int64
}

func New(cfg Config, k8s k8sGetter) *Reporter {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	r := &Reporter{cfg: cfg, k8s: k8s, now: time.Now}
	r.beat()
	return r
}

func (r *Reporter) beat() {
	r.lastBeat.Store(r.now().UnixNano())
}

func (r *Reporter) Alive() bool {
	return r.now().Sub(time.Unix(0, r.lastBeat.Load())) <= r.cfg.Interval*maxMissedSamples
}

// RunSampler samples every Interval on the agent's own local clock — independent
// of control-plane connectivity — and hands every report to sink (the durable
// buffer), including an empty one (no billable workloads observed): that empty
// report is also the "agent last seen" heartbeat the control plane uses to tell
// an idle-but-alive agent from a dead one, so it must be sent on the same
// schedule as a chargeable sample, not skipped. This is what makes connection
// gaps a delivery delay rather than an estimation: sampling never pauses, only
// delivery does. Runs until ctx is done. See docs/billing/billing-model.md §4.
func (r *Reporter) RunSampler(ctx context.Context, sink func(*agentpb.UsageReport) error) {
	r.beat()
	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.sampleOnce(ctx, sink)
		}
	}
}

// sampleOnce takes one sample, logs how many running pods it could not
// attribute, and hands the report, which carries that count, to sink.
func (r *Reporter) sampleOnce(ctx context.Context, sink func(*agentpb.UsageReport) error) {
	defer r.beat()
	rep, err := r.Sample(ctx)
	if err != nil {
		slog.Warn("usagereporter: sample failed", "err", err)
		return
	}
	if rep.UnattributedPods > 0 {
		slog.Warn("usagereporter: running compute pods attributable to no workload, not billed",
			"sample_id", rep.SampleID, "unattributed_pods", rep.UnattributedPods)
	}
	if err := sink(rep); err != nil {
		slog.Error("usagereporter: buffer append failed", "err", err,
			"sample_id", rep.SampleID)
		return
	}
	slog.Debug("usagereporter: buffered usage sample",
		"sample_id", rep.SampleID, "workloads", len(rep.Workloads), "unattributed_pods", rep.UnattributedPods)
}

// Sample reads the current pod state once and builds a usage report: a line
// per billable group, and the number of Running/Ready pods it listed but could
// not attribute to any workload, and so did not bill. That count is set on
// every report, zero included, so the control plane can alert on it.
//
// The agent's own pods are listed before the executors, so every executor's
// driver is already known when the executor is read: a driver deleted in
// between bills its executors for one more sample rather than showing them as
// unattributed.
func (r *Reporter) Sample(ctx context.Context) (*agentpb.UsageReport, error) {
	managed, err := r.listPods(ctx, managedBySelector)
	if err != nil {
		return nil, err
	}
	executors, err := r.listPods(ctx, executorSelector)
	if err != nil {
		return nil, err
	}

	observedAt := r.now().UTC()
	t := groupPods(managed, executors)

	rep := &agentpb.UsageReport{
		SampleID:         fmt.Sprintf("%s:%d", r.cfg.AgentID, observedAt.Unix()),
		AgentID:          r.cfg.AgentID,
		WorkspaceID:      r.cfg.WorkspaceID,
		Region:           r.cfg.Region,
		ObservedAt:       observedAt,
		IntervalSecs:     int(r.cfg.Interval / time.Second),
		UnattributedPods: t.unattributed,
	}
	for _, key := range t.order {
		if wu, ok := workloadUsage(key, t.groups[key]); ok {
			rep.Workloads = append(rep.Workloads, wu)
		}
	}
	return rep, nil
}

// listPods fetches and decodes the pods matching selector in this agent's
// namespace.
func (r *Reporter) listPods(ctx context.Context, selector string) ([]pod, error) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods?labelSelector=%s", r.cfg.Namespace, selector)
	body, status, err := r.k8s.Get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list pods %s: %w", selector, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list pods: HTTP %d (%s)", status, selector)
	}
	var list podList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode pods %s: %w", selector, err)
	}
	return list.Items, nil
}

// groupPods groups the Running/Ready pods it can attribute by (workload,
// component), in first-seen order, and counts the Running/Ready ones it
// cannot. The agent's own pods are attributed by their labels, executors only
// through their owner reference to a driver among them. A pod in both lists
// is taken once, as the agent's own.
func groupPods(managed, executors []pod) *tally {
	t := &tally{groups: map[groupKey]*groupAgg{}, seen: map[string]bool{}}
	drivers := driverIndex(managed)
	for _, p := range managed {
		key, ok := classifyPod(p)
		t.add(p, key, ok)
	}
	for _, p := range executors {
		key, ok := attributeExecutor(p, drivers)
		t.add(p, key, ok)
	}
	return t
}

// tally accumulates one sample's billable groups and its unattributed count.
type tally struct {
	groups       map[groupKey]*groupAgg
	order        []groupKey
	unattributed int
	seen         map[string]bool // pod UIDs already taken
}

// add takes one listed pod into the sample. Only a Running/Ready pod counts,
// either toward its group when it was attributed (ok) or as unattributed.
func (t *tally) add(p pod, key groupKey, ok bool) {
	if t.duplicate(p.Metadata.UID) || !podRunningReady(p) {
		return
	}
	if !ok {
		t.unattributed++
		return
	}
	t.addToGroup(key, p)
}

// duplicate reports whether the pod with uid was already taken, and marks it
// taken. A pod without a UID cannot be matched, so it is never a duplicate.
func (t *tally) duplicate(uid string) bool {
	if uid == "" {
		return false
	}
	if t.seen[uid] {
		return true
	}
	t.seen[uid] = true
	return false
}

// addToGroup adds p's requests and one replica to key's group, creating the
// group on first sight.
func (t *tally) addToGroup(key groupKey, p pod) {
	g, ok := t.groups[key]
	if !ok {
		g = &groupAgg{}
		t.groups[key] = g
		t.order = append(t.order, key)
	}
	cpu, mem := primaryContainerResources(p)
	g.cpu.add(cpu, g.replicas)
	g.mem.add(mem, g.replicas)
	g.replicas++
}

// driverIndex maps the UID of every Spark driver among the agent's own pods to
// its cluster ID, whatever the driver's phase: a crash-looping driver's
// executors still hold capacity.
func driverIndex(managed []pod) map[string]string {
	drivers := map[string]string{}
	for _, p := range managed {
		key, ok := classifyPod(p)
		if ok && key.kind == sparkKind && p.Metadata.UID != "" {
			drivers[p.Metadata.UID] = key.id
		}
	}
	return drivers
}

// attributeExecutor bills an executor to the Spark cluster whose driver owns
// it. The admission policy makes a driver-created pod name exactly one owner,
// the driver pod itself, so anything else — no owner, several, an owner that
// is not a pod, or a pod the agent did not create as a driver — is not
// attributable. Its labels are never consulted: tenant code wrote them.
func attributeExecutor(p pod, drivers map[string]string) (groupKey, bool) {
	refs := p.Metadata.OwnerReferences
	if len(refs) != 1 {
		return groupKey{}, false
	}
	ref := refs[0]
	if ref.APIVersion != "v1" || ref.Kind != "Pod" {
		return groupKey{}, false
	}
	id, ok := drivers[ref.UID]
	if !ok {
		return groupKey{}, false
	}
	return groupKey{id: id, kind: sparkKind, comp: componentExecutor}, true
}

// workloadUsage builds the ResourceUsage lines for one group. ok is false when
// the group declared no requests at all — nothing to bill, caller should skip it.
func workloadUsage(key groupKey, g *groupAgg) (agentpb.WorkloadUsage, bool) {
	var res []agentpb.ResourceUsage
	if g.cpu.sum > 0 {
		res = append(res, agentpb.ResourceUsage{
			ResourceType: "CPU", Quantity: g.cpu.perReplica(g.replicas), Unit: "vcpu", ReplicaCount: g.replicas,
		})
	}
	if g.mem.sum > 0 {
		res = append(res, agentpb.ResourceUsage{
			ResourceType: "MEMORY", Quantity: g.mem.perReplica(g.replicas), Unit: "gib", ReplicaCount: g.replicas,
		})
	}
	if len(res) == 0 {
		return agentpb.WorkloadUsage{}, false // pod declared no requests — nothing to bill
	}
	return agentpb.WorkloadUsage{
		WorkloadID: key.id, WorkloadKind: key.kind, Component: key.comp, Resources: res,
	}, true
}

type groupKey struct{ id, kind, comp string }

// groupAgg is one (workload, component) group's Running/Ready replicas and
// their summed requests. Replicas need not share a size — a Spark driver sizes
// each executor it creates — and the control plane bills quantity × replicas
// with one line per group and resource, so each line carries the mean request
// per replica and quantity × replicas is the group's summed request.
type groupAgg struct {
	cpu, mem resourceAgg
	replicas int
}

// resourceAgg sums one resource's requests across a group's replicas and
// remembers whether they all asked for the same amount.
type resourceAgg struct {
	sum, first float64
	mixed      bool
}

// add records the request v of the replica that has n replicas before it.
func (a *resourceAgg) add(v float64, n int) {
	if n == 0 {
		a.first = v
	} else if v != a.first {
		a.mixed = true
	}
	a.sum += v
}

// perReplica is the mean request per replica over n replicas. When every
// replica asked for the same amount it is that amount exactly, so a group of
// identical pods never reports a value rounded by summing and dividing.
func (a *resourceAgg) perReplica(n int) float64 {
	if !a.mixed {
		return a.first
	}
	return a.sum / float64(n)
}

// classifier recognises one billable workload kind from a pod's labels and
// returns its (workloadID, kind, component); ok is false when the pod is not
// of that kind.
type classifier func(labels map[string]string) (id, kind, component string, ok bool)

// classifiers are tried in order and the first match wins, so a new billable
// kind is one classifier plus one entry here. Trino comes first because its
// rule is the loosest: any pod with a warehouse-id is a warehouse pod. They
// read only the agent's own pods; Spark executors are attributed by
// attributeExecutor instead.
var classifiers = []classifier{classifyTrino, classifySpark, classifyTool}

// classifyPod is classify for one pod, as the group it belongs to; ok is false
// when no classifier recognises it.
func classifyPod(p pod) (groupKey, bool) {
	id, kind, comp := classify(p.Metadata.Labels)
	return groupKey{id: id, kind: kind, comp: comp}, kind != ""
}

// classify maps a pod's labels to (workloadID, kind, component). Returns an
// empty kind for pods that are not a billable workload.
func classify(labels map[string]string) (id, kind, component string) {
	for _, c := range classifiers {
		if id, kind, component, ok := c(labels); ok {
			return id, kind, component
		}
	}
	return "", "", ""
}

// classifyTrino recognises Trino warehouse pods: app=trino-warehouse +
// warehouse-id, with role=worker on the worker pool and none on the
// coordinator.
func classifyTrino(labels map[string]string) (id, kind, component string, ok bool) {
	if labels["app"] != "trino-warehouse" && labels["warehouse-id"] == "" {
		return "", "", "", false
	}
	comp := "coordinator"
	if labels["role"] == "worker" {
		comp = "worker"
	}
	return labels["warehouse-id"], "trino", comp, true
}

// classifySpark recognises a Spark cluster's driver pod by the labels the
// agent puts on the driver Deployment: app=spark-cluster and the cluster-id it
// is billed to. A driver without a cluster ID cannot be attributed to a
// cluster, so it is not billed.
func classifySpark(labels map[string]string) (id, kind, component string, ok bool) {
	cid := labels["cluster-id"]
	if labels["app"] != "spark-cluster" || cid == "" {
		return "", "", "", false
	}
	return cid, sparkKind, componentDriver, true
}

// classifyTool recognises tool session pods. The workload is the session and
// the component is the catalog tool it runs (e.g. marimo), so sizes and prices
// can differ per tool. A tool-session pod without a session ID cannot be
// attributed to a session, so it is not billed.
func classifyTool(labels map[string]string) (id, kind, component string, ok bool) {
	sid := labels[domain.ToolSessionLabelID]
	if labels[domain.ToolSessionLabelApp] != domain.ToolSessionAppValue || sid == "" {
		return "", "", "", false
	}
	return sid, "tool", labels[domain.ToolSessionLabelTool], true
}

// podRunningReady reports whether a pod is both phase=Running and Ready=True —
// the only state we bill (a Pending/CrashLoopBackOff/Terminating pod is not
// consuming reserved capacity we charge for). See billing-model.md §1/§5.
func podRunningReady(p pod) bool {
	if p.Status.Phase != "Running" {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True"
		}
	}
	return false
}

func primaryContainerResources(p pod) (cpuVCPU, memGiB float64) {
	if len(p.Spec.Containers) == 0 {
		return 0, 0
	}
	c := p.Spec.Containers[0]
	return containerCPU(c), parseMemGiB(c.Resources.Requests.Memory)
}

func containerCPU(c podContainer) float64 {
	if v := parseCPU(c.Resources.Limits.CPU); v > 0 {
		return v
	}
	return parseCPU(c.Resources.Requests.CPU)
}

// parseCPU converts a k8s CPU quantity to vCPU: "500m" -> 0.5, "2" -> 2.
func parseCPU(s string) float64 {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "m") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "m"), 64)
		if err != nil {
			return 0
		}
		return n / 1000
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return n
}

// memSuffixes are ordered longest-first so binary (Gi) suffixes match before
// their decimal (G) prefixes.
var memSuffixes = []struct {
	suf  string
	mult float64
}{
	{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40}, {"Pi", 1 << 50},
	{"k", 1e3}, {"K", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12}, {"P", 1e15},
}

const bytesPerGiB = 1 << 30

// parseMemGiB converts a k8s memory quantity to GiB: "512Mi" -> 0.5, "2Gi" -> 2,
// "1G" -> ~0.931, plain bytes -> value/2^30.
func parseMemGiB(s string) float64 {
	s = strings.TrimSpace(s)
	for _, m := range memSuffixes {
		if strings.HasSuffix(s, m.suf) {
			n, err := strconv.ParseFloat(strings.TrimSuffix(s, m.suf), 64)
			if err != nil {
				return 0
			}
			return n * m.mult / bytesPerGiB
		}
	}
	n, err := strconv.ParseFloat(s, 64) // plain bytes
	if err != nil {
		return 0
	}
	return n / bytesPerGiB
}

// podList is the subset of the k8s PodList we read.
type podList struct {
	Items []pod `json:"items"`
}

type pod struct {
	Metadata struct {
		UID             string            `json:"uid"`
		Labels          map[string]string `json:"labels"`
		OwnerReferences []ownerReference  `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Containers []podContainer `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

// ownerReference is the part of a pod's owner reference that attributes a
// Spark executor to its driver.
type ownerReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	UID        string `json:"uid"`
}

type podContainer struct {
	Resources struct {
		Requests resourceList `json:"requests"`
		Limits   resourceList `json:"limits"`
	} `json:"resources"`
}

type resourceList struct {
	CPU    string `json:"cpu"`
	Memory string `json:"memory"`
}
