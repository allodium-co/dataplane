// Package usagereporter samples the resource usage of the workloads this agent
// runs and emits periodic, size-limited telemetry frames on the existing
// control-plane stream, feeding billing (epic lakehouse_mvp-cff, issue cff.1).
//
// It is the billing peer of the Status Reporter: a different downstream audience
// (billing, not ops). Reserved-capacity model — it reads each pod's resource
// *requests* and counts pods actually observed Running/Ready, never desired or
// KEDA min/max replica counts, all from the core k8s API (no metrics backend).
// See docs/billing/billing-model.md.
package usagereporter

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/allodium-co/contract/agentpb"

	"github.com/allodium-co/dataplane/internal/domain"
)

// managedBySelector restricts the sample to pods this agent created — never
// customer, system, or other-namespace pods. Every workload the agent spawns —
// Trino warehouses, Spark clusters and tool sessions — stamps this label, so
// one selector lists them all and classify decides which are billable.
const managedBySelector = "managed-by=platform-agent"

// DefaultInterval is the sampling cadence (~60s per the target architecture).
const DefaultInterval = 60 * time.Second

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
	cfg Config
	k8s k8sGetter
	now func() time.Time // injectable for tests
}

func New(cfg Config, k8s k8sGetter) *Reporter {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	return &Reporter{cfg: cfg, k8s: k8s, now: time.Now}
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
	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rep, err := r.Sample(ctx)
			if err != nil {
				slog.Warn("usagereporter: sample failed", "err", err)
				continue
			}
			if err := sink(rep); err != nil {
				slog.Error("usagereporter: buffer append failed", "err", err,
					"sample_id", rep.SampleID)
				continue
			}
			slog.Debug("usagereporter: buffered usage sample",
				"sample_id", rep.SampleID, "workloads", len(rep.Workloads))
		}
	}
}

// Sample reads the current pod state once and builds a usage report. Exported so
// the future durable-buffer path (cff.1.2) can drive sampling on its own clock.
func (r *Reporter) Sample(ctx context.Context) (*agentpb.UsageReport, error) {
	items, err := r.listPods(ctx)
	if err != nil {
		return nil, err
	}

	observedAt := r.now().UTC()
	groups, order := groupPods(items)

	rep := &agentpb.UsageReport{
		SampleID:     fmt.Sprintf("%s:%d", r.cfg.AgentID, observedAt.Unix()),
		AgentID:      r.cfg.AgentID,
		WorkspaceID:  r.cfg.WorkspaceID,
		Region:       r.cfg.Region,
		ObservedAt:   observedAt,
		IntervalSecs: int(r.cfg.Interval / time.Second),
	}
	for _, key := range order {
		if wu, ok := workloadUsage(key, groups[key]); ok {
			rep.Workloads = append(rep.Workloads, wu)
		}
	}
	return rep, nil
}

// listPods fetches and decodes the billable-pod list for this agent's namespace.
func (r *Reporter) listPods(ctx context.Context) ([]pod, error) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods?labelSelector=%s", r.cfg.Namespace, managedBySelector)
	body, status, err := r.k8s.Get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list pods: HTTP %d", status)
	}
	var list podList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode pods: %w", err)
	}
	return list.Items, nil
}

// groupPods groups Running/Ready billable pods by (workload, component), in
// first-seen order. Replicas within a group share a size (same deployment), so
// we keep one per-replica request and a count.
func groupPods(items []pod) (map[groupKey]*groupAgg, []groupKey) {
	groups := map[groupKey]*groupAgg{}
	var order []groupKey
	for _, p := range items {
		if !podRunningReady(p) {
			continue
		}
		id, kind, comp := classify(p.Metadata.Labels)
		if kind == "" {
			continue // not a recognised billable workload
		}
		key := groupKey{id: id, kind: kind, comp: comp}
		g, ok := groups[key]
		if !ok {
			cpu, mem := podRequests(p)
			g = &groupAgg{cpuVCPU: cpu, memGiB: mem}
			groups[key] = g
			order = append(order, key)
		}
		g.replicas++
	}
	return groups, order
}

// workloadUsage builds the ResourceUsage lines for one group. ok is false when
// the group declared no requests at all — nothing to bill, caller should skip it.
func workloadUsage(key groupKey, g *groupAgg) (agentpb.WorkloadUsage, bool) {
	var res []agentpb.ResourceUsage
	if g.cpuVCPU > 0 {
		res = append(res, agentpb.ResourceUsage{
			ResourceType: "CPU", Quantity: g.cpuVCPU, Unit: "vcpu", ReplicaCount: g.replicas,
		})
	}
	if g.memGiB > 0 {
		res = append(res, agentpb.ResourceUsage{
			ResourceType: "MEMORY", Quantity: g.memGiB, Unit: "gib", ReplicaCount: g.replicas,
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

type groupAgg struct {
	cpuVCPU  float64
	memGiB   float64
	replicas int
}

// classifier recognises one billable workload kind from a pod's labels and
// returns its (workloadID, kind, component); ok is false when the pod is not
// of that kind.
type classifier func(labels map[string]string) (id, kind, component string, ok bool)

// classifiers are tried in order and the first match wins, so a new billable
// kind is one classifier plus one entry here. Trino comes first because its
// rule is the loosest: any pod with a warehouse-id is a warehouse pod.
var classifiers = []classifier{classifyTrino, classifyTool}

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

// podRequests sums the CPU (vCPU) and memory (GiB) resource requests across all
// containers in the pod — sidecars included, since their requests are capacity
// reserved for the workload just the same.
func podRequests(p pod) (cpuVCPU, memGiB float64) {
	for _, c := range p.Spec.Containers {
		if v := c.Resources.Requests.CPU; v != "" {
			cpuVCPU += parseCPU(v)
		}
		if v := c.Resources.Requests.Memory; v != "" {
			memGiB += parseMemGiB(v)
		}
	}
	return cpuVCPU, memGiB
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
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Containers []struct {
			Resources struct {
				Requests struct {
					CPU    string `json:"cpu"`
					Memory string `json:"memory"`
				} `json:"requests"`
			} `json:"resources"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}
