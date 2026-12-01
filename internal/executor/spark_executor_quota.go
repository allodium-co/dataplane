package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

// This file tells when the tenant's Spark executor quota keeps a cluster from
// getting its executors. The quota refuses an executor pod at admission, so
// the refusal leaves no Pod and no Event, and the only place it is written
// down is the driver's log, which carries tenant output and is never read. So
// the agent compares the size of one of the cluster's executors with the
// quota's hard limits, which the chart hands it as config, and with what the
// executors that exist already use.
//
// As in workload_health.go, a status crosses to the control plane. Every
// message here is built from numbers and fixed text only; the pod fields read
// are owner UIDs, the priority class, resource limits and the phase, and none
// of them is ever copied into a message.

// SparkExecutorQuota is the hard limits of the tenant's executor
// ResourceQuota: the most executor pods at once, and the most CPU and memory
// all executors together may be limited to. The zero value means not
// configured.
type SparkExecutorQuota struct {
	Pods   int
	CPU    resource.Quantity
	Memory resource.Quantity
}

// configured reports whether any limit is set. The agent's config sets all
// three or none.
func (q SparkExecutorQuota) configured() bool {
	return q.Pods != 0 || !q.CPU.IsZero() || !q.Memory.IsZero()
}

// hard is the quota's limits as amounts.
func (q SparkExecutorQuota) hard() quotaAmounts {
	return quotaAmounts{pods: int64(q.Pods), milliCPU: q.CPU.MilliValue(), memory: q.Memory.Value()}
}

// quotaAmounts is what the executor quota counts: pods, CPU limits in
// millicores and memory limits in bytes.
type quotaAmounts struct {
	pods, milliCPU, memory int64
}

func (a quotaAmounts) plus(b quotaAmounts) quotaAmounts {
	return quotaAmounts{pods: a.pods + b.pods, milliCPU: a.milliCPU + b.milliCPU, memory: a.memory + b.memory}
}

func (a quotaAmounts) minus(b quotaAmounts) quotaAmounts {
	return quotaAmounts{pods: a.pods - b.pods, milliCPU: a.milliCPU - b.milliCPU, memory: a.memory - b.memory}
}

// fitsIn reports whether a fits in room on every amount the quota counts.
func (a quotaAmounts) fitsIn(room quotaAmounts) bool {
	return a.pods <= room.pods && a.milliCPU <= room.milliCPU && a.memory <= room.memory
}

// Spark's default executor memory overhead, which Spark adds to the executor
// memory to make the executor pod's memory request and limit: a tenth of the
// executor memory, and at least 384 MiB. The agent sets neither the factor
// nor an overhead, so the defaults are what every executor pod asks for.
const (
	sparkMemoryOverheadDivisor = 10
	sparkMinMemoryOverheadMiB  = 384
)

// maxExecutorMiB bounds the executor memory the agent works out sizes for,
// so the memory with its overhead, in bytes, always fits an int64. Anything
// larger is far beyond any quota, and Spark would not start on it either.
const maxExecutorMiB = math.MaxInt64 >> 21

// sparkByteShift is the power of two each unit letter of a Spark byte string
// stands for. A bare number is MiB for spark.executor.memory.
var sparkByteShift = map[string]uint{"": 20, "b": 0, "k": 10, "m": 20, "g": 30, "t": 40, "p": 50}

// sparkExecutorCores is the CPU each executor gets, 1 when the spec sets
// none.
func sparkExecutorCores(c domain.SparkClusterSpec) int {
	if c.ExecutorCores <= 0 {
		return 1
	}
	return c.ExecutorCores
}

// sparkExecutorInstances is how many executors the cluster asks for, 1 when
// the spec sets none.
func sparkExecutorInstances(c domain.SparkClusterSpec) int {
	if c.ExecutorInstances <= 0 {
		return 1
	}
	return c.ExecutorInstances
}

// sparkExecutorMemory is the executor memory the cluster renders, "1g" when
// the spec sets none.
func sparkExecutorMemory(c domain.SparkClusterSpec) string {
	return orDef(c.ExecutorMemory, "1g")
}

// sparkExecutorNeed is what one of the cluster's executor pods counts against
// the quota: one pod, its cores, and its memory with Spark's overhead, as
// Spark rounds them, in whole MiB. False when the executor memory is not a
// Spark byte string the agent can size.
func sparkExecutorNeed(c domain.SparkClusterSpec) (quotaAmounts, bool) {
	mib, ok := sparkMemoryMiB(sparkExecutorMemory(c))
	if !ok {
		return quotaAmounts{}, false
	}
	overhead := max(mib/sparkMemoryOverheadDivisor, sparkMinMemoryOverheadMiB)
	return quotaAmounts{
		pods:     1,
		milliCPU: int64(sparkExecutorCores(c)) * 1000,
		memory:   (mib + overhead) << 20,
	}, true
}

// sparkMemoryMiB reads a Spark byte string as spark.executor.memory does, in
// whole MiB, rounded down: a bare number is MiB, and the unit letters k, m,
// g, t and p, of either case and with or without a b, are binary multiples; a
// bare b is bytes.
func sparkMemoryMiB(s string) (int64, bool) {
	m := sparkByteString.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(s, m[1]), 10, 64)
	if err != nil {
		return 0, false
	}
	unit := strings.TrimSuffix(strings.ToLower(m[1]), "b")
	if m[1] != "" && unit == "" {
		unit = "b"
	}
	return shiftToMiB(n, sparkByteShift[unit])
}

// shiftToMiB is n units of 2^shift bytes in whole MiB, false when it is more
// than maxExecutorMiB.
func shiftToMiB(n int64, shift uint) (int64, bool) {
	if shift < 20 {
		return n >> (20 - shift), true
	}
	up := shift - 20
	if n > maxExecutorMiB>>up {
		return 0, false
	}
	return n << up, true
}

// checkSparkExecutorFitsQuota refuses a spec whose single executor needs more
// CPU or memory than the whole executor quota allows. Spark would ask for
// that executor forever and the quota would refuse it every time, so the
// cluster's driver would come up and never run a query. Without a configured
// quota, or with an executor memory it cannot size, it refuses nothing.
func (e *Executor) checkSparkExecutorFitsQuota(c domain.SparkClusterSpec) error {
	q := e.cfg.SparkExecutorQuota
	need, ok := sparkExecutorNeed(c)
	if !q.configured() || !ok {
		return nil
	}
	if err := executorExceedsQuota(need, q.hard()); err != nil {
		return refuseSpec("spark cluster", err)
	}
	return nil
}

// executorExceedsQuota says which of one executor's CPU and memory exceeds
// the quota's hard limit, and is nil when neither does.
func executorExceedsQuota(need, hard quotaAmounts) error {
	if need.milliCPU > hard.milliCPU {
		return fmt.Errorf("one executor needs %s CPU, more than the tenant's Spark executor quota allows (%s CPU), so no executor could ever start",
			formatCPU(need.milliCPU), formatCPU(hard.milliCPU))
	}
	if need.memory > hard.memory {
		return fmt.Errorf("one executor needs %s of memory, more than the tenant's Spark executor quota allows (%s of memory), so no executor could ever start",
			formatMemory(need.memory), formatMemory(hard.memory))
	}
	return nil
}

// readySparkClusterPhase is the phase of a Spark cluster whose driver is
// ready: running, unless the executor quota has no room for the executors it
// is missing (sparkQuotaPhase). Without a configured quota, or when the pods
// cannot be read, it is running with no message: a failed read must never
// change the phase.
func (e *Executor) readySparkClusterPhase(ctx context.Context, c domain.SparkClusterSpec) (domain.Phase, string) {
	q := e.cfg.SparkExecutorQuota
	need, ok := sparkExecutorNeed(c)
	if !q.configured() || !ok {
		return clusterspec.PhaseRunning, ""
	}
	have, used, err := e.sparkExecutorUsage(ctx, c.ID)
	if err != nil {
		slog.Warn("spark cluster: cannot read executor pods", "cluster_id", c.ID, "err", err)
		return clusterspec.PhaseRunning, ""
	}
	return sparkQuotaPhase(executorQuotaView{
		need: need, want: sparkExecutorInstances(c), have: have, used: used, hard: q.hard(),
	})
}

// executorQuotaView is what a ready Spark cluster's phase is decided from.
type executorQuotaView struct {
	// need is what one of the cluster's executors counts against the quota.
	need quotaAmounts
	// want is how many executors the cluster asks for, and have how many it
	// has.
	want, have int
	// used is what every executor in the quota counts against it now, and
	// hard is the quota's limits.
	used, hard quotaAmounts
}

// sparkQuotaPhase is the phase of a Spark cluster whose driver is ready. It
// is running with no message when the cluster has every executor it asks
// for, or when the quota has room for another: Spark is still creating them,
// or something the agent cannot attribute is wrong, and it says nothing. When
// the quota has no room, the quota is what refuses them: starting while the
// cluster has no executor, since it cannot run a query, and running with
// fewer executors otherwise, both saying so.
func sparkQuotaPhase(v executorQuotaView) (domain.Phase, string) {
	if v.have >= v.want || v.need.fitsIn(v.hard.minus(v.used)) {
		return clusterspec.PhaseRunning, ""
	}
	msg := quotaFullMessage(v)
	if v.have == 0 {
		return clusterspec.PhaseStarting, msg
	}
	return clusterspec.PhaseRunning, msg
}

// quotaFullMessage says the quota has no room for the cluster's next
// executor, with what the quota counts and what one executor needs.
func quotaFullMessage(v executorQuotaView) string {
	return fmt.Sprintf("the Spark driver has %d of %d executors: the tenant's Spark executor quota has no room for another "+
		"(in use: %s of %s CPU, %s of %s memory, %d of %d pods; one executor needs %s CPU and %s memory)",
		v.have, v.want,
		formatCPU(v.used.milliCPU), formatCPU(v.hard.milliCPU),
		formatMemory(v.used.memory), formatMemory(v.hard.memory),
		v.used.pods, v.hard.pods,
		formatCPU(v.need.milliCPU), formatMemory(v.need.memory))
}

// formatCPU is millicores as a number of CPUs, such as 4 or 1.5.
func formatCPU(milli int64) string {
	return strconv.FormatFloat(float64(milli)/1000, 'f', -1, 64)
}

// formatMemory is bytes as a Kubernetes quantity: in the largest binary unit
// that divides it when it is whole MiB, as Spark and the chart's defaults
// size memory, and in decimal units otherwise, such as a quota set in G.
func formatMemory(bytes int64) string {
	if bytes%(1<<20) == 0 {
		return resource.NewQuantity(bytes, resource.BinarySI).String()
	}
	return resource.NewQuantity(bytes, resource.DecimalSI).String()
}

// sparkExecutorSelector selects every Spark executor pod in the namespace.
// Spark labels each executor it creates spark-role=executor, and admission
// refuses a driver-created pod without the label.
const sparkExecutorSelector = "spark-role=executor"

// podUID is the part of a pod an owner reference names it by.
type podUID struct {
	Metadata struct {
		UID string `json:"uid"`
	} `json:"metadata"`
}

// executorPod is the part of an executor pod the quota is read from: its
// owner, whether it is being deleted, its class, its containers' limits and
// its phase. Nothing a container or tenant code can write is decoded.
type executorPod struct {
	Metadata struct {
		DeletionTimestamp *string `json:"deletionTimestamp"`
		OwnerReferences   []struct {
			UID string `json:"uid"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		PriorityClassName string `json:"priorityClassName"`
		Containers        []struct {
			Resources struct {
				Limits map[string]resource.Quantity `json:"limits"`
			} `json:"resources"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

// terminal reports whether the pod has ended. The quota no longer counts it.
func (p executorPod) terminal() bool {
	return p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed"
}

// liveExecutorOf reports whether the pod is an executor of one of drivers
// that is not on its way out. Spark puts exactly one owner reference on every
// executor, to the driver pod that created it.
func (p executorPod) liveExecutorOf(drivers map[string]bool) bool {
	owners := p.Metadata.OwnerReferences
	return p.Metadata.DeletionTimestamp == nil && len(owners) == 1 && drivers[owners[0].UID]
}

// limits is what the pod counts against the quota: itself, and the sum of
// its containers' CPU and memory limits.
func (p executorPod) limits() quotaAmounts {
	a := quotaAmounts{pods: 1}
	for _, c := range p.Spec.Containers {
		cpu, memory := c.Resources.Limits["cpu"], c.Resources.Limits["memory"]
		a.milliCPU += cpu.MilliValue()
		a.memory += memory.Value()
	}
	return a
}

// sparkExecutorUsage is how many live executors the cluster has, and what
// every executor pod in the quota counts against it.
func (e *Executor) sparkExecutorUsage(ctx context.Context, clusterID string) (int, quotaAmounts, error) {
	drivers, err := listPods[podUID](ctx, e, scDriverPodSelector(clusterID))
	if err != nil {
		return 0, quotaAmounts{}, err
	}
	executors, err := listPods[executorPod](ctx, e, sparkExecutorSelector)
	if err != nil {
		return 0, quotaAmounts{}, err
	}
	have, used := sparkExecutorUse(executors, podUIDs(drivers), e.cfg.SparkExecutorPriorityClass)
	return have, used, nil
}

// podUIDs is the set of the pods' UIDs.
func podUIDs(pods []podUID) map[string]bool {
	uids := make(map[string]bool, len(pods))
	for _, p := range pods {
		uids[p.Metadata.UID] = true
	}
	return uids
}

// sparkExecutorUse counts the live executors of drivers among pods, and sums
// what the pods that carry class and have not ended count against the quota.
// A pod being deleted is still counted against the quota, as the quota
// counts it until it is gone, but is no longer one of the cluster's
// executors.
func sparkExecutorUse(pods []executorPod, drivers map[string]bool, class string) (int, quotaAmounts) {
	var (
		have int
		used quotaAmounts
	)
	for _, p := range pods {
		if p.terminal() {
			continue
		}
		if p.Spec.PriorityClassName == class {
			used = used.plus(p.limits())
		}
		if p.liveExecutorOf(drivers) {
			have++
		}
	}
	return have, used
}

// listPods lists the pods matching selector in the agent's namespace, decoded
// as T.
func listPods[T any](ctx context.Context, e *Executor, selector string) ([]T, error) {
	body, status, err := e.k8s.Get(ctx, e.namespacePath("pods")+"?labelSelector="+selector)
	if err != nil {
		return nil, fmt.Errorf("list pods %s: %w", selector, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list pods %s: HTTP %d", selector, status)
	}
	var list struct {
		Items []T `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode pods %s: %w", selector, err)
	}
	return list.Items, nil
}
