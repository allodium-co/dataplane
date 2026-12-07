package executor

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

// testQuota is a small executor quota: 20 pods, 4 CPU, 16Gi.
func testQuota() SparkExecutorQuota {
	return SparkExecutorQuota{Pods: 20, CPU: resource.MustParse("4"), Memory: resource.MustParse("16Gi")}
}

const mib = int64(1) << 20

// TestSparkMemoryMiB pins that executor memory is read as Spark reads
// spark.executor.memory: a bare number is MiB, unit letters are binary of
// either case with or without a b, a bare b is bytes, and the result is
// rounded down to whole MiB.
func TestSparkMemoryMiB(t *testing.T) {
	tests := []struct {
		in     string
		want   int64
		wantOK bool
	}{
		{"1024", 1024, true},
		{"512m", 512, true},
		{"512M", 512, true},
		{"512mb", 512, true},
		{"4g", 4096, true},
		{"4G", 4096, true},
		{"4gb", 4096, true},
		{"4GB", 4096, true},
		{"4Gb", 4096, true},
		{"1t", 1 << 20, true},
		{"1p", 1 << 30, true},
		{"2048k", 2, true},
		{"2048KB", 2, true},
		{"1500k", 1, true},
		{"1048576b", 1, true},
		{"1048576B", 1, true},
		{"4095p", 4095 << 30, true},
		{"4096p", 0, false},
		{"99999999999999999999", 0, false},
		{"4 g", 0, false},
		{"4x", 0, false},
		{"", 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got, ok := sparkMemoryMiB(tc.in)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("sparkMemoryMiB(%q) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// TestSparkExecutorNeed pins one executor's size: its cores, default 1, and
// its memory, default 1g, plus Spark's overhead of a tenth, at least 384 MiB.
func TestSparkExecutorNeed(t *testing.T) {
	tests := []struct {
		name   string
		spec   domain.SparkClusterSpec
		want   quotaAmounts
		wantOK bool
	}{
		{"defaults: 1 core, 1g with the 384MiB floor", domain.SparkClusterSpec{},
			quotaAmounts{pods: 1, milliCPU: 1000, memory: (1024 + 384) * mib}, true},
		{"the floor still applies just under 3840MiB", domain.SparkClusterSpec{ExecutorMemory: "3000m"},
			quotaAmounts{pods: 1, milliCPU: 1000, memory: (3000 + 384) * mib}, true},
		{"a tenth exactly at the floor", domain.SparkClusterSpec{ExecutorMemory: "3840m"},
			quotaAmounts{pods: 1, milliCPU: 1000, memory: (3840 + 384) * mib}, true},
		{"a tenth above the floor, rounded down", domain.SparkClusterSpec{ExecutorMemory: "4g", ExecutorCores: 4},
			quotaAmounts{pods: 1, milliCPU: 4000, memory: (4096 + 409) * mib}, true},
		{"many cores", domain.SparkClusterSpec{ExecutorCores: 64},
			quotaAmounts{pods: 1, milliCPU: 64000, memory: (1024 + 384) * mib}, true},
		{"a memory it cannot size", domain.SparkClusterSpec{ExecutorMemory: "8192p"}, quotaAmounts{}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := sparkExecutorNeed(tc.spec)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("sparkExecutorNeed = (%+v, %v), want (%+v, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// TestFormatQuotaAmounts pins how CPU and memory read in a message.
func TestFormatQuotaAmounts(t *testing.T) {
	for milli, want := range map[int64]string{0: "0", 4000: "4", 1500: "1.5", 250: "0.25", 64000: "64"} {
		if got := formatCPU(milli); got != want {
			t.Errorf("formatCPU(%d) = %q, want %q", milli, got, want)
		}
	}
	for bytes, want := range map[int64]string{
		0:                "0",
		1408 * mib:       "1408Mi",
		16 << 30:         "16Gi",
		160 << 30:        "160Gi",
		100_000_000_000:  "100G",
		1_500_000_000:    "1500M",
		4505 * mib:       "4505Mi",
		1<<40 + 512*mib:  "1049088Mi",
		12345:            "12345",
		10*mib + 1:       "10485761",
		1024 * 1024 * 64: "64Mi",
	} {
		if got := formatMemory(bytes); got != want {
			t.Errorf("formatMemory(%d) = %q, want %q", bytes, got, want)
		}
	}
}

// TestSparkQuotaPhase pins the decision for a ready driver: running and
// silent while it has its executors or the quota has room for another, and
// otherwise the quota's numbers, starting while it has no executor at all.
func TestSparkQuotaPhase(t *testing.T) {
	hard := quotaAmounts{pods: 20, milliCPU: 40000, memory: 160 << 30}
	need := quotaAmounts{pods: 1, milliCPU: 4000, memory: 4480 * mib}
	full := quotaAmounts{pods: 19, milliCPU: 38000, memory: 120 << 30}
	tests := []struct {
		name        string
		v           executorQuotaView
		wantPhase   clusterspec.Phase
		wantMessage string
	}{
		{"every executor there", executorQuotaView{need: need, want: 2, have: 2, used: full, hard: hard},
			clusterspec.PhaseRunning, ""},
		{"more executors than asked for", executorQuotaView{need: need, want: 1, have: 2, used: full, hard: hard},
			clusterspec.PhaseRunning, ""},
		{"room for another: Spark is still creating them", executorQuotaView{need: need, want: 2, have: 0, used: quotaAmounts{}, hard: hard},
			clusterspec.PhaseRunning, ""},
		{"exactly room for one more", executorQuotaView{need: need, want: 2, have: 0,
			used: quotaAmounts{pods: 19, milliCPU: 36000, memory: 160<<30 - 4480*mib}, hard: hard},
			clusterspec.PhaseRunning, ""},
		{"no CPU room and no executor", executorQuotaView{need: need, want: 2, have: 0, used: full, hard: hard},
			clusterspec.PhaseStarting,
			"the Spark driver has 0 of 2 executors: the tenant's Spark executor quota has no room for another " +
				"(in use: 38 of 40 CPU, 120Gi of 160Gi memory, 19 of 20 pods; one executor needs 4 CPU and 4480Mi memory)"},
		{"no CPU room with some executors", executorQuotaView{need: need, want: 3, have: 1, used: full, hard: hard},
			clusterspec.PhaseRunning,
			"the Spark driver has 1 of 3 executors: the tenant's Spark executor quota has no room for another " +
				"(in use: 38 of 40 CPU, 120Gi of 160Gi memory, 19 of 20 pods; one executor needs 4 CPU and 4480Mi memory)"},
		{"no memory room", executorQuotaView{need: need, want: 1, have: 0,
			used: quotaAmounts{pods: 1, milliCPU: 1000, memory: 158 << 30}, hard: hard},
			clusterspec.PhaseStarting,
			"the Spark driver has 0 of 1 executors: the tenant's Spark executor quota has no room for another " +
				"(in use: 1 of 40 CPU, 158Gi of 160Gi memory, 1 of 20 pods; one executor needs 4 CPU and 4480Mi memory)"},
		{"no pod room", executorQuotaView{need: need, want: 1, have: 0,
			used: quotaAmounts{pods: 20, milliCPU: 1000, memory: 1 << 30}, hard: hard},
			clusterspec.PhaseStarting,
			"the Spark driver has 0 of 1 executors: the tenant's Spark executor quota has no room for another " +
				"(in use: 1 of 40 CPU, 1Gi of 160Gi memory, 20 of 20 pods; one executor needs 4 CPU and 4480Mi memory)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			phase, message := sparkQuotaPhase(tc.v)
			if phase != tc.wantPhase || message != tc.wantMessage {
				t.Errorf("got (%v, %q),\nwant (%v, %q)", phase, message, tc.wantPhase, tc.wantMessage)
			}
		})
	}
}

// TestEnsureSparkClusterRunning_ExecutorQuota pins that starting a cluster
// whose single executor the quota could never admit is refused as an invalid
// spec naming the quota and the numbers, before any k8s call, and that
// without a configured quota the same spec is not checked at all.
func TestEnsureSparkClusterRunning_ExecutorQuota(t *testing.T) {
	tests := []struct {
		name    string
		quota   SparkExecutorQuota
		spec    domain.SparkClusterSpec
		wantErr string
	}{
		{"cores beyond the quota", testQuota(), domain.SparkClusterSpec{ID: "sc-1", ExecutorCores: 64},
			"invalid spark cluster spec: one executor needs 64 CPU, more than the tenant's Spark executor quota allows (4 CPU), so no executor could ever start"},
		{"memory beyond the quota", testQuota(), domain.SparkClusterSpec{ID: "sc-1", ExecutorMemory: "16g"},
			"invalid spark cluster spec: one executor needs 18022Mi of memory, more than the tenant's Spark executor quota allows (16Gi of memory), so no executor could ever start"},
		{"exactly the whole quota fits", testQuota(), domain.SparkClusterSpec{ID: "sc-1", ExecutorCores: 4, ExecutorMemory: "14895m"}, ""},
		{"defaults fit", testQuota(), domain.SparkClusterSpec{ID: "sc-1"}, ""},
		{"no quota configured checks nothing", SparkExecutorQuota{}, domain.SparkClusterSpec{ID: "sc-1", ExecutorCores: 64, ExecutorMemory: "1t"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testCfg()
			cfg.SparkExecutorQuota = tc.quota
			fake := &recordingK8s{}
			e := admitted(newWithClient(cfg, fake))

			err := e.EnsureSparkClusterRunning(context.Background(), tc.spec)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("start refused %+v: %v", tc.spec, err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("err = %v,\nwant %s", err, tc.wantErr)
			}
			if !errors.Is(err, domain.ErrInvalidSpec) {
				t.Errorf("err = %v, want it to match domain.ErrInvalidSpec", err)
			}
			if len(fake.gets)+len(fake.posts)+len(fake.deletes)+len(fake.patches) != 0 {
				t.Errorf("a refused spec made k8s calls: %+v", fake)
			}
		})
	}
}

// TestSparkClusterConfigStale_ExecutorQuota pins that the stale check never
// refuses a running cluster for an executor bigger than the quota: lowering
// the quota evicts none of its executors, so the reconciler must not stop it
// and end the work they are still doing.
func TestSparkClusterConfigStale_ExecutorQuota(t *testing.T) {
	cfg := testCfg()
	cfg.SparkExecutorQuota = testQuota()
	_, err := newWithClient(cfg, &recordingK8s{}).SparkClusterConfigStale(context.Background(), domain.SparkClusterSpec{ID: "sc-1", ExecutorCores: 8})
	if errors.Is(err, domain.ErrInvalidSpec) {
		t.Fatalf("err = %v, want the stale check not to refuse a running cluster over the quota", err)
	}
}

// executorPodJSON is an executor pod owned by owner, carrying class, in
// phase, with one container limited to cpu and a 1g executor's memory.
func executorPodJSON(owner, class, phase, cpu string) string {
	return fmt.Sprintf(`{"metadata":{"ownerReferences":[{"uid":%q}]},"spec":{"priorityClassName":%q,`+
		`"containers":[{"resources":{"limits":{"cpu":%q,"memory":"1408Mi"}}}]},"status":{"phase":%q}}`,
		owner, class, cpu, phase)
}

// TestSparkClusterPhase_ExecutorQuota pins how a ready driver's executors are
// read: only pods its driver pod owns are its executors, only live ones
// count, the quota's use is every executor pod that carries the class and has
// not ended, and a failed read never changes the phase.
func TestSparkClusterPhase_ExecutorQuota(t *testing.T) {
	const (
		id    = "sc-abc12345"
		class = "allodium-spark-executor"
	)
	depPath := "/apis/apps/v1/namespaces/ns/deployments/" + scShortName(id)
	driversPath := "/api/v1/namespaces/ns/pods?labelSelector=app=spark-cluster,cluster-id=" + id
	executorsPath := "/api/v1/namespaces/ns/pods?labelSelector=spark-role=executor"
	ok := func(body string) fakeGetResp { return fakeGetResp{status: http.StatusOK, body: []byte(body)} }
	items := func(pods ...string) fakeGetResp { return ok(`{"items":[` + strings.Join(pods, ",") + `]}`) }
	drivers := items(`{"metadata":{"uid":"driver-uid"}}`)
	// Three other executors using 3 of the quota's 4 CPU, and pods the
	// quota does not count: an ended one, one without the class.
	others := []string{
		executorPodJSON("other-driver", class, "Running", "1"),
		executorPodJSON("other-driver", class, "Running", "1"),
		executorPodJSON("other-driver", class, "Pending", "1"),
		executorPodJSON("other-driver", class, "Failed", "2"),
		executorPodJSON("other-driver", "", "Running", "2"),
	}
	spec := domain.SparkClusterSpec{ID: id, ExecutorInstances: 2, ExecutorCores: 2}

	tests := []struct {
		name        string
		quota       SparkExecutorQuota
		spec        domain.SparkClusterSpec
		drivers     fakeGetResp
		executors   fakeGetResp
		wantPhase   clusterspec.Phase
		wantMessage string
		wantGets    []string
	}{
		{name: "no quota configured reads no pods", quota: SparkExecutorQuota{}, spec: spec,
			wantPhase: clusterspec.PhaseRunning, wantGets: []string{depPath}},
		{name: "an executor memory it cannot size reads no pods", quota: testQuota(),
			spec:      domain.SparkClusterSpec{ID: id, ExecutorMemory: "8192p"},
			wantPhase: clusterspec.PhaseRunning, wantGets: []string{depPath}},
		{name: "the quota has no room for an executor of a cluster with none", quota: testQuota(), spec: spec,
			drivers: drivers, executors: items(others...),
			wantPhase: clusterspec.PhaseStarting,
			wantMessage: "the Spark driver has 0 of 2 executors: the tenant's Spark executor quota has no room for another " +
				"(in use: 3 of 4 CPU, 4224Mi of 16Gi memory, 3 of 20 pods; one executor needs 2 CPU and 1408Mi memory)",
			wantGets: []string{depPath, driversPath, executorsPath}},
		{name: "one executor of two, and no room for the second", quota: testQuota(), spec: spec,
			drivers: drivers, executors: items(append(others[:2:2], executorPodJSON("driver-uid", class, "Pending", "2"))...),
			wantPhase: clusterspec.PhaseRunning,
			wantMessage: "the Spark driver has 1 of 2 executors: the tenant's Spark executor quota has no room for another " +
				"(in use: 4 of 4 CPU, 4224Mi of 16Gi memory, 3 of 20 pods; one executor needs 2 CPU and 1408Mi memory)",
			wantGets: []string{depPath, driversPath, executorsPath}},
		{name: "every executor there", quota: testQuota(), spec: spec,
			drivers: drivers, executors: items(executorPodJSON("driver-uid", class, "Running", "2"), executorPodJSON("driver-uid", class, "Running", "2")),
			wantPhase: clusterspec.PhaseRunning, wantGets: []string{depPath, driversPath, executorsPath}},
		{name: "ended and deleted executors are not the cluster's", quota: testQuota(), spec: spec,
			drivers: drivers, executors: items(
				executorPodJSON("driver-uid", class, "Succeeded", "2"),
				`{"metadata":{"deletionTimestamp":"2026-01-01T00:00:00Z","ownerReferences":[{"uid":"driver-uid"}]},"spec":{"priorityClassName":"`+class+`","containers":[{"resources":{"limits":{"cpu":"2","memory":"1408Mi"}}}]},"status":{"phase":"Running"}}`,
				executorPodJSON("other-driver", class, "Running", "1"),
				executorPodJSON("other-driver", class, "Running", "1"),
			),
			wantPhase: clusterspec.PhaseStarting,
			wantMessage: "the Spark driver has 0 of 2 executors: the tenant's Spark executor quota has no room for another " +
				"(in use: 4 of 4 CPU, 4224Mi of 16Gi memory, 3 of 20 pods; one executor needs 2 CPU and 1408Mi memory)",
			wantGets: []string{depPath, driversPath, executorsPath}},
		{name: "an executor with two owners is not the cluster's", quota: testQuota(), spec: domain.SparkClusterSpec{ID: id},
			drivers: drivers, executors: items(
				`{"metadata":{"ownerReferences":[{"uid":"driver-uid"},{"uid":"x"}]},"spec":{"priorityClassName":"` + class + `","containers":[{"resources":{"limits":{"cpu":"4","memory":"1Gi"}}}]},"status":{"phase":"Running"}}`,
			),
			wantPhase: clusterspec.PhaseStarting,
			wantMessage: "the Spark driver has 0 of 1 executors: the tenant's Spark executor quota has no room for another " +
				"(in use: 4 of 4 CPU, 1Gi of 16Gi memory, 1 of 20 pods; one executor needs 1 CPU and 1408Mi memory)",
			wantGets: []string{depPath, driversPath, executorsPath}},
		{name: "room for another while Spark creates them", quota: testQuota(), spec: spec,
			drivers: drivers, executors: items(),
			wantPhase: clusterspec.PhaseRunning, wantGets: []string{depPath, driversPath, executorsPath}},
		{name: "a failed driver pod list is running", quota: testQuota(), spec: spec,
			drivers: fakeGetResp{status: http.StatusForbidden}, executors: items(others...),
			wantPhase: clusterspec.PhaseRunning, wantGets: []string{depPath, driversPath}},
		{name: "a failed executor pod list is running", quota: testQuota(), spec: spec,
			drivers: drivers, executors: fakeGetResp{err: errors.New("dial tcp: boom")},
			wantPhase: clusterspec.PhaseRunning, wantGets: []string{depPath, driversPath, executorsPath}},
		{name: "an undecodable executor pod list is running", quota: testQuota(), spec: spec,
			drivers: drivers, executors: ok(`{"items":[{"spec":{"containers":[{"resources":{"limits":{"cpu":"lots"}}}]}}]}`),
			wantPhase: clusterspec.PhaseRunning, wantGets: []string{depPath, driversPath, executorsPath}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getByPath: map[string]fakeGetResp{
				depPath:       ok(`{"status":{"readyReplicas":1}}`),
				driversPath:   tc.drivers,
				executorsPath: tc.executors,
			}}
			e := newWithClient(Config{Namespace: "ns", SparkExecutorPriorityClass: class, SparkExecutorQuota: tc.quota}, fake)

			phase, message, err := e.SparkClusterPhase(context.Background(), tc.spec)
			if err != nil {
				t.Fatalf("err = %v, want none: the executors only add a diagnosis", err)
			}
			if phase != tc.wantPhase || message != tc.wantMessage {
				t.Errorf("got (%v, %q),\nwant (%v, %q)", phase, message, tc.wantPhase, tc.wantMessage)
			}
			if !slices.Equal(fake.gets, tc.wantGets) {
				t.Errorf("gets = %v, want exactly %v", fake.gets, tc.wantGets)
			}
		})
	}
}
