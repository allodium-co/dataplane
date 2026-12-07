package symptom

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/agentpbtest"
	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/connector"
	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/reconciler"
)

const (
	// runningClusterID is a cluster started while Spark was switched on, and
	// newClusterID one the control plane asks for afterwards. Their driver
	// Deployments are named, as the agent names them, after the IDs.
	runningClusterID   = "run-cluster-01"
	runningClusterName = "spark-run-clus"
	newClusterID       = "new-cluster-01"
	newClusterName     = "spark-new-clus"

	gatewayAdmits  = `{"allowed":true}`
	gatewayRefuses = `{"allowed":false}`
)

// Symptom: a data plane runs Spark or has row and column rules, never both,
// because every Spark cluster holds a storage key that opens the whole
// bucket, which a row filter cannot stand in front of. On a data plane
// installed with Spark switched off, a user who asks for a Spark cluster must
// not get one, and a cluster still running from before Spark was switched
// off must not keep running: through the agent's real connector, reconcile
// loop and executor against a real API server, the control plane asks for a
// cluster beside one an agent with Spark on started, and an agent with Spark
// off must delete the running cluster's driver Deployment, create none for
// the new one, even with a gateway that would admit Spark, and report both
// to the control plane in error with exactly domain.SparkUnavailableMessage.
// The control: the agent with Spark on did start the first cluster.
func TestSparkSwitchedOffRunsNoSparkCluster(t *testing.T) {
	store, ns := newSpecStore(t)
	k8s := k8stest.Client(t)
	// The report reaches the control plane on the connector's next status
	// tick, 15s after the one before.
	ctx := timeout(t, 90*time.Second)
	cp := agentpbtest.NewFakeControlPlane(t)
	runAgent(t, connector.New(cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, nil, store, store))
	stream, err := cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}

	running := switchCluster(runningClusterID, "etl")
	before := &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{running}}
	sendDesired(ctx, t, stream, store, before)
	on := sparkSwitchConfig(ns)
	admitSparkBy(t, &on, newSparkGateway(t))
	stopOn := runReconciler(t, newSwitchAgent(t, store, on).reconciler)
	runningPath := deploymentPath(ns, runningClusterName)
	waitForObject(ctx, t, k8s, runningPath)
	stopOn()

	sendDesired(ctx, t, stream, store, &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{
		running, switchCluster(newClusterID, "adhoc"),
	}})
	off := sparkSwitchConfig(ns)
	admitSparkBy(t, &off, newSparkGateway(t))
	off.SparkEnabled = false
	off.SparkS3CredentialsSecret = executor.S3CredentialsSecret{}
	a := newSwitchAgent(t, store, off)
	runReconciler(t, a.reconciler)

	waitForDeletion(ctx, t, k8s, runningPath, a)
	for range 2 {
		a.pass(ctx, t)
	}
	if _, exists := getObject(ctx, t, k8s, deploymentPath(ns, newClusterName)); exists {
		t.Fatalf("the agent with Spark switched off created %s for the cluster the control plane asked for", newClusterName)
	}
	if _, exists := getObject(ctx, t, k8s, runningPath); exists {
		t.Fatalf("the agent with Spark switched off started %s again", runningClusterName)
	}
	unavailable := func(m *agentpb.AgentMessage) bool {
		if m.Observed == nil {
			return false
		}
		for _, id := range []string{runningClusterID, newClusterID} {
			if got := sparkClusterStatus(m.Observed, id); got.Phase != clusterspec.PhaseError || got.Message != domain.SparkUnavailableMessage {
				return false
			}
		}
		return true
	}
	if _, err := stream.WaitFor(ctx, unavailable); err != nil {
		observed, _ := store.ObservedStatus(ctx)
		t.Fatalf("the control plane was never told both clusters are in error with exactly the Spark-unavailable message: %v\n last observed: %+v", err, observed)
	}
}

// Symptom: on a data plane with Spark switched on, a Spark cluster started
// while a row or column rule exists would read the bucket past the rule. The
// gateway knows whether any rule exists, so through the agent's real
// reconcile loop and executor against a real API server, with the gateway's
// verifier stood in for by an HTTP server on its activity port, a cluster
// the control plane asks for must not be created unless the gateway answers
// that Spark is allowed: a refusal, an error answer, or a gateway that
// cannot be reached leaves no driver Deployment and the cluster in error
// with exactly domain.SparkUnavailableMessage, the same text as Spark
// switched off. The control: a gateway that admits Spark gets the cluster
// created. And a cluster already running is never stopped by the answer.
//
// envtest has no kubelet, so the test marks the gateway's pod Running and
// Ready at 127.0.0.1, where the stand-in listens.
func TestSparkStartsOnlyWhenTheGatewayAdmitsIt(t *testing.T) {
	for name, setup := range map[string]func(g *sparkGateway){
		"the gateway refuses":           func(g *sparkGateway) { g.answer(http.StatusOK, gatewayRefuses) },
		"the gateway cannot answer":     func(g *sparkGateway) { g.answer(http.StatusServiceUnavailable, "") },
		"the gateway cannot be reached": func(g *sparkGateway) { g.srv.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			s := startSwitchedOn(t, setup)
			for range 2 {
				s.agent.pass(s.ctx, t)
			}
			if _, exists := getObject(s.ctx, t, s.k8s, deploymentPath(s.ns, newClusterName)); exists {
				t.Fatalf("the cluster's driver Deployment was created although the gateway did not admit Spark")
			}
			want := clusterspec.SparkClusterStatus{ID: newClusterID, Name: "adhoc", Phase: clusterspec.PhaseError, Message: domain.SparkUnavailableMessage}
			if got := s.reported(t, newClusterID); got != want {
				t.Fatalf("the agent reports the cluster as %+v, want %+v", got, want)
			}
		})
	}

	t.Run("the gateway admits", func(t *testing.T) {
		s := startSwitchedOn(t, func(*sparkGateway) {})
		waitForObject(s.ctx, t, s.k8s, deploymentPath(s.ns, newClusterName))
		s.agent.pass(s.ctx, t)
		if got := s.reported(t, newClusterID); got.Phase != clusterspec.PhaseStarting {
			t.Fatalf("the agent reports the admitted cluster as %+v, want starting", got)
		}
		if s.gateway.asked.Load() == 0 {
			t.Fatal("the cluster was created without asking the gateway")
		}
	})

	t.Run("a running cluster outlives a refusal", func(t *testing.T) {
		s := startSwitchedOn(t, func(*sparkGateway) {})
		path := deploymentPath(s.ns, newClusterName)
		var dep deployment
		decodeInto(t, waitForObject(s.ctx, t, s.k8s, path), &dep)
		s.gateway.answer(http.StatusOK, gatewayRefuses)
		for range 2 {
			s.agent.pass(s.ctx, t)
		}
		now, err := getDeployment(s.ctx, s.k8s, path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if now == nil || now.Metadata.UID != dep.Metadata.UID {
			t.Fatalf("the running cluster's Deployment was deleted or recreated after the gateway refused Spark: %+v", now)
		}
		if got := s.reported(t, newClusterID); got.Phase != clusterspec.PhaseStarting {
			t.Fatalf("the agent reports the running cluster as %+v, want it still starting", got)
		}
	})
}

// switchedOn is a data plane with Spark switched on whose control plane asks
// for one cluster, and an agent reconciling it that asks gateway.
type switchedOn struct {
	ctx     context.Context
	ns      string
	k8s     *k8sclient.Client
	store   *reconciler.SpecStore
	agent   *agent
	gateway *sparkGateway
}

// startSwitchedOn has the control plane ask for a cluster and runs an agent
// with Spark switched on whose gateway admits Spark until setup changes it.
func startSwitchedOn(t *testing.T, setup func(g *sparkGateway)) *switchedOn {
	t.Helper()
	store, ns := newSpecStore(t)
	s := &switchedOn{ctx: timeout(t, 60*time.Second), ns: ns, k8s: k8stest.Client(t), store: store, gateway: newSparkGateway(t)}
	if err := store.ApplySpec(s.ctx, &clusterspec.ClusterSpec{SparkClusters: []clusterspec.SparkClusterSpec{switchCluster(newClusterID, "adhoc")}}); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	cfg := sparkSwitchConfig(ns)
	admitSparkBy(t, &cfg, s.gateway)
	setup(s.gateway)
	s.agent = newSwitchAgent(t, store, cfg)
	runReconciler(t, s.agent.reconciler)
	return s
}

// reported is the cluster's status in what the agent last wrote for the
// control plane, the status its connector streams up.
func (s *switchedOn) reported(t *testing.T, id string) clusterspec.SparkClusterStatus {
	t.Helper()
	observed, err := s.store.ObservedStatus(s.ctx)
	if err != nil {
		t.Fatalf("ObservedStatus: %v", err)
	}
	return sparkClusterStatus(observed, id)
}

func sparkClusterStatus(observed *clusterspec.ClusterStatus, id string) clusterspec.SparkClusterStatus {
	for _, c := range observed.SparkClusters {
		if c.ID == id {
			return c
		}
	}
	return clusterspec.SparkClusterStatus{}
}

func switchCluster(id, name string) clusterspec.SparkClusterSpec {
	return clusterspec.SparkClusterSpec{ID: id, Name: name, ExecutorInstances: 1, ExecutorMemory: "1g"}
}

// sparkSwitchConfig is what the agent needs to start a Spark cluster, except
// the switch and Spark's own key, which admitSparkBy sets. The Secrets are
// only named in the pod specs, never read, so none is created.
func sparkSwitchConfig(ns string) executor.Config {
	return executor.Config{
		Namespace:                   ns,
		CatalogName:                 "lakehouse",
		SparkImage:                  "spark:test",
		SparkServiceAccount:         "spark-driver",
		SparkExecutorServiceAccount: "spark-executor",
		SparkExecutorPriorityClass:  "allodium-spark-executor",
		S3CredentialsSecret:         executor.S3CredentialsSecret{Name: "object-store-credentials"},
		CatalogCredentialsSecret:    executor.CatalogCredentialsSecret{Name: "polaris-catalog-credentials"},
	}
}

// newSwitchAgent is an agent with cfg on the test API server, reading the
// ClusterSpec through store and counting its passes.
func newSwitchAgent(t *testing.T, store *reconciler.SpecStore, cfg executor.Config) *agent {
	t.Helper()
	counting := &countingStore{SpecStore: store}
	exec := executor.NewWithClient(cfg, k8stest.Client(t), nil)
	return &agent{
		reconciler: app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, counting, exec, nil),
		store:      counting,
	}
}

// sendDesired has the control plane push spec and waits until the agent's
// connector has written it.
func sendDesired(ctx context.Context, t *testing.T, stream *agentpbtest.AgentStream, store *reconciler.SpecStore, spec *clusterspec.ClusterSpec) {
	t.Helper()
	if err := stream.SendDesired(spec); err != nil {
		t.Fatalf("SendDesired: %v", err)
	}
	waitForSpec(ctx, t, store, spec)
}

func deploymentPath(ns, name string) string {
	return "/apis/apps/v1/namespaces/" + ns + "/deployments/" + name
}

// waitForDeletion runs passes of a until the object at path is gone, for at
// most 20s: a stop takes one pass.
func waitForDeletion(ctx context.Context, t *testing.T, k8s *k8sclient.Client, path string, a *agent) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, exists := getObject(ctx, t, k8s, path); !exists {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is still there after 20s of passes, want it deleted", path)
		}
		a.pass(ctx, t)
	}
}

// admitSpark switches Spark on in cfg, names Spark's own key Secret, and
// stands in a gateway that admits every Spark cluster the agent asks to
// start: what any test that starts a Spark cluster needs.
func admitSpark(t *testing.T, cfg *executor.Config) {
	t.Helper()
	admitSparkBy(t, cfg, newSparkGateway(t))
}

// admitSparkBy switches Spark on in cfg, names Spark's own key Secret, and
// has the agent ask g whether a cluster may start: a gateway pod in
// cfg.Namespace, selected by a label only it carries, Ready at 127.0.0.1,
// with g's port as the gateway's activity port.
func admitSparkBy(t *testing.T, cfg *executor.Config, g *sparkGateway) {
	t.Helper()
	ctx := timeout(t, 30*time.Second)
	k8s := k8stest.Client(t)
	port := g.port(t)
	name := "spark-gateway-" + strconv.Itoa(port)
	createObject(ctx, t, k8s, "/api/v1/namespaces/"+cfg.Namespace+"/pods", map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "labels": map[string]string{"spark-gateway": strconv.Itoa(port)}},
		"spec":     map[string]any{"containers": []map[string]any{{"name": "envoy", "image": "envoy:test"}}},
	})
	markServing(ctx, t, k8s, cfg.Namespace, name)
	cfg.SparkEnabled = true
	cfg.SparkS3CredentialsSecret = executor.S3CredentialsSecret{Name: "spark-object-store-credentials"}
	cfg.GatewayPodSelector = "spark-gateway=" + strconv.Itoa(port)
	cfg.GatewayActivityPort = port
}

// sparkGateway stands in for the gateway verifier's activity listener on
// 127.0.0.1: it answers the agent's Spark admission request with what the
// test last set, admitting Spark until then, counts the requests, and
// answers 404 to any other path.
type sparkGateway struct {
	srv    *httptest.Server
	mu     sync.Mutex
	status int
	body   string
	asked  atomic.Int64
}

func newSparkGateway(t *testing.T) *sparkGateway {
	t.Helper()
	g := &sparkGateway{status: http.StatusOK, body: gatewayAdmits}
	g.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/spark-admission" {
			http.NotFound(rw, r)
			return
		}
		g.asked.Add(1)
		g.mu.Lock()
		status, body := g.status, g.body
		g.mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		_, _ = rw.Write([]byte(body))
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *sparkGateway) answer(status int, body string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status, g.body = status, body
}

func (g *sparkGateway) port(t *testing.T) int {
	t.Helper()
	addr, ok := g.srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("stand-in gateway address %v is not TCP", g.srv.Listener.Addr())
	}
	return addr.Port
}
