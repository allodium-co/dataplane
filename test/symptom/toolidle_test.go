package symptom

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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
	idleSessionID   = "k5cq3ucoi4mxvwcbbq7rsgfz3e"
	idleSessionUser = "user-42"
	// idleGatewayLabel selects the stand-in gateway pod; nothing else in the
	// namespace carries it.
	idleGatewayLabel = "idle-gateway"
	idleToolImage    = "ghcr.io/example/marimo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// Symptom: a user leaves a notebook session alone past its idle timeout and
// it keeps running, and counting against the workspace's caps, forever. And
// the other way round: a user running a long cell, or using the session,
// must not lose it. Through the agent's real connector, reconcile loop and
// executor against a real API server, with the gateway's verifier and the
// session's identity container stood in for by HTTP servers on their ports,
// a session with a 60-minute timeout must:
//
//   - keep running two hours after it started while a cell runs;
//   - keep running once the cell has finished while the gateway saw a
//     request to it 25 minutes ago;
//   - be stopped, its pod and Service deleted and its volume kept, once 65
//     minutes have passed since that request, the control plane told it
//     stopped for idleness, and never started again although the desired
//     state still says running.
//
// envtest has no kubelet, so the test marks the session's pod and the
// gateway's pod Running and Ready at 127.0.0.1, where the stand-ins listen.
func TestIdleToolSessionIsStopped(t *testing.T) {
	w := startIdleSession(t, 60)
	ctx := timeout(t, 60*time.Second)

	noRequests := `{"sessions":{}}`
	w.passAt(ctx, t, 2*time.Hour, fmt.Sprintf(`{"busy":true,"last_busy_at":%d}`, w.unixAt(2*time.Hour)), noRequests)
	w.requireRunning(ctx, t, "a cell running two hours after the session started")

	cellDone := fmt.Sprintf(`{"busy":false,"last_busy_at":%d}`, w.unixAt(2*time.Hour))
	lastRequest := fmt.Sprintf(`{"sessions":{%q:%d}}`, idleSessionID, w.unixAt(2*time.Hour+45*time.Minute))
	w.passAt(ctx, t, 3*time.Hour+10*time.Minute, cellDone, lastRequest)
	w.requireRunning(ctx, t, "the last request 25 minutes ago, the last cell 70 minutes ago")

	w.passAt(ctx, t, 3*time.Hour+50*time.Minute, cellDone, lastRequest)
	w.requireStoppedAsIdle(ctx, t, 60, "65 minutes after the last request")

	// The control plane hears of it: the agent reports its observed status
	// as soon as a stream opens, so a reconnect shows what it reports now.
	w.stream.Close(status.Error(codes.Unavailable, "control plane restarting"))
	again, err := w.cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept the reconnect: %v", err)
	}
	soon, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	frame, err := again.WaitFor(soon, agentpbtest.HasObserved)
	if err != nil {
		t.Fatalf("no observed status after the reconnect: %v", err)
	}
	if got := toolSessionStatus(frame, idleSessionID); got.Phase != clusterspec.PhaseStopped || got.Reason != clusterspec.ToolSessionReasonIdle {
		t.Fatalf("the control plane sees the session as %+v, want stopped with reason %q", got, clusterspec.ToolSessionReasonIdle)
	}

	// The desired state still asks for it running; its ID is spent.
	w.passAt(ctx, t, 4*time.Hour, cellDone, lastRequest)
	w.passAt(ctx, t, 5*time.Hour, cellDone, lastRequest)
	w.requireStoppedAsIdle(ctx, t, 60, "further passes with the session still desired running")
}

// Control for the timeout itself: the session's own setting is used, not
// the minimum or the default. With 30 minutes, an unused session is left
// running at 20 minutes, which is past the 15-minute minimum, and is stopped
// at 31, before the 60-minute default.
func TestToolSessionIdleTimeoutIsHonoured(t *testing.T) {
	w := startIdleSession(t, 30)
	ctx := timeout(t, 60*time.Second)
	unused, noRequests := `{"busy":false,"last_busy_at":0}`, `{"sessions":{}}`

	w.passAt(ctx, t, 20*time.Minute, unused, noRequests)
	w.requireRunning(ctx, t, "20 minutes unused with a 30-minute timeout")

	w.passAt(ctx, t, 31*time.Minute, unused, noRequests)
	w.requireStoppedAsIdle(ctx, t, 30, "31 minutes unused with a 30-minute timeout")
}

// idleSession is one tool session the control plane asked for, running
// under the agent's real wiring, with the clock its idleness is judged by
// and the stand-ins for what the agent reads its activity from.
type idleSession struct {
	ns       string
	k8s      *k8sclient.Client
	store    *reconciler.SpecStore
	agent    *app.Reconciler
	passes   *passStore
	clock    *testClock
	started  time.Time
	cp       *agentpbtest.FakeControlPlane
	stream   *agentpbtest.AgentStream
	sidecar  *standIn
	verifier *standIn
}

func startIdleSession(t *testing.T, idleTimeoutMins int32) *idleSession {
	t.Helper()
	store, ns := newSpecStore(t)
	ctx := timeout(t, 60*time.Second)
	w := &idleSession{
		ns: ns, k8s: k8stest.Client(t), store: store,
		sidecar: newStandIn(t), verifier: newStandIn(t),
		cp: agentpbtest.NewFakeControlPlane(t),
	}
	// The clock starts at the real time, which the API server stamps the
	// session's pod with, and only the test moves it.
	w.started = time.Now()
	w.clock = &testClock{t: w.started}

	runAgent(t, connector.New(w.cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, nil, store, store))
	stream, err := w.cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	w.stream = stream
	desired := &clusterspec.ClusterSpec{ToolSessions: []clusterspec.ToolSessionSpec{{
		ID: idleSessionID, OwnerSub: idleSessionUser, Tool: "marimo", Size: "small",
		DesiredPhase: clusterspec.PhaseRunning, IdleTimeoutMins: idleTimeoutMins,
	}}}
	if err := stream.SendDesired(desired); err != nil {
		t.Fatalf("SendDesired: %v", err)
	}
	waitForSpec(ctx, t, store, desired)

	w.passes = &passStore{SpecStore: store}
	exec := executor.NewWithClient(idleExecutorConfig(ns, w.sidecar.port(t), w.verifier.port(t)), w.k8s, nil)
	w.agent = app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test", Now: w.clock.now}, w.passes, exec, nil)
	runReconciler(t, w.agent)

	pods := "/api/v1/namespaces/" + ns + "/pods"
	waitForObject(ctx, t, w.k8s, pods+"/"+domain.ToolSessionName(idleSessionID))
	waitForObject(ctx, t, w.k8s, "/api/v1/namespaces/"+ns+"/services/"+domain.ToolSessionName(idleSessionID))
	markServing(ctx, t, w.k8s, ns, domain.ToolSessionName(idleSessionID))
	createObject(ctx, t, w.k8s, pods, map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "gateway-0", "labels": map[string]string{"app": idleGatewayLabel}},
		"spec":     map[string]any{"containers": []map[string]any{{"name": "envoy", "image": "envoy:test"}}},
	})
	markServing(ctx, t, w.k8s, ns, "gateway-0")
	return w
}

// idleExecutorConfig is what the agent needs to run a marimo session with
// an identity container, and to read activity from it and from the gateway.
func idleExecutorConfig(ns string, sidecarPort, verifierPort int) executor.Config {
	return executor.Config{
		Namespace:           ns,
		GatewayDomain:       "dp.example.com",
		WorkspaceID:         "ws-1",
		TrinoJWTIssuer:      "https://idp.example.com/realms/acme",
		TrinoJWTAudience:    "allodium-data-plane",
		GatewayPodSelector:  "app=" + idleGatewayLabel,
		GatewayActivityPort: verifierPort,
		ToolCatalog: domain.ToolCatalog{
			Kernel: domain.ToolKernel{TokenURL: "http://gateway-idp:9194/token"},
			Catalog: map[string]domain.ToolEntry{"marimo": {
				Image: idleToolImage, Port: 2718, HealthPath: "/health", OriginFlag: "--allow-origins",
				WorkDir: "/home/tool/work", RunAsUser: 1000, Storage: "1Gi",
				Sizes: map[string]domain.ToolSize{"small": {}},
				Identity: &domain.ToolIdentity{
					Command: []string{"identity"}, Port: 8091, SignerPort: 8092, ActivityPort: sidecarPort, RunAsUser: 1001,
				},
			}},
		},
	}
}

// markServing marks a pod Running and Ready at 127.0.0.1, as its kubelet
// would once it started there.
func markServing(ctx context.Context, t *testing.T, k8s *k8sclient.Client, ns, name string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"status": map[string]any{
		"phase":      "Running",
		"podIP":      "127.0.0.1",
		"podIPs":     []map[string]string{{"ip": "127.0.0.1"}},
		"conditions": []map[string]string{{"type": "Ready", "status": "True"}},
	}})
	if err := k8s.Patch(ctx, "/api/v1/namespaces/"+ns+"/pods/"+name+"/status", body); err != nil {
		t.Fatalf("mark pod %s serving: %v", name, err)
	}
}

// unixAt is the Unix time d after the session started.
func (w *idleSession) unixAt(d time.Duration) int64 { return w.started.Add(d).Unix() }

// passAt moves the clock to d after the session started and has the
// identity container and the gateway answer sidecar and verifier, all
// between two passes, so no pass reads half of the change; then it waits
// for a whole pass to run on them.
func (w *idleSession) passAt(ctx context.Context, t *testing.T, d time.Duration, sidecar, verifier string) {
	t.Helper()
	w.passes.between(ctx, t, func() {
		w.sidecar.answer(sidecar)
		w.verifier.answer(verifier)
		w.clock.set(w.started.Add(d))
	})
	w.passes.wait(ctx, t, w.agent.Trigger)
}

func (w *idleSession) requireRunning(ctx context.Context, t *testing.T, when string) {
	t.Helper()
	name := domain.ToolSessionName(idleSessionID)
	for _, path := range []string{w.path("pods", name), w.path("services", name)} {
		if !w.exists(ctx, t, path) {
			t.Fatalf("%s: %s was deleted, want the session left running", when, path)
		}
	}
	if got := w.reported(ctx, t); got.Phase != clusterspec.PhaseRunning {
		t.Fatalf("%s: the agent reports the session as %+v, want running", when, got)
	}
}

func (w *idleSession) requireStoppedAsIdle(ctx context.Context, t *testing.T, mins int, when string) {
	t.Helper()
	name := domain.ToolSessionName(idleSessionID)
	for _, path := range []string{w.path("pods", name), w.path("services", name)} {
		if w.exists(ctx, t, path) {
			t.Fatalf("%s: %s still exists, want the session stopped", when, path)
		}
	}
	if volume := w.path("persistentvolumeclaims", domain.ToolVolumeName("marimo", idleSessionUser)); !w.exists(ctx, t, volume) {
		t.Fatalf("%s: the user's volume %s is gone, want it kept", when, volume)
	}
	want := clusterspec.ToolSessionStatus{
		ID: idleSessionID, Phase: clusterspec.PhaseStopped,
		Message: fmt.Sprintf("stopped after %d minutes idle", mins), Reason: clusterspec.ToolSessionReasonIdle,
	}
	if got := w.reported(ctx, t); got != want {
		t.Fatalf("%s: the agent reports the session as %+v, want %+v", when, got, want)
	}
}

func (w *idleSession) path(resource, name string) string {
	return "/api/v1/namespaces/" + w.ns + "/" + resource + "/" + name
}

func (w *idleSession) exists(ctx context.Context, t *testing.T, path string) bool {
	t.Helper()
	_, st, err := w.k8s.Get(ctx, path)
	if err != nil || (st != http.StatusOK && st != http.StatusNotFound) {
		t.Fatalf("GET %s: HTTP %d, %v", path, st, err)
	}
	return st == http.StatusOK
}

// reported is the session's status in what the agent last wrote for the
// control plane, the status its connector streams up.
func (w *idleSession) reported(ctx context.Context, t *testing.T) clusterspec.ToolSessionStatus {
	t.Helper()
	observed, err := w.store.ObservedStatus(ctx)
	if err != nil {
		t.Fatalf("ObservedStatus: %v", err)
	}
	return toolSessionStatus(&agentpb.AgentMessage{Observed: observed}, idleSessionID)
}

func toolSessionStatus(m *agentpb.AgentMessage, id string) clusterspec.ToolSessionStatus {
	for _, s := range m.Observed.ToolSessions {
		if s.ID == id {
			return s
		}
	}
	return clusterspec.ToolSessionStatus{}
}

// passStore is the production ClusterSpec store, which also brackets each
// reconcile pass: a pass holds its lock from the spec read that starts it to
// the status write that ends it, or to the failed read that ends it early.
// The test changes what the agent reads only while it holds the lock.
type passStore struct {
	*reconciler.SpecStore
	pass sync.Mutex
	gets atomic.Int64
}

func (s *passStore) Get(ctx context.Context) (*domain.ClusterSpec, error) {
	s.pass.Lock()
	s.gets.Add(1)
	spec, err := s.SpecStore.Get(ctx)
	if err != nil {
		s.pass.Unlock()
	}
	return spec, err
}

func (s *passStore) ObservedStatus(ctx context.Context) (*domain.ClusterStatus, error) {
	st, err := s.SpecStore.ObservedStatus(ctx)
	if err != nil {
		s.pass.Unlock()
	}
	return st, err
}

func (s *passStore) PatchStatus(ctx context.Context, st domain.ClusterStatus) error {
	defer s.pass.Unlock()
	return s.SpecStore.PatchStatus(ctx, st)
}

// between runs change with no pass running.
func (s *passStore) between(ctx context.Context, t *testing.T, change func()) {
	t.Helper()
	for !s.pass.TryLock() {
		select {
		case <-ctx.Done():
			t.Fatalf("a reconcile pass never ended: %v", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer s.pass.Unlock()
	change()
}

// wait asks for passes until one has started since the call and ended.
func (s *passStore) wait(ctx context.Context, t *testing.T, trigger func()) {
	t.Helper()
	before := s.gets.Load()
	for s.gets.Load() == before {
		trigger()
		select {
		case <-ctx.Done():
			t.Fatalf("no reconcile pass after a trigger: %v", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	s.between(ctx, t, func() {})
}

// testClock is a clock only the test moves, safe to read from the
// reconciler's goroutine.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// standIn is an HTTP server on 127.0.0.1 answering every request with the
// JSON the test last set.
type standIn struct {
	srv  *httptest.Server
	mu   sync.Mutex
	body string
}

func newStandIn(t *testing.T) *standIn {
	t.Helper()
	s := &standIn{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		body := s.body
		s.mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(body))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *standIn) answer(body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body = body
}

func (s *standIn) port(t *testing.T) int {
	t.Helper()
	_, p, err := net.SplitHostPort(s.srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("stand-in address: %v", err)
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatalf("stand-in port: %v", err)
	}
	return n
}
