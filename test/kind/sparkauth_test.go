// Package kind holds live checks against a local kind cluster. They are
// ordinary tests that skip unless their own environment variable is set, so
// `go test ./...` builds and lints them and runs none; a scripts/verify-*.sh
// wrapper sets the variable and the images the check needs.
//
// TestSparkConnectAuth proves that a Spark Connect cluster the agent starts
// lets no request reach Spark Connect without a valid tenant token that
// grants Spark use: its auth-proxy sidecar (Envoy jwt_authn) answers a
// missing, malformed, tampered, expired, unsigned, wrong-issuer or
// foreign-key token with Unauthenticated and a wrong-audience one with
// PermissionDenied; its role check (Envoy RBAC) answers a verified token
// whose allodium_roles claim does not name spark:user or workspace:admin
// with PermissionDenied; and it forwards a valid token carrying either role.
//
// The auth-proxy's access log names each caller by the verified token's
// preferred_username and sub, and logs neither the token nor any claim
// besides those and the login-provenance ones.
//
// It also proves that code running on the driver, which every user of a
// cluster shares, cannot read the tokens of the cluster's other users: a
// valid request reaches the upstream with its authorization header stripped,
// shown by a copy of the driver's auth-proxy with a recorder in place of
// Spark Connect; and neither Envoy's admin port nor its hot-restart sockets
// are reachable inside the driver pod, through which that code could stop
// the auth-proxy and take over its port.
//
// The cluster is started by the agent's own executor, through
// executor.Executor.EnsureSparkClusterRunning, the call the reconciler
// makes, so the driver pod, the Envoy bootstrap and the CA-merge init
// container are the ones a tenant gets: once with the tenant's keys inline
// (local_jwks), once fetched from an HTTPS endpoint whose certificate chains
// to a private CA (remote_jwks).
//
// The check runs the executor itself, in a namespace of its own that it
// deletes afterwards, rather than adding a cluster to a tenant's installed
// agent: the control plane rewrites a tenant's ClusterSpec on every push, and
// that agent deletes every Spark cluster its spec does not name. It starts
// one driver at a time and never an executor, since the driver's
// ServiceAccount may not create pods.
package kind

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"

	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/executor"
)

// enableEnv turns the check on. Without it the test skips, so the gate's
// `go test ./...` never needs a cluster.
const enableEnv = "ALLODIUM_KIND_SPARK_AUTH"

const (
	// checkTenantID is the tenant the executor and every spec it starts
	// belong to; the executor refuses a spec of another tenant.
	checkTenantID = "spark-auth-check"
	// sparkConnectPort is the driver pod's exposed gRPC port, which the
	// auth-proxy owns once auth is on.
	sparkConnectPort = 15002
	// probeMethod is a method Spark Connect does not have. A request that
	// gets past the auth-proxy is answered by Spark Connect's own gRPC
	// server with Unimplemented, which Envoy never sends.
	probeMethod = "/spark.connect.SparkConnectService/AllodiumAuthProbe"
	// methodNotFound is how grpc-java words that answer.
	methodNotFound = "Method not found"
)

// How long the check waits: for the driver to be Ready, then for the first
// valid token to get through. With remote_jwks the listener comes up before
// the first key fetch lands and refuses everything until it does, and the
// pod's readiness probes the auth-proxy's port, so Spark Connect itself may
// still be starting behind a Ready pod.
const (
	driverReadyTimeout = 4 * time.Minute
	acceptTimeout      = 2 * time.Minute
	acceptInterval     = 2 * time.Second
	probeTimeout       = 10 * time.Second
)

// images are the images the check runs, as the tenant's agent runs them.
type images struct {
	spark           string
	sparkPullPolicy string
	authProxy       string
}

func imagesFromEnv(t *testing.T) images {
	t.Helper()
	img := images{
		spark:           os.Getenv("SPARK_IMAGE"),
		sparkPullPolicy: os.Getenv("SPARK_IMAGE_PULL_POLICY"),
		authProxy:       os.Getenv("SPARK_AUTH_PROXY_IMAGE"),
	}
	if img.spark == "" {
		t.Fatal("SPARK_IMAGE is not set: the check runs the Spark image the tenant's agent runs (scripts/verify-spark-connect-auth.sh reads it from the agent)")
	}
	if img.sparkPullPolicy == "" {
		img.sparkPullPolicy = "IfNotPresent"
	}
	return img
}

// TestSparkConnectAuth is described in the package comment.
func TestSparkConnectAuth(t *testing.T) {
	if os.Getenv(enableEnv) != "1" {
		t.Skipf("live kind check: set %s=1 (scripts/verify-spark-connect-auth.sh does)", enableEnv)
	}
	h := &harness{img: imagesFromEnv(t), c: connect(t)}
	h.tenant = newSigningKey(t, "check-tenant-key-1")
	h.foreign = newSigningKey(t, "foreign-key-1")
	h.ns = createNamespace(t, h.c, h.stopAll)
	createFixtures(t, h.c, h.ns)

	t.Run("static-jwks", func(t *testing.T) {
		h.check(t, func(cfg *executor.Config) {
			cfg.TrinoJWTJWKS = h.tenant.jwks(t)
		})
	})
	t.Run("remote-jwks", func(t *testing.T) {
		startJWKSServer(t, h.c, h.ns, h.img, h.tenant.jwks(t))
		h.check(t, func(cfg *executor.Config) {
			cfg.TrinoJWTJWKSURI = jwksURI(h.ns)
			cfg.TrinoJWTJWKSCASecretName = jwksCASecretName
			cfg.TrinoJWTJWKSCASecretKey = jwksCAKey
		})
	})
}

// harness is what both cases share: the cluster, the namespace, the
// tenant's signing key and a key the tenant never published, and every
// Spark cluster started, so the namespace cleanup can stop them.
type harness struct {
	c       cluster
	ns      string
	img     images
	tenant  signingKey
	foreign signingKey

	mu      sync.Mutex
	started []startedCluster
}

type startedCluster struct {
	ex *executor.Executor
	id string
}

// config is the executor config every case starts from: Spark switched on,
// what preflight requires of a Spark cluster, the tenant's issuer and
// audience, and auth required, so a case whose key source is not wired
// fails to start rather than run unauthenticated. The fixtures' object-store
// Secret stands in for Spark's own key. The catalog and object store are
// never reached; their addresses only have to render. The gateway the
// executor asks before a start is not in it: standInGateway adds that.
func (h *harness) config() executor.Config {
	return executor.Config{
		Namespace:                   h.ns,
		TenantID:                    checkTenantID,
		SparkEnabled:                true,
		SparkImage:                  h.img.spark,
		SparkImagePullPolicy:        h.img.sparkPullPolicy,
		SparkAuthProxyImage:         h.img.authProxy,
		SparkServiceAccount:         driverServiceAccount,
		SparkExecutorServiceAccount: executorServiceAccount,
		SparkExecutorPriorityClass:  "spark-auth-check-executor",
		IcebergRestURL:              "http://catalog.invalid:8181/api/catalog",
		IcebergScope:                "PRINCIPAL_ROLE:ALL",
		CatalogName:                 "lakehouse",
		S3Endpoint:                  "http://object-store.invalid:9000",
		S3Region:                    "us-east-1",
		SparkS3CredentialsSecret:    executor.S3CredentialsSecret{Name: s3SecretName},
		CatalogCredentialsSecret:    executor.CatalogCredentialsSecret{Name: catalogSecretName},
		TrinoJWTIssuer:              checkIssuer,
		TrinoJWTAudience:            checkAudience,
		RequireSparkClusterAuth:     true,
	}
}

// check starts a Spark cluster with the executor config keySource completes,
// waits for its driver, and probes its gRPC port. The cluster is stopped,
// and its driver pod gone, when the case ends.
func (h *harness) check(t *testing.T, keySource func(*executor.Config)) {
	cfg := h.config()
	keySource(&cfg)
	h.standInGateway(t, &cfg)
	ex := executor.NewWithClient(cfg, h.c.agent, nil)
	spec := domain.SparkClusterSpec{
		ID:                newClusterID(t),
		TenantID:          checkTenantID,
		Name:              "spark-auth-check",
		ExecutorInstances: 1,
		ExecutorMemory:    "1g",
	}
	selector := "app=spark-cluster,cluster-id=" + spec.ID

	h.track(ex, spec.ID)
	t.Cleanup(func() {
		ctx, cancel := cleanupContext(2 * time.Minute)
		defer cancel()
		if err := ex.EnsureSparkClusterStopped(ctx, spec.ID); err != nil {
			t.Errorf("stop Spark cluster %s: %v", spec.ID, err)
		}
		waitPodsGone(ctx, t, h.c, h.ns, selector)
	})
	if err := ex.EnsureSparkClusterRunning(t.Context(), spec); err != nil {
		t.Fatalf("EnsureSparkClusterRunning: %v", err)
	}
	pod := waitPodReady(t, h.c, h.ns, selector, driverReadyTimeout)
	t.Logf("driver pod %s is Ready", pod)

	fw := newForwarder(t, h.c, h.ns, pod, sparkConnectPort)
	h.probeAll(t, fw)
	t.Run("no-admin-interface-in-driver-pod", func(t *testing.T) {
		h.checkNoAdminInterface(t, pod, fw)
	})
	t.Run("no-hot-restart-socket-in-driver-pod", func(t *testing.T) {
		h.checkNoHotRestartSockets(t, pod)
	})
	t.Run("token-not-forwarded-to-driver", func(t *testing.T) {
		h.checkTokenNotForwarded(t, spec.ID)
	})
	t.Run("access-log-names-caller", func(t *testing.T) {
		h.checkAccessLogNamesCaller(t, pod)
	})
}

// probeAll is the check itself. It first waits for a valid token to reach
// Spark Connect, since a refusal before then proves nothing; then every
// defective token must be refused; then each other role set that grants
// Spark use, and the valid token again, must get through.
func (h *harness) probeAll(t *testing.T, fw *forwarder) {
	ctx := t.Context()
	valid := h.tenant.sign(t, validClaims)

	last, err := awaitAnswer(ctx, fw, valid, accepted)
	if err != nil {
		// Every pod in the namespace is the check's: the driver, and in the
		// remote case the JWKS endpoint the auth-proxy fetches from.
		dumpPods(t, h.c, h.ns, "")
		t.Fatalf("a valid tenant token never reached Spark Connect: %v; last answer %s: %q", err, last.Code(), last.Message())
	}
	t.Logf("valid token: %s %q (reached Spark Connect)", last.Code(), last.Message())

	for _, c := range rejectCases(t, h.tenant, h.foreign) {
		st := probe(ctx, fw, c.token)
		if st.Code() != c.want {
			t.Errorf("%s: got %s %q, want %s from the auth-proxy", c.name, st.Code(), st.Message(), c.want)
			continue
		}
		t.Logf("%s: %s %q", c.name, st.Code(), st.Message())
	}

	for _, c := range admitCases(t, h.tenant) {
		st := probe(ctx, fw, c.token)
		if !accepted(st) {
			t.Errorf("%s: got %s %q, want Unimplemented %q from Spark Connect: the role grants Spark use", c.name, st.Code(), st.Message(), methodNotFound)
			continue
		}
		t.Logf("%s: %s %q (reached Spark Connect)", c.name, st.Code(), st.Message())
	}

	if st := probe(ctx, fw, valid); !accepted(st) {
		t.Errorf("valid token after the refusals: got %s %q, want Unimplemented %q from Spark Connect", st.Code(), st.Message(), methodNotFound)
	}
}

// awaitAnswer probes fw with token until want accepts the answer, for at
// most acceptTimeout, and returns the last answer. The error says why it
// stopped waiting without one.
func awaitAnswer(ctx context.Context, fw *forwarder, token string, want func(*status.Status) bool) (*status.Status, error) {
	deadline := time.Now().Add(acceptTimeout)
	for {
		st := probe(ctx, fw, token)
		if want(st) {
			return st, nil
		}
		if time.Now().After(deadline) {
			return st, fmt.Errorf("no such answer within %s", acceptTimeout)
		}
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-time.After(acceptInterval):
		}
	}
}

// envoyAdminPort is the port Envoy's admin interface conventionally listens
// on, the one a bootstrap with an admin block would bind.
const envoyAdminPort = 9901

// checkNoAdminInterface is the check that code on the driver cannot reach
// the auth-proxy's admin interface, which is unauthenticated: through it
// that code could stop the auth-proxy (POST /quitquitquit), bind its port
// and receive the tokens of every other user of the cluster. A port-forward
// lands on the pod's loopback, exactly what the driver's code reaches, so a
// forward to envoyAdminPort must find nothing listening.
//
// A failed request alone could also mean a broken forward, so the check
// tells the two apart: the forward must come up, which takes the kubelet
// accepting a port-forward to this pod; the kubelet must then report the
// connection to envoyAdminPort refused inside the pod; and control, the
// forward to the auth-proxy's port that a valid token just got through, must
// still let one through afterwards.
func (h *harness) checkNoAdminInterface(t *testing.T, pod string, control *forwarder) {
	refusals := captureForwardErrors(t)
	fw := newForwarder(t, h.c, h.ns, pod, envoyAdminPort)
	addr, err := fw.addr()
	if err != nil {
		t.Fatalf("the port-forward to %s:%d did not come up, so the check cannot tell whether anything listens there: %v", pod, envoyAdminPort, err)
	}
	if code, err := adminGet(t.Context(), addr); err == nil {
		t.Fatalf("GET /server_info on 127.0.0.1:%d inside the driver pod answered %d: the auth-proxy's admin interface is reachable from the driver's code, which can stop the auth-proxy and take over its port", envoyAdminPort, code)
	} else if report, ok := refusals.refused(envoyAdminPort, probeTimeout); !ok {
		t.Fatalf("GET /server_info through the forward to %d failed (%v), but the kubelet reported no refused connection to that port, so the failure does not show that nothing listens there", envoyAdminPort, err)
	} else {
		t.Logf("port %d: nothing listens in the driver pod (GET /server_info: %v; kubelet: %s)", envoyAdminPort, err, report)
	}
	if st := probe(t.Context(), control, h.tenant.sign(t, validClaims)); !accepted(st) {
		t.Errorf("control: after the admin probe a valid token got %s %q through the auth-proxy, want Unimplemented %q from Spark Connect", st.Code(), st.Message(), methodNotFound)
	}
}

// adminGet asks addr for Envoy's /server_info and returns the HTTP status.
func adminGet(ctx context.Context, addr string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/server_info", http.NoBody)
	if err != nil {
		return 0, err
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, nil
}

// forwardErrors collects what client-go's port-forwarder reports for a
// forwarded connection that failed. It has no other way to report one: it
// hands the kubelet's message to the apimachinery error handlers and closes
// the local connection.
type forwardErrors struct {
	mu   sync.Mutex
	msgs []string
}

// captureForwardErrors adds a collecting error handler until the test ends.
// The handlers are process-wide, which is safe because the check runs no
// tests in parallel.
func captureForwardErrors(t *testing.T) *forwardErrors {
	fe := &forwardErrors{}
	orig := utilruntime.ErrorHandlers
	utilruntime.ErrorHandlers = append(slices.Clone(orig), func(_ context.Context, err error, _ string, _ ...any) {
		if err == nil {
			return
		}
		fe.mu.Lock()
		defer fe.mu.Unlock()
		fe.msgs = append(fe.msgs, err.Error())
	})
	t.Cleanup(func() { utilruntime.ErrorHandlers = orig })
	return fe
}

// refused waits up to d for the kubelet's report that a connection forwarded
// to the pod's port was refused, and returns it.
func (fe *forwardErrors) refused(port int, d time.Duration) (string, bool) {
	deadline := time.Now().Add(d)
	for {
		if msg, ok := fe.find(port); ok {
			return msg, true
		}
		if time.Now().After(deadline) {
			return "", false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// find is a collected report of a refused connection to port, which
// client-go words as "an error occurred forwarding <local> -> <port>: " and
// the kubelet's message.
func (fe *forwardErrors) find(port int) (string, bool) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	remote := fmt.Sprintf("-> %d: ", port)
	for _, msg := range fe.msgs {
		if strings.Contains(msg, remote) && strings.Contains(msg, "connection refused") {
			return msg, true
		}
	}
	return "", false
}

// accepted reports whether st is Spark Connect's own answer to probeMethod,
// which only a request the auth-proxy forwarded can get.
func accepted(st *status.Status) bool {
	return st.Code() == codes.Unimplemented && strings.Contains(st.Message(), methodNotFound)
}

// probe calls probeMethod through fw on a new plaintext HTTP/2 connection,
// the auth-proxy listening without TLS, with token as the bearer, or with no
// authorization header when token is empty. A connection that fails comes
// back as its gRPC status too (Unavailable, DeadlineExceeded), which no case
// expects.
func probe(ctx context.Context, fw *forwarder, token string) *status.Status {
	addr, err := fw.addr()
	if err != nil {
		return status.New(codes.Unavailable, err.Error())
	}
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return status.New(codes.Internal, fmt.Sprintf("gRPC client for %s: %v", addr, err))
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	return status.Convert(conn.Invoke(ctx, probeMethod, &emptypb.Empty{}, &emptypb.Empty{}))
}

// newClusterID is a random UUID-shaped ID, so the driver Deployment's name
// (spark-<first 8 characters>) is new on every run.
func newClusterID(t *testing.T) string {
	h := randomHex(t, 16)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

const (
	// standInGatewayLabel selects the stand-in gateway pod; its value is
	// the stand-in's port, so each one selects only itself.
	standInGatewayLabel = "allodium.dev/spark-admission-check"
	// sparkAdmissionPath is where the executor asks a gateway pod whether
	// a Spark cluster may start.
	sparkAdmissionPath = "/v1/spark-admission"
)

// standInGateway stands in for the gateway the executor asks before it
// starts a Spark cluster, and points cfg at it: an HTTP server on the
// host's loopback, where the check runs the executor, that admits every
// start, and a pod in the check's namespace, Ready at 127.0.0.1, by which
// the executor finds it. The pod's scheduling gate keeps it off every node,
// so no kubelet ever runs it or rewrites the status set here. The check is
// of what a started cluster lets through, not of whether it is admitted.
func (h *harness) standInGateway(t *testing.T, cfg *executor.Config) {
	t.Helper()
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != sparkAdmissionPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"allowed":true}`))
	}))
	t.Cleanup(gw.Close)
	addr, ok := gw.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("stand-in gateway address %v is not TCP", gw.Listener.Addr())
	}
	port := strconv.Itoa(addr.Port)
	pods := h.c.kube.CoreV1().Pods(h.ns)
	pod, err := pods.Create(t.Context(), &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "stand-in-gateway-" + port, Labels: map[string]string{standInGatewayLabel: port}},
		Spec: corev1.PodSpec{
			SchedulingGates: []corev1.PodSchedulingGate{{Name: "allodium.dev/never-scheduled"}},
			Containers:      []corev1.Container{{Name: "gateway", Image: "registry.k8s.io/pause:3.10"}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create stand-in gateway pod: %v", err)
	}
	pod.Status = corev1.PodStatus{
		Phase:      corev1.PodRunning,
		PodIP:      "127.0.0.1",
		PodIPs:     []corev1.PodIP{{IP: "127.0.0.1"}},
		Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
	}
	if _, err := pods.UpdateStatus(t.Context(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("mark stand-in gateway pod Ready: %v", err)
	}
	cfg.GatewayPodSelector = standInGatewayLabel + "=" + port
	cfg.GatewayActivityPort = addr.Port
}

func (h *harness) track(ex *executor.Executor, id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.started = append(h.started, startedCluster{ex: ex, id: id})
}

// stopAll stops every Spark cluster the check started, through the executor
// that started it, before the namespace is deleted. Each case stops its own
// cluster when it ends, so this is the backstop for one whose stop failed;
// stopping a stopped cluster is a no-op.
func (h *harness) stopAll(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	var errs []error
	for _, s := range h.started {
		if err := s.ex.EnsureSparkClusterStopped(ctx, s.id); err != nil {
			errs = append(errs, fmt.Errorf("stop Spark cluster %s: %w", s.id, err))
		}
	}
	return errors.Join(errs...)
}
