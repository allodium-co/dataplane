// Package kind holds live checks against a local kind cluster. They are
// ordinary tests that skip unless their own environment variable is set, so
// `go test ./...` builds and lints them and runs none; a scripts/verify-*.sh
// wrapper sets the variable and the images the check needs.
//
// TestSparkConnectAuth proves that a Spark Connect cluster the agent starts
// lets no request reach Spark Connect without a valid tenant token: its
// auth-proxy sidecar (Envoy jwt_authn) answers a missing, malformed,
// tampered, expired, unsigned, wrong-issuer or foreign-key token with
// Unauthenticated and a wrong-audience one with PermissionDenied, and
// forwards a valid one. The cluster is
// started by the agent's own executor, through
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
	"os"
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

// config is the executor config every case starts from: what preflight
// requires of a Spark cluster, the tenant's issuer and audience, and auth
// required, so a case whose key source is not wired fails to start rather
// than run unauthenticated. The catalog and object store are never reached;
// their addresses only have to render.
func (h *harness) config() executor.Config {
	return executor.Config{
		Namespace:                   h.ns,
		TenantID:                    checkTenantID,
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
		S3CredentialsSecret:         executor.S3CredentialsSecret{Name: s3SecretName},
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
}

// probeAll is the check itself. It first waits for a valid token to reach
// Spark Connect, since a refusal before then proves nothing; then every
// defective token must be refused; then the valid token must still get
// through.
func (h *harness) probeAll(t *testing.T, fw *forwarder) {
	ctx := t.Context()
	valid := h.tenant.sign(t, validClaims)

	deadline := time.Now().Add(acceptTimeout)
	var last *status.Status
	for {
		last = probe(ctx, fw, valid)
		if accepted(last) {
			break
		}
		if time.Now().After(deadline) {
			// Every pod in the namespace is the check's: the driver, and in
			// the remote case the JWKS endpoint the auth-proxy fetches from.
			dumpPods(t, h.c, h.ns, "")
			t.Fatalf("a valid tenant token never reached Spark Connect within %s; last answer %s: %q", acceptTimeout, last.Code(), last.Message())
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for a valid token to get through: %v", ctx.Err())
		case <-time.After(acceptInterval):
		}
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

	if st := probe(ctx, fw, valid); !accepted(st) {
		t.Errorf("valid token after the refusals: got %s %q, want Unimplemented %q from Spark Connect", st.Code(), st.Message(), methodNotFound)
	}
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
