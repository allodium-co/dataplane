package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	_ "github.com/allodium-co/contract/agentpb" // register JSON codec
	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/connector"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/reconciler"
	"github.com/allodium-co/dataplane/internal/usagebuffer"
	"github.com/allodium-co/dataplane/internal/usagereporter"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, nil)))

	controlPlaneURL := requireEnv("CONTROL_PLANE_URL")
	agentID := requireEnv("AGENT_ID")
	workspaceID := requireEnv("WORKSPACE_ID")
	k8sNamespace := requireEnv("K8S_NAMESPACE")
	// CONTROL_PLANE_TLS opts the control-plane dial into real TLS (system root
	// CAs, verified cert) instead of the default plaintext transport. Default is
	// plaintext to keep in-cluster / kind dev working against a non-TLS
	// agentserver; flip this on once the control-plane endpoint is externally
	// exposed with a publicly-trusted cert (mirrors the opt-in server side).
	controlPlaneTLS := envBool("CONTROL_PLANE_TLS")
	// CONTROL_PLANE_TLS_CA_FILE optionally points at a mounted PEM CA bundle used
	// to validate the control-plane server cert instead of the system root CAs
	// (al-eee.8) — e.g. a locally-trusted/self-signed cert for a kind dev
	// cluster's agentserver ingress (al-bgd). Unset keeps today's default:
	// system root CA validation. Only meaningful when CONTROL_PLANE_TLS is set;
	// the Helm-side wiring of the mount/values is a separate bead (al-eee.10).
	caBundlePEM := readOptionalFile("CONTROL_PLANE_TLS_CA_FILE")

	exec, err := executor.New(executor.Config{
		Namespace:              k8sNamespace,
		TenantID:               workspaceID,
		SparkImage:             os.Getenv("SPARK_IMAGE"),
		SparkServiceAccount:    os.Getenv("SPARK_SERVICE_ACCOUNT"),
		TrinoImage:             os.Getenv("TRINO_IMAGE"),
		IcebergRestURL:         os.Getenv("ICEBERG_REST_URL"),
		TrinoIcebergCredential: os.Getenv("TRINO_ICEBERG_CREDENTIAL"),
		SparkIcebergCredential: os.Getenv("SPARK_ICEBERG_CREDENTIAL"),
		IcebergScope:           os.Getenv("ICEBERG_SCOPE"),
		CatalogName:            os.Getenv("CATALOG_NAME"),
		Warehouse:              os.Getenv("WAREHOUSE"),
		S3Endpoint:             os.Getenv("S3_ENDPOINT"),
		S3AccessKey:            os.Getenv("S3_ACCESS_KEY"),
		S3SecretKey:            os.Getenv("S3_SECRET_KEY"),
		S3Region:               os.Getenv("S3_REGION"),
		// Query-path JWT auth for Trino warehouses. These carry the tenant's
		// TenantSpec.identity.* values into the agent's namespaced config (the JWKS
		// is public keys only). WAREHOUSE_REQUIRE_AUTH=true makes warehouse creation
		// fail closed when no identity is configured — set it in production.
		TrinoJWTIssuer:   os.Getenv("TRINO_JWT_ISSUER"),
		TrinoJWTAudience: os.Getenv("TRINO_JWT_AUDIENCE"),
		TrinoJWTJWKS:     os.Getenv("TRINO_JWT_JWKS"),
		// TRINO_JWT_JWKS_URI is a live HTTPS endpoint Trino fetches signing keys
		// from, enabling automatic key rotation without a pod restart. When set it
		// takes precedence over TRINO_JWT_JWKS for Trino's key-file config
		// (al-7wr.1.7). Spark Connect's Envoy sidecar cannot use a live URI and
		// continues to require TRINO_JWT_JWKS if Spark auth is also needed.
		TrinoJWTJWKSURI:      os.Getenv("TRINO_JWT_JWKS_URI"),
		RequireWarehouseAuth: envBool("WAREHOUSE_REQUIRE_AUTH"),
		// gRPC-path auth for agent-spawned Spark Connect clusters. The identity is
		// the same TenantSpec.identity.* data as Trino (TRINO_JWT_* above) —
		// enforced by an Envoy jwt_authn sidecar since Spark Connect has no native
		// JWKS validation. SPARK_REQUIRE_AUTH=true fails Spark cluster creation
		// closed when no identity is configured — set it in production.
		SparkAuthProxyImage:     os.Getenv("SPARK_AUTH_PROXY_IMAGE"),
		RequireSparkClusterAuth: envBool("SPARK_REQUIRE_AUTH"),
	})
	if err != nil {
		slog.Error("failed to init executor", "err", err)
		os.Exit(1)
	}

	// Usage Reporter (billing epic cff.1): periodic per-workload resource
	// snapshots for billing. The reporter samples on the agent's own clock into a
	// durable on-disk buffer; the connector drains the buffer to the stream while
	// connected, so a lost connection delays delivery but never loses a sample
	// (cff.1.2). BILLING_REGION is the geo+vendor code (e.g. eu-se-1) that keys
	// the control-plane price book.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var usageDrainer connector.UsageDrainer
	bufferPath := os.Getenv("USAGE_BUFFER_PATH")
	if bufferPath == "" {
		bufferPath = "/var/lib/agent/usage.db"
	}
	if buf, err := usagebuffer.Open(bufferPath); err != nil {
		slog.Error("usage buffer: open failed — usage reporting disabled", "err", err, "path", bufferPath)
	} else {
		defer buf.Close()
		reporter := usagereporter.New(usagereporter.Config{
			Namespace:   k8sNamespace,
			AgentID:     agentID,
			WorkspaceID: workspaceID,
			Region:      os.Getenv("BILLING_REGION"),
		}, exec.K8s())
		go reporter.RunSampler(ctx, buf.Append)
		usageDrainer = buf
	}

	// SpecStore (reconciler adapter) reads/writes the ClusterSpec CRD. It is the
	// applier for desired state pushed down the stream, so it must exist before
	// the connector. Only active when a ClusterSpec name is configured.
	var specStore *reconciler.SpecStore
	if specName := os.Getenv("CLUSTER_SPEC_NAME"); specName != "" {
		specStore = reconciler.NewSpecStore(reconciler.Config{
			Namespace: k8sNamespace,
			SpecName:  specName,
		}, exec.K8s())
	}
	var applier connector.DesiredApplier
	var reporter connector.StatusReporter
	if specStore != nil {
		applier = specStore
		reporter = specStore
	}

	conn := connector.New(controlPlaneURL, agentID, workspaceID, os.Getenv("CONTROL_PLANE_TOKEN"), os.Getenv("AGENT_VERSION"), controlPlaneTLS, caBundlePEM, usageDrainer, applier, reporter)

	healthPort := os.Getenv("HEALTH_PORT")
	if healthPort == "" {
		healthPort = "8090"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if conn.IsConnected() {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	go func() {
		if err := http.ListenAndServe(":"+healthPort, mux); err != nil && err != http.ErrServerClosed {
			slog.Error("health server error", "err", err)
		}
	}()

	// Start the reconciliation loop when the ClusterSpec is configured. Reconciler
	// (app use case) drives workload convergence via WorkloadManager (executor
	// adapter), reading the CR that ApplySpec keeps in sync with desired state.
	if specStore != nil {
		rec := app.NewReconciler(app.ReconcilerConfig{
			AgentVersion: os.Getenv("AGENT_VERSION"),
		}, specStore, exec)
		go rec.Run(ctx)
	}

	slog.Info("agent starting", "agent_id", agentID, "workspace_id", workspaceID, "control_plane", controlPlaneURL, "health_port", healthPort)
	conn.Run(ctx)
	slog.Info("agent stopped")
}

func requireEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		slog.Error("required env var not set", "key", key)
		os.Exit(1)
	}
	return v
}

// envBool reads an optional boolean env var. Unset or empty is false; anything
// strconv.ParseBool accepts (1/t/true/0/f/false, case-insensitive) is honoured,
// and an unparseable value exits rather than silently defaulting — a mistyped
// CONTROL_PLANE_TLS should not silently fall back to plaintext.
func envBool(key string) bool {
	v := os.Getenv(key)
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		slog.Error("invalid boolean env var", "key", key, "value", v)
		os.Exit(1)
	}
	return b
}

// readOptionalFile reads the file at the path named by an optional env var and
// returns its contents, or nil if the env var is unset. A configured-but-
// unreadable path exits rather than silently falling back to system root CA
// validation — a mistyped or missing CONTROL_PLANE_TLS_CA_FILE should not
// silently connect without the intended custom trust.
func readOptionalFile(key string) []byte {
	path := os.Getenv(key)
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path) // #nosec G703 G304 -- path is an operator-configured env var (e.g. CONTROL_PLANE_TLS_CA_FILE) naming a Helm-mounted file, not attacker/request-controlled input
	if err != nil {
		slog.Error("failed to read file for env var", "key", key, "path", path, "err", err)
		os.Exit(1)
	}
	return data
}
