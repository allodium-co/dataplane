package executor

// TestT9 — architecture test T9 (executor half): the executor must reject any
// spec whose tenant_id does not match the agent's own configured tenant_id,
// and must make zero k8s calls on rejection.
//
// This is the unit-testable portion of T9 (pure in-process, no kind cluster).
// The integration portion (multi-tenant routing in a live cluster) is handled
// separately in integration mode.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

func tenantCfg(tenantID string) Config {
	return Config{
		Namespace:                   "allodium-dataplane-compute",
		TenantID:                    tenantID,
		TrinoImage:                  "trino:test",
		SparkImage:                  "spark:test",
		SparkExecutorServiceAccount: "spark-executor",
		SparkExecutorPriorityClass:  "allodium-spark-executor",
		S3CredentialsSecret:         testS3Creds,
		SparkEnabled:                true,
		SparkS3CredentialsSecret:    testSparkS3Creds,
		CatalogCredentialsSecret:    testCatalogCreds,
	}
}

// TestT9_CrossTenantWarehouseSpec_Rejected verifies that a warehouse spec
// carrying a different tenant_id is rejected before any k8s call is made.
func TestT9_CrossTenantWarehouseSpec_Rejected(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(tenantCfg("tenant-a"), fake)

	spec := domain.WarehouseSpec{ID: "wh-001", Name: "test", Profile: "s", HeapSizeGb: 2, TenantID: "tenant-b"}
	err := e.EnsureWarehouseRunning(context.Background(), spec)
	if err == nil {
		t.Fatal("expected tenant isolation error, got nil")
	}
	if !strings.Contains(err.Error(), "tenant isolation") {
		t.Errorf("expected 'tenant isolation' in error, got: %v", err)
	}
	if len(fake.posts) != 0 || len(fake.deletes) != 0 || len(fake.patches) != 0 {
		t.Errorf("cross-tenant spec must produce zero k8s calls: posts=%v deletes=%v patches=%v",
			fake.posts, fake.deletes, fake.patches)
	}
}

// TestT9_MatchingTenantWarehouseSpec_Accepted verifies that a warehouse spec
// with the correct tenant_id is accepted and proceeds to k8s.
func TestT9_MatchingTenantWarehouseSpec_Accepted(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(tenantCfg("tenant-a"), fake)

	spec := domain.WarehouseSpec{ID: "wh-001", Name: "test", Profile: "s", HeapSizeGb: 2, TenantID: "tenant-a"}
	if err := e.EnsureWarehouseRunning(context.Background(), spec); err != nil {
		t.Fatalf("matching tenant spec should succeed: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("matching tenant spec must produce k8s POST calls")
	}
}

// TestT9_LegacyWarehouseSpec_NoTenantID_Accepted verifies backward compat:
// a spec with no tenant_id is still accepted by a tenant-configured agent.
func TestT9_LegacyWarehouseSpec_NoTenantID_Accepted(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(tenantCfg("tenant-a"), fake)

	spec := domain.WarehouseSpec{ID: "wh-001", Name: "test", Profile: "s", HeapSizeGb: 2} // no TenantID
	if err := e.EnsureWarehouseRunning(context.Background(), spec); err != nil {
		t.Fatalf("legacy spec without tenant_id should be accepted: %v", err)
	}
}

// TestT9_CrossTenantSparkClusterSpec_Rejected verifies the same guard for
// SparkClusterSpec: cross-tenant spec rejected, zero k8s calls.
func TestT9_CrossTenantSparkClusterSpec_Rejected(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(tenantCfg("tenant-a"), fake)

	spec := domain.SparkClusterSpec{ID: "sc-001", TenantID: "tenant-b"}
	err := admitted(e).EnsureSparkClusterRunning(context.Background(), spec)
	if err == nil {
		t.Fatal("expected tenant isolation error, got nil")
	}
	if !strings.Contains(err.Error(), "tenant isolation") {
		t.Errorf("expected 'tenant isolation' in error, got: %v", err)
	}
	if len(fake.posts) != 0 || len(fake.deletes) != 0 {
		t.Errorf("cross-tenant spec must produce zero k8s calls: posts=%v deletes=%v", fake.posts, fake.deletes)
	}
}

// TestT9_MatchingTenantSparkClusterSpec_Accepted verifies that a SparkClusterSpec
// with the correct tenant_id is accepted and proceeds to k8s.
func TestT9_MatchingTenantSparkClusterSpec_Accepted(t *testing.T) {
	fake := &recordingK8s{}
	e := admitted(newWithClient(tenantCfg("tenant-a"), fake))

	spec := domain.SparkClusterSpec{ID: "sc-001", TenantID: "tenant-a"}
	if err := e.EnsureSparkClusterRunning(context.Background(), spec); err != nil {
		t.Fatalf("matching tenant spark spec should succeed: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("matching tenant spark spec must produce k8s POST calls")
	}
}

// TestT9_ToolSession_StaysInTheAgentNamespace: a tool session carries no
// tenant_id; it is confined by every object it touches living in the agent's
// own namespace. Every path a session's start, observation, stop, listing and
// routing touch is under /api/v1/namespaces/<cfg.Namespace>/, and every
// object it creates names that namespace.
func TestT9_ToolSession_StaysInTheAgentNamespace(t *testing.T) {
	cfg := toolCfg()
	cfg.TenantID = "tenant-a"
	cfg.GatewayWorkspaceOrigin = "https://acme.app.example.com"
	f := startFake(http.StatusNotFound)
	f.getByPath[gwServicesPath] = fakeGetResp{body: servicesJSON(), status: http.StatusOK}
	f.getByPath[gwToolServicesPath] = fakeGetResp{body: toolServicesJSON(toolSID), status: http.StatusOK}
	g := &fakeGateway{}
	e := newWithClient(cfg, f)
	e.gateway = g
	ctx := context.Background()

	if err := e.EnsureToolSessionRunning(ctx, validToolSpec()); err != nil {
		t.Fatalf("EnsureToolSessionRunning: %v", err)
	}
	_, _, _ = e.ToolSessionPhase(ctx, toolSID)
	_ = e.ToolSessionIDs(ctx)
	if err := e.SyncWarehouseRoutes(ctx); err != nil {
		t.Fatalf("SyncWarehouseRoutes: %v", err)
	}
	if len(g.publishes) != 1 || !strings.Contains(g.publishes[0].cds, "t-"+toolSID+"."+cfg.Namespace+".svc.cluster.local") {
		t.Errorf("the session's route does not point into %s: %+v", cfg.Namespace, g.publishes)
	}
	if err := e.EnsureToolSessionStopped(ctx, toolSID); err != nil {
		t.Fatalf("EnsureToolSessionStopped: %v", err)
	}

	prefix := "/api/v1/namespaces/" + cfg.Namespace + "/"
	paths := append(append(append(append([]string{}, f.gets...), f.posts...), f.deletes...), f.patches...)
	if len(f.posts) == 0 || len(f.deletes) == 0 {
		t.Fatalf("expected the session to create and delete objects, got posts=%v deletes=%v", f.posts, f.deletes)
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, prefix) {
			t.Errorf("tool session touched %s, outside %s", p, prefix)
		}
	}
	for i, body := range f.postBodies {
		var obj struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(body, &obj); err != nil {
			t.Fatalf("decode POST %d: %v", i, err)
		}
		if obj.Metadata.Namespace != cfg.Namespace {
			t.Errorf("POST %s created an object in namespace %q, want %q", f.posts[i], obj.Metadata.Namespace, cfg.Namespace)
		}
	}
}
