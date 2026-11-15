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
		S3CredentialsSecret:         testS3Creds,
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
	err := e.EnsureSparkClusterRunning(context.Background(), spec)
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
	e := newWithClient(tenantCfg("tenant-a"), fake)

	spec := domain.SparkClusterSpec{ID: "sc-001", TenantID: "tenant-a"}
	if err := e.EnsureSparkClusterRunning(context.Background(), spec); err != nil {
		t.Fatalf("matching tenant spark spec should succeed: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("matching tenant spark spec must produce k8s POST calls")
	}
}
