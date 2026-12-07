package executor

// TestT2 — architecture test T2 (executor half): the executor must call
// Validate() before touching k8s, so an invalid spec never produces a k8s
// resource. A recording fake captures every k8s call; the test asserts zero
// calls on rejection paths and at least one call on acceptance paths.

import (
	"context"
	"net/http"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// recordingK8s is a fake k8sAPI that records every call made by the executor.
type recordingK8s struct {
	posts   []string
	deletes []string
	gets    []string
	patches []string
}

func (r *recordingK8s) Get(_ context.Context, path string) ([]byte, int, error) {
	r.gets = append(r.gets, path)
	return nil, http.StatusNotFound, nil
}
func (r *recordingK8s) Post(_ context.Context, path string, _ []byte) (int, error) {
	r.posts = append(r.posts, path)
	return http.StatusCreated, nil
}
func (r *recordingK8s) Delete(_ context.Context, path string) error {
	r.deletes = append(r.deletes, path)
	return nil
}
func (r *recordingK8s) Patch(_ context.Context, path string, _ []byte) error {
	r.patches = append(r.patches, path)
	return nil
}

func testCfg() Config {
	return Config{
		Namespace:                   "allodium-dataplane-compute",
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

func TestT2_InvalidWarehouseSpec_NoK8sCalls(t *testing.T) {
	cases := []struct {
		name string
		spec domain.WarehouseSpec
	}{
		{"empty id", domain.WarehouseSpec{Name: "test", Profile: "s", HeapSizeGb: 2}},
		{"missing name", domain.WarehouseSpec{ID: "wh-1", Profile: "s", HeapSizeGb: 2}},
		{"zero heap", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s"}},
		{"negative heap", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s", HeapSizeGb: -1}},
		{"negative min replicas", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s", HeapSizeGb: 2, WorkerMinReplicas: -5}},
		{"invalid worker_mode", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s", HeapSizeGb: 2, WorkerMode: "raw-manifest"}},
		{"keda without worker heap", domain.WarehouseSpec{ID: "wh-1", Name: "test", Profile: "s", HeapSizeGb: 2, WorkerMode: "keda"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &recordingK8s{}
			e := newWithClient(testCfg(), fake)

			err := e.EnsureWarehouseRunning(context.Background(), tc.spec)
			if err == nil {
				t.Fatal("expected Validate() error, got nil")
			}
			if len(fake.posts) != 0 || len(fake.deletes) != 0 || len(fake.patches) != 0 {
				t.Errorf("invalid spec must not produce any k8s calls: posts=%v deletes=%v patches=%v",
					fake.posts, fake.deletes, fake.patches)
			}
		})
	}
}

func TestT2_ValidWarehouseSpec_MakesK8sCalls(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(testCfg(), fake)

	spec := domain.WarehouseSpec{ID: "wh-valid-001", Name: "test", Profile: "s", HeapSizeGb: 2}
	if err := e.EnsureWarehouseRunning(context.Background(), spec); err != nil {
		t.Fatalf("valid spec should succeed with fake k8s: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("valid spec must produce k8s POST calls to create resources")
	}
}

func TestT2_InvalidSparkClusterSpec_NoK8sCalls(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(testCfg(), fake)

	err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{}) // empty ID
	if err == nil {
		t.Fatal("expected Validate() error for empty SparkClusterSpec ID, got nil")
	}
	if len(fake.posts) != 0 || len(fake.deletes) != 0 {
		t.Errorf("invalid spec must not produce any k8s calls: posts=%v deletes=%v", fake.posts, fake.deletes)
	}
}

func TestT2_ValidSparkClusterSpec_MakesK8sCalls(t *testing.T) {
	fake := &recordingK8s{}
	e := admitted(newWithClient(testCfg(), fake))

	spec := domain.SparkClusterSpec{ID: "sc-valid-001"}
	if err := e.EnsureSparkClusterRunning(context.Background(), spec); err != nil {
		t.Fatalf("valid SparkClusterSpec should succeed with fake k8s: %v", err)
	}
	if len(fake.posts) == 0 {
		t.Error("valid spec must produce k8s POST calls to create resources")
	}
}

// A tool session is validated, resolved against the catalog and checked for
// the gateway before any k8s call, so a session that cannot run creates
// nothing, not even a read.
func TestT2_UnrunnableToolSession_NoK8sCalls(t *testing.T) {
	withSpec := func(mutate func(*domain.ToolSessionSpec)) domain.ToolSessionSpec {
		s := validToolSpec()
		mutate(&s)
		return s
	}
	cases := []struct {
		name string
		spec domain.ToolSessionSpec
		cfg  func(*Config)
	}{
		{name: "invalid ID", spec: withSpec(func(s *domain.ToolSessionSpec) { s.ID = "short" })},
		{name: "no owner", spec: withSpec(func(s *domain.ToolSessionSpec) { s.OwnerSub = "" })},
		{name: "invalid desired phase", spec: withSpec(func(s *domain.ToolSessionSpec) { s.DesiredPhase = "paused" })},
		{name: "unknown tool", spec: withSpec(func(s *domain.ToolSessionSpec) { s.Tool = "rstudio" })},
		{name: "unknown size", spec: withSpec(func(s *domain.ToolSessionSpec) { s.Size = "huge" })},
		{name: "tool with no image", spec: withSpec(func(s *domain.ToolSessionSpec) { s.Tool = "jupyter" })},
		{name: "image not pinned by digest", spec: validToolSpec(), cfg: func(c *Config) {
			e := c.ToolCatalog.Catalog["marimo"]
			e.Image = "ghcr.io/example/marimo:latest"
			c.ToolCatalog.Catalog["marimo"] = e
		}},
		{name: "empty catalog", spec: validToolSpec(), cfg: func(c *Config) { c.ToolCatalog = domain.ToolCatalog{} }},
		{name: "no gateway domain", spec: validToolSpec(), cfg: func(c *Config) { c.GatewayDomain = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := toolCfg()
			if tc.cfg != nil {
				tc.cfg(&cfg)
			}
			fake := &recordingK8s{}
			if err := newWithClient(cfg, fake).EnsureToolSessionRunning(context.Background(), tc.spec); err == nil {
				t.Fatal("expected an error, got nil")
			}
			if n := len(fake.gets) + len(fake.posts) + len(fake.deletes) + len(fake.patches); n != 0 {
				t.Errorf("unrunnable session must make no k8s call: gets=%v posts=%v deletes=%v patches=%v",
					fake.gets, fake.posts, fake.deletes, fake.patches)
			}
		})
	}
}

// An ID the contract refuses never shapes a request path, whether the
// session is being observed or stopped.
func TestT2_InvalidToolSessionID_NoK8sCalls(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(toolCfg(), fake)
	if _, _, err := e.ToolSessionPhase(context.Background(), "../../secrets/x"); err == nil {
		t.Error("ToolSessionPhase: expected an error for an invalid ID")
	}
	if err := e.EnsureToolSessionStopped(context.Background(), "../../secrets/x"); err == nil {
		t.Error("EnsureToolSessionStopped: expected an error for an invalid ID")
	}
	if n := len(fake.gets) + len(fake.posts) + len(fake.deletes) + len(fake.patches); n != 0 {
		t.Errorf("invalid ID must make no k8s call: gets=%v deletes=%v", fake.gets, fake.deletes)
	}
}

func TestT2_ValidToolSession_MakesK8sCalls(t *testing.T) {
	f := startFake(http.StatusNotFound)
	if err := newWithClient(toolCfg(), f).EnsureToolSessionRunning(context.Background(), validToolSpec()); err != nil {
		t.Fatalf("valid tool session should start with fake k8s: %v", err)
	}
	if len(f.posts) == 0 {
		t.Error("valid tool session must produce k8s POST calls")
	}
}
