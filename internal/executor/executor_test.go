package executor

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
)

// newTestExecutor builds an Executor with no live k8s client — shared by the
// executor package's tests (spark cluster, tenant isolation, T2 boundary).
func newTestExecutor(cfg Config) *Executor {
	return &Executor{cfg: cfg}
}

// TestRunningWarehouseIDs covers every branch of the read path: a k8s-level
// error, a non-200 status, an unparseable body, and a mixed items list where
// entries missing the warehouse-id label or sitting at 0 readyReplicas are
// skipped and only the ready, labeled ones are returned.
func TestRunningWarehouseIDs(t *testing.T) {
	wantPath := "/apis/apps/v1/namespaces/ns/deployments?labelSelector=app=trino-warehouse,managed-by=platform-agent"

	tests := []struct {
		name string
		resp fakeGetResp
		want []string
	}{
		{"k8s error", fakeGetResp{err: errors.New("dial tcp: boom")}, nil},
		{"non-200 status", fakeGetResp{status: http.StatusInternalServerError}, nil},
		{"unparseable body", fakeGetResp{status: http.StatusOK, body: []byte("not json")}, nil},
		{
			"mixed items — missing label and zero-ready skipped",
			fakeGetResp{status: http.StatusOK, body: []byte(`{"items":[
				{"metadata":{"labels":{}},"status":{"readyReplicas":1}},
				{"metadata":{"labels":{"warehouse-id":"wh-1"}},"status":{"readyReplicas":0}},
				{"metadata":{"labels":{"warehouse-id":"wh-2"}},"status":{"readyReplicas":2}}
			]}`)},
			[]string{"wh-2"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getDefault: tc.resp}
			e := newWithClient(Config{Namespace: "ns"}, fake)

			got := e.RunningWarehouseIDs(context.Background())
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if len(fake.gets) != 1 || fake.gets[0] != wantPath {
				t.Errorf("gets = %v, want exactly [%s]", fake.gets, wantPath)
			}
		})
	}
}

// TestApplyResource covers applyResource's branches: a clean POST, a 409 that
// deletes-then-retries (succeeding and failing), a >=400 non-conflict status,
// and a POST transport error.
func TestApplyResource(t *testing.T) {
	const path = "/api/v1/namespaces/ns/configmaps"
	const name = "cm-1"

	t.Run("success", func(t *testing.T) {
		t.Parallel()
		fake := &fakeK8s{postDefault: http.StatusCreated}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		if err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(fake.posts) != 1 || len(fake.deletes) != 0 {
			t.Errorf("posts=%v deletes=%v, want exactly one POST and no DELETE", fake.posts, fake.deletes)
		}
	})

	t.Run("409 deletes then retries and succeeds", func(t *testing.T) {
		t.Parallel()
		fake := &fakeK8s{postStatuses: []int{http.StatusConflict, http.StatusCreated}}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		if err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(fake.posts) != 2 {
			t.Fatalf("expected 2 POSTs (initial + retry), got %d", len(fake.posts))
		}
		if len(fake.deletes) != 1 || fake.deletes[0] != path+"/"+name {
			t.Errorf("deletes=%v, want exactly [%s]", fake.deletes, path+"/"+name)
		}
	})

	t.Run("409 then retry POST errors", func(t *testing.T) {
		t.Parallel()
		boom := errors.New("retry boom")
		fake := &fakeK8s{postSeq: []fakePostResp{
			{status: http.StatusConflict},
			{err: boom},
		}}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"})
		if !errors.Is(err, boom) {
			t.Errorf("expected the retried POST's error to propagate, got %v", err)
		}
		if len(fake.deletes) != 1 {
			t.Errorf("expected exactly one delete before the retry, got %v", fake.deletes)
		}
	})

	t.Run("non-conflict >=400 status", func(t *testing.T) {
		t.Parallel()
		fake := &fakeK8s{postStatuses: []int{http.StatusInternalServerError}}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"})
		if err == nil {
			t.Fatal("expected an error for a >=400 status")
		}
		if len(fake.deletes) != 0 {
			t.Errorf("a non-409 error must not trigger a delete, got deletes=%v", fake.deletes)
		}
	})

	t.Run("POST transport error", func(t *testing.T) {
		t.Parallel()
		boom := errors.New("transport boom")
		fake := &fakeK8s{postErr: boom}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"})
		if !errors.Is(err, boom) {
			t.Errorf("expected the transport error to propagate, got %v", err)
		}
	})
}

// TestWarehousePhase covers every branch: k8s error, 404 → stopped, other
// non-200 → error, unparseable body → error, readyReplicas>0 → running,
// readyReplicas==0 → starting.
func TestWarehousePhase(t *testing.T) {
	const id = "wh-abc12345"
	wantPath := "/apis/apps/v1/namespaces/ns/deployments/" + whShortName(id)

	tests := []struct {
		name      string
		resp      fakeGetResp
		wantPhase clusterspec.Phase
		wantErr   bool
	}{
		{"k8s error", fakeGetResp{err: errors.New("boom")}, clusterspec.PhaseError, true},
		{"not found", fakeGetResp{status: http.StatusNotFound}, clusterspec.PhaseStopped, false},
		{"other non-200", fakeGetResp{status: http.StatusInternalServerError}, clusterspec.PhaseError, true},
		{"unparseable body", fakeGetResp{status: http.StatusOK, body: []byte("not json")}, clusterspec.PhaseError, true},
		{"ready", fakeGetResp{status: http.StatusOK, body: []byte(`{"status":{"readyReplicas":1}}`)}, clusterspec.PhaseRunning, false},
		{"not yet ready", fakeGetResp{status: http.StatusOK, body: []byte(`{"status":{"readyReplicas":0}}`)}, clusterspec.PhaseStarting, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getDefault: tc.resp}
			e := newWithClient(Config{Namespace: "ns"}, fake)

			phase, err := e.WarehousePhase(context.Background(), id)
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if phase != tc.wantPhase {
				t.Errorf("phase = %v, want %v", phase, tc.wantPhase)
			}
			if len(fake.gets) != 1 || fake.gets[0] != wantPath {
				t.Errorf("gets = %v, want exactly [%s]", fake.gets, wantPath)
			}
		})
	}
}

// TestRunningSparkClusterIDs mirrors TestRunningWarehouseIDs for the Spark
// cluster read path (cluster-id label, scAppLabel/scManagedBy selector).
func TestRunningSparkClusterIDs(t *testing.T) {
	wantPath := "/apis/apps/v1/namespaces/ns/deployments?labelSelector=app=spark-cluster,managed-by=platform-agent"

	tests := []struct {
		name string
		resp fakeGetResp
		want []string
	}{
		{"k8s error", fakeGetResp{err: errors.New("boom")}, nil},
		{"non-200 status", fakeGetResp{status: http.StatusInternalServerError}, nil},
		{"unparseable body", fakeGetResp{status: http.StatusOK, body: []byte("not json")}, nil},
		{
			"mixed items — missing label and zero-ready skipped",
			fakeGetResp{status: http.StatusOK, body: []byte(`{"items":[
				{"metadata":{"labels":{}},"status":{"readyReplicas":1}},
				{"metadata":{"labels":{"cluster-id":"sc-1"}},"status":{"readyReplicas":0}},
				{"metadata":{"labels":{"cluster-id":"sc-2"}},"status":{"readyReplicas":3}}
			]}`)},
			[]string{"sc-2"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getDefault: tc.resp}
			e := newWithClient(Config{Namespace: "ns"}, fake)

			got := e.RunningSparkClusterIDs(context.Background())
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if len(fake.gets) != 1 || fake.gets[0] != wantPath {
				t.Errorf("gets = %v, want exactly [%s]", fake.gets, wantPath)
			}
		})
	}
}

// TestSparkClusterPhase mirrors TestWarehousePhase for the Spark cluster
// deployment.
func TestSparkClusterPhase(t *testing.T) {
	const id = "sc-abc12345"
	wantPath := "/apis/apps/v1/namespaces/ns/deployments/" + scShortName(id)

	tests := []struct {
		name      string
		resp      fakeGetResp
		wantPhase clusterspec.Phase
		wantErr   bool
	}{
		{"k8s error", fakeGetResp{err: errors.New("boom")}, clusterspec.PhaseError, true},
		{"not found", fakeGetResp{status: http.StatusNotFound}, clusterspec.PhaseStopped, false},
		{"other non-200", fakeGetResp{status: http.StatusInternalServerError}, clusterspec.PhaseError, true},
		{"unparseable body", fakeGetResp{status: http.StatusOK, body: []byte("not json")}, clusterspec.PhaseError, true},
		{"ready", fakeGetResp{status: http.StatusOK, body: []byte(`{"status":{"readyReplicas":1}}`)}, clusterspec.PhaseRunning, false},
		{"not yet ready", fakeGetResp{status: http.StatusOK, body: []byte(`{"status":{"readyReplicas":0}}`)}, clusterspec.PhaseStarting, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getDefault: tc.resp}
			e := newWithClient(Config{Namespace: "ns"}, fake)

			phase, err := e.SparkClusterPhase(context.Background(), id)
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if phase != tc.wantPhase {
				t.Errorf("phase = %v, want %v", phase, tc.wantPhase)
			}
			if len(fake.gets) != 1 || fake.gets[0] != wantPath {
				t.Errorf("gets = %v, want exactly [%s]", fake.gets, wantPath)
			}
		})
	}
}
