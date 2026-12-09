package apptest

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/domain"
)

type SpecStoreUnderTest struct {
	Store   app.SpecStore
	SetSpec func(ctx context.Context, spec *domain.ClusterSpec) error
}

type NewSpecStore func(t *testing.T, initial *domain.ClusterSpec) SpecStoreUnderTest

const conformanceWait = 20 * time.Second

func SpecStoreConformance(t *testing.T, newStore NewSpecStore) {
	t.Run("ObservedStatus is what PatchStatus wrote", func(t *testing.T) {
		store := newStore(t, specWithWarehouses("wh-a")).Store
		ctx := waitContext(t)
		patch(ctx, t, store, firstStatus())
		requireObserved(ctx, t, store, firstStatus())
	})

	t.Run("a later PatchStatus replaces every status list and the scalars it sets, emptied lists included", func(t *testing.T) {
		store := newStore(t, specWithWarehouses("wh-a")).Store
		ctx := waitContext(t)
		patch(ctx, t, store, firstStatus())
		patch(ctx, t, store, laterStatus())
		requireObserved(ctx, t, store, laterStatus())
	})

	t.Run("a status without gateway keys keeps the last keys written", func(t *testing.T) {
		store := newStore(t, specWithWarehouses("wh-a")).Store
		ctx := waitContext(t)
		patch(ctx, t, store, firstStatus())
		withoutKeys := laterStatus()
		withoutKeys.GatewayKeys = nil
		patch(ctx, t, store, withoutKeys)
		want := laterStatus()
		want.GatewayKeys = firstStatus().GatewayKeys
		requireObserved(ctx, t, store, want)
	})

	t.Run("PatchStatus leaves the spec as it was", func(t *testing.T) {
		store := newStore(t, specWithWarehouses("wh-a", "wh-b")).Store
		ctx := waitContext(t)
		patch(ctx, t, store, laterStatus())
		requireWarehouses(ctx, t, store, "wh-a", "wh-b")
	})

	t.Run("Watch calls onChange on every spec change, and Get then reads the change", func(t *testing.T) {
		s := newStore(t, specWithWarehouses("wh-a"))
		ctx := waitContext(t)
		notified := watch(t, s.Store)
		for _, id := range []string{"wh-b", "wh-c"} {
			drain(notified)
			if err := s.SetSpec(ctx, specWithWarehouses(id)); err != nil {
				t.Fatalf("set the spec to warehouse %s: %v", id, err)
			}
			awaitNotifiedOf(ctx, t, s.Store, notified, id)
		}
	})
}

func waitContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), conformanceWait)
	t.Cleanup(cancel)
	return ctx
}

func specWithWarehouses(ids ...string) *domain.ClusterSpec {
	spec := &domain.ClusterSpec{}
	for _, id := range ids {
		spec.Warehouses = append(spec.Warehouses, domain.WarehouseSpec{ID: id, Name: "name-" + id})
	}
	return spec
}

func firstStatus() domain.ClusterStatus {
	return domain.ClusterStatus{
		Warehouses:    []domain.WarehouseStatus{{ID: "wh-a", Name: "name-wh-a", Phase: clusterspec.PhaseRunning}},
		SparkClusters: []domain.SparkClusterStatus{{ID: "sc-a", Phase: clusterspec.PhaseStarting, Message: "waiting for executors"}},
		ToolSessions: []domain.ToolSessionStatus{
			{ID: "ts-a", Phase: clusterspec.PhaseStopped, Message: "stopped after 60 minutes idle", Reason: clusterspec.ToolSessionReasonIdle},
			{ID: "ts-b", Phase: clusterspec.PhaseRunning},
		},
		LastReconcileTime: "2026-12-09T10:00:00Z",
		AgentVersion:      "v1.0.0",
		GatewayKeys:       &clusterspec.JWKS{Keys: []clusterspec.JWK{{Kty: "EC", Crv: "P-256", X: "first-x", Y: "first-y", Kid: "first"}}},
		ServiceAccounts:   []clusterspec.ServiceAccountStatus{{ClientID: "svc-a", LastUsedAt: time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC), LastUsedIP: "10.0.0.1"}},
	}
}

func laterStatus() domain.ClusterStatus {
	return domain.ClusterStatus{
		ToolSessions:      []domain.ToolSessionStatus{{ID: "ts-b", Phase: clusterspec.PhaseError, Message: "the pod ended (Failed/Evicted)"}},
		LastReconcileTime: "2026-12-09T10:00:30Z",
		AgentVersion:      "v1.0.1",
		GatewayKeys:       &clusterspec.JWKS{Keys: []clusterspec.JWK{{Kty: "EC", Crv: "P-256", X: "later-x", Y: "later-y", Kid: "later"}}},
	}
}

func patch(ctx context.Context, t *testing.T, store app.SpecStore, status domain.ClusterStatus) {
	t.Helper()
	if err := store.PatchStatus(ctx, status); err != nil {
		t.Fatalf("PatchStatus: %v", err)
	}
}

func requireObserved(ctx context.Context, t *testing.T, store app.SpecStore, want domain.ClusterStatus) {
	t.Helper()
	got, err := store.ObservedStatus(ctx)
	if err != nil {
		t.Fatalf("ObservedStatus: %v", err)
	}
	if w, g := asJSON(t, want), asJSON(t, got); w != g {
		t.Fatalf("ObservedStatus is not the status written:\n want %s\n  got %s", w, g)
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func warehouseIDs(ctx context.Context, t *testing.T, store app.SpecStore) []string {
	t.Helper()
	spec, err := store.Get(ctx)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	ids := make([]string, 0, len(spec.Warehouses))
	for _, w := range spec.Warehouses {
		ids = append(ids, w.ID)
	}
	return ids
}

func requireWarehouses(ctx context.Context, t *testing.T, store app.SpecStore, want ...string) {
	t.Helper()
	if got := warehouseIDs(ctx, t, store); !slices.Equal(got, want) {
		t.Fatalf("Get reads warehouses %v, want %v", got, want)
	}
}

func watch(t *testing.T, store app.SpecStore) <-chan struct{} {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	notified := make(chan struct{}, 1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_ = store.Watch(ctx, func() {
			select {
			case notified <- struct{}{}:
			default:
			}
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-ended:
		case <-time.After(conformanceWait):
			t.Errorf("Watch did not return once its context was cancelled")
		}
	})
	return notified
}

func drain(notified <-chan struct{}) {
	select {
	case <-notified:
	default:
	}
}

func awaitNotifiedOf(ctx context.Context, t *testing.T, store app.SpecStore, notified <-chan struct{}, warehouseID string) {
	t.Helper()
	for {
		select {
		case <-notified:
			if slices.Equal(warehouseIDs(ctx, t, store), []string{warehouseID}) {
				return
			}
		case <-ctx.Done():
			t.Fatalf("no onChange after which Get reads the spec changed to warehouse %s", warehouseID)
		}
	}
}
