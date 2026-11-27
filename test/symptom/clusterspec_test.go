package symptom

import (
	"net/http"
	"testing"
	"time"

	"github.com/allodium-co/contract/agentpbtest"
	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/k8stest"
)

// rejectedSpec is desired state the ClusterSpec CRD's schema refuses:
// worker_mode is an enum of none, static and keda, so "turbo" is a 422 from
// the API server, never a stored object.
func rejectedSpec() *clusterspec.ClusterSpec {
	spec := agentpbtest.DesiredFrame().Desired
	spec.Warehouses[0].WorkerMode = "turbo"
	return spec
}

// Symptom: the control plane pushes desired state the CRD refuses, and the
// agent carries on as if it were applied, so the warehouse the user asked for
// never appears and nothing says why. Against the real API server, a rejected
// write must come back from ApplySpec as an error, on the create path (no CR
// yet) and on the patch path (a CR already holds earlier state), and must
// leave the CR as it was.
func TestRejectedClusterSpecIsAFailedApply(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		store, ns := newSpecStore(t)
		ctx := timeout(t, 30*time.Second)

		if err := store.ApplySpec(ctx, rejectedSpec()); err == nil {
			t.Fatal("ApplySpec of a spec the CRD rejects returned nil; the rejection was silently dropped")
		}

		path := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + ns + "/clusterspecs/" + specName
		_, st, err := k8stest.Client(t).Get(ctx, path)
		if err != nil {
			t.Fatalf("GET ClusterSpec: %v", err)
		}
		if st != http.StatusNotFound {
			t.Fatalf("GET ClusterSpec after a rejected create: HTTP %d, want 404", st)
		}
	})

	t.Run("patch", func(t *testing.T) {
		store, _ := newSpecStore(t)
		ctx := timeout(t, 30*time.Second)

		valid := agentpbtest.DesiredFrame().Desired
		if err := store.ApplySpec(ctx, valid); err != nil {
			t.Fatalf("ApplySpec(valid): %v", err)
		}
		if err := store.ApplySpec(ctx, rejectedSpec()); err == nil {
			t.Fatal("ApplySpec of a spec the CRD rejects returned nil; the rejection was silently dropped")
		}

		got, err := store.Get(ctx)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		requireSameJSON(t, "ClusterSpec after a rejected patch", valid, got)
	})
}

// Symptom: a field the agent writes comes back empty, because the CRD is a
// structural schema and the API server prunes every field it does not list,
// silently, on write. The contract's golden frames carry every field of
// desired and observed state, so both must round-trip through the CRD
// unchanged: .spec through ApplySpec and Get, .status (and its phase enums)
// through PatchStatus and ObservedStatus.
func TestDesiredFrameRoundTripsThroughTheCRD(t *testing.T) {
	store, _ := newSpecStore(t)
	ctx := timeout(t, 30*time.Second)

	desired := agentpbtest.DesiredFrame().Desired
	if err := store.ApplySpec(ctx, desired); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}
	got, err := store.Get(ctx)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	requireSameJSON(t, "ClusterSpec .spec", desired, got)

	observed := agentpbtest.ObservedFrame().Observed
	if err := store.PatchStatus(ctx, *observed); err != nil {
		t.Fatalf("PatchStatus: %v", err)
	}
	gotStatus, err := store.ObservedStatus(ctx)
	if err != nil {
		t.Fatalf("ObservedStatus: %v", err)
	}
	requireSameJSON(t, "ClusterSpec .status", observed, gotStatus)
}
