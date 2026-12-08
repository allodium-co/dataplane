// Package symptom holds tests written from what a user or the control plane
// would see go wrong, run through the agent's real wiring against a real
// Kubernetes API server (k8stest) with the chart's CRDs installed, and a fake
// control plane on the other end of the gRPC stream where one is needed, and
// a real Postgres (pgtest) where a test reads a store. None needs a cluster
// or the shared stack. Each stays in the suite as the
// regression test for its symptom. They live in one package so the whole
// suite shares one API server per run.
package symptom

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/pgtest"
	"github.com/allodium-co/dataplane/internal/reconciler"
)

// TestMain runs the suite on one API server and, for the tests that read
// a store, one Postgres server, stopping both once the tests have run. A
// Postgres left running fails the run as an API server left running does.
func TestMain(m *testing.M) {
	code := k8stest.Main(m)
	if err := pgtest.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

// specName is the ClusterSpec CR the agent reconciles, as the chart names it.
const specName = "default"

// newSpecStore is the agent's production ClusterSpec adapter, pointed at a
// fresh namespace of the test API server.
func newSpecStore(t *testing.T) (*reconciler.SpecStore, string) {
	t.Helper()
	ns := k8stest.Namespace(t)
	return reconciler.NewSpecStore(reconciler.Config{Namespace: ns, SpecName: specName}, k8stest.Client(t)), ns
}

// timeout bounds one test's waits on the API server and the stream.
func timeout(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), d)
	t.Cleanup(cancel)
	return ctx
}

// sameJSON reports whether a and b serialise to the same JSON. The tests
// compare what was written with what came back this way because that is the
// form both cross the API server and the wire in.
func sameJSON(t *testing.T, a, b any) (bool, string, string) {
	t.Helper()
	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(ja) == string(jb), string(ja), string(jb)
}

// requireSameJSON fails the test unless got serialises as want does.
func requireSameJSON(t *testing.T, what string, want, got any) {
	t.Helper()
	if ok, w, g := sameJSON(t, want, got); !ok {
		t.Fatalf("%s differs from what was written:\n want %s\n  got %s", what, w, g)
	}
}
