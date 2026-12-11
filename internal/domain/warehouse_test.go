package domain

import "testing"

// validSpec is a warehouse spec as the control plane sends it: a free-form size
// label plus a concrete coordinator heap (t-shirt sizes are resolved to numbers
// upstream).
func validSpec() WarehouseSpec {
	return WarehouseSpec{
		ID:         "wh-1",
		Name:       "test",
		Profile:    "s",
		HeapSizeGb: 2,
	}
}

func TestWarehouseSpecValidate(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*WarehouseSpec)
		wantErr bool
	}{
		{"valid", func(w *WarehouseSpec) {}, false},
		{"missing id", func(w *WarehouseSpec) { w.ID = "" }, true},
		{"missing name", func(w *WarehouseSpec) { w.Name = "" }, true},
		// Profile is a free-form label now — the size roster is operator-owned data,
		// not a fixed enum, so an arbitrary size name with a real heap is valid.
		{"arbitrary profile label ok", func(w *WarehouseSpec) { w.Profile = "xxl" }, false},
		{"invalid worker mode", func(w *WarehouseSpec) { w.WorkerMode = "raw-manifest" }, true},
		{"zero heap rejected", func(w *WarehouseSpec) { w.HeapSizeGb = 0 }, true},
		{"negative heap", func(w *WarehouseSpec) { w.HeapSizeGb = -1 }, true},
		{"negative vcpus", func(w *WarehouseSpec) { w.VCPUs = -1 }, true},
		{"negative worker vcpus", func(w *WarehouseSpec) { w.WorkerVCPUs = -1 }, true},
		{"workers without worker heap", func(w *WarehouseSpec) {
			w.WorkerMode = "keda"
			w.WorkerHeapSizeGb = 0
		}, true},
		{"workers with worker heap", func(w *WarehouseSpec) {
			w.WorkerMode = "keda"
			w.WorkerProfile = "s"
			w.WorkerHeapSizeGb = 2
			w.WorkerMinReplicas = 1
			w.WorkerMaxReplicas = 3
		}, false},
		{"negative min replicas", func(w *WarehouseSpec) { w.WorkerMinReplicas = -1 }, true},
		{"negative max replicas", func(w *WarehouseSpec) { w.WorkerMaxReplicas = -1 }, true},
		{"min exceeds max replicas", func(w *WarehouseSpec) {
			w.WorkerMode = "static"
			w.WorkerProfile = "s"
			w.WorkerHeapSizeGb = 2
			w.WorkerMinReplicas = 5
			w.WorkerMaxReplicas = 2
		}, true},
		{"negative idle timeout", func(w *WarehouseSpec) { w.IdleTimeoutMins = -1 }, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := validSpec()
			tc.mutate(&w)
			err := w.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
		})
	}
}
