package executor

import (
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// The auth gateway's rule dry run reaches a warehouse's coordinator through
// the names in internal/domain, never through the executor's own helpers.
// These tests fail when the executor's rendering drifts from them, which
// would point every dry run at a Service, port or catalog that does not
// exist.

func TestWarehouseNamesMatchDomain(t *testing.T) {
	for _, id := range []string{"wh-abc12345", "0123456789abcdef", "abc", "12345678"} {
		if got, want := whShortName(id), domain.WarehouseServiceName(id); got != want {
			t.Errorf("whShortName(%q) = %q, domain.WarehouseServiceName = %q", id, got, want)
		}
	}
	if trinoPort != domain.WarehouseTrinoPort {
		t.Errorf("trinoPort = %d, domain.WarehouseTrinoPort = %d", trinoPort, domain.WarehouseTrinoPort)
	}
}

func TestWarehouseRenderingUsesDomainNames(t *testing.T) {
	catalogFile := domain.WarehouseTrinoCatalog + ".properties"
	for _, mode := range []string{"", "static", "keda"} {
		t.Run(orDef(mode, "none"), func(t *testing.T) {
			spec := hashTestSpec(mode)
			r := newTestExecutor(hashTestCfg()).renderWarehouse(spec, warehouseAuth{})

			meta := r.svc["metadata"].(map[string]any)
			if meta["name"] != domain.WarehouseServiceName(spec.ID) {
				t.Errorf("Service name = %v, want %s", meta["name"], domain.WarehouseServiceName(spec.ID))
			}
			ports := r.svc["spec"].(map[string]any)["ports"].([]map[string]any)
			if len(ports) != 1 || ports[0]["port"] != domain.WarehouseTrinoPort {
				t.Errorf("Service ports = %v, want one on %d", ports, domain.WarehouseTrinoPort)
			}

			if _, ok := configMapData(t, r.cm)[catalogFile]; !ok {
				t.Errorf("ConfigMap has no %s key", catalogFile)
			}
			mounted := false
			for _, m := range coordVolumeMounts(t, r.coord) {
				mounted = mounted || (m["subPath"] == catalogFile && m["mountPath"] == "/etc/trino/catalog/"+catalogFile)
			}
			if !mounted {
				t.Errorf("the coordinator does not mount %s under /etc/trino/catalog", catalogFile)
			}
		})
	}
}
