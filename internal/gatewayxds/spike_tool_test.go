package gatewayxds

import (
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"

	"github.com/allodium-co/dataplane/internal/domain"
)

// SPIKE: the tool routes must survive the agent's own decode and validation,
// or Publish fails and no route update reaches Envoy.
func TestSpikeToolRoutesDecode(t *testing.T) {
	rds, cds, _, err := domain.RenderGatewayRoutesWithTool("lakehouse.localhost", "http://ws-1.localhost",
		[]domain.WarehouseUpstream{{ID: "w1", Host: "trino-w1.ns.svc.cluster.local", Port: 8080}},
		&domain.CatalogUpstream{Host: "polaris.ns.svc.cluster.local", Port: 8181},
		&domain.SpikeTool{Prefix: "/tools/marimo-spike", Host: "marimo-spike.ns.svc.cluster.local", Port: 2718, Cookie: "abc"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decode(rds, func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} }); err != nil {
		t.Fatalf("rds: %v", err)
	}
	if _, _, err := decode(cds, func() *clusterv3.Cluster { return &clusterv3.Cluster{} }); err != nil {
		t.Fatalf("cds: %v", err)
	}
}
