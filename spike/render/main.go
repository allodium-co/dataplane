// SPIKE: print the rendered RDS/CDS with the tool vhost, for offline Envoy validation.
package main

import (
	"fmt"
	"os"

	"github.com/allodium-co/dataplane/internal/domain"
)

func main() {
	rds, cds, _, err := domain.RenderGatewayRoutesWithTool("lakehouse.localhost", "http://ws-1238082521.localhost",
		[]domain.WarehouseUpstream{{ID: "796c09d8-81f0-4d00-aed8-be8c06a5493a", Host: "trino-796c09d8.tenant-acme-compute.svc.cluster.local", Port: 8080}},
		&domain.CatalogUpstream{Host: "polaris.tenant-acme-compute.svc.cluster.local", Port: 8181},
		&domain.SpikeTool{Prefix: "/tools/marimo-spike", Host: "marimo-spike.tenant-acme-compute.svc.cluster.local", Port: 2718, Cookie: "abc123"})
	if err != nil {
		panic(err)
	}
	os.WriteFile(os.Args[1]+"/rds.json", rds, 0o644)
	os.WriteFile(os.Args[1]+"/cds.json", cds, 0o644)
	fmt.Println("ok")
}
