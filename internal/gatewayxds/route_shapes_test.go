package gatewayxds

import (
	"context"
	"slices"
	"strings"
	"testing"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/allodium-co/dataplane/internal/domain"
)

// This file must not import the ext_authz filter package. Importing it would
// register ExtAuthzPerRoute in the test binary and hide a missing import in
// server.go, which is what these tests prove is there.

const (
	shapesToolSID = "5e6f7a8b-0000-4000-8000-00000000000a"
	shapesToolSub = "auth0|tool-owner"
)

// renderEveryShape renders one virtual host of every kind: a warehouse, the
// catalog, a tool session and the default.
func renderEveryShape(t *testing.T) domain.GatewayRoutes {
	t.Helper()
	out, err := domain.RenderGatewayRoutes(testDomain, testOrigin,
		[]domain.WarehouseUpstream{{ID: whA, Host: "trino-0a1b2c3d.compute.svc.cluster.local", Port: 8080}},
		&domain.CatalogUpstream{Host: "polaris.compute.svc.cluster.local", Port: 8181},
		[]domain.ToolUpstream{{SessionID: shapesToolSID, OwnerSub: shapesToolSub, Host: "nb-5e6f7a8b.tools.svc.cluster.local", Port: 8888}})
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	if out.SkippedTools != nil || out.SkippedWarehouses != nil {
		t.Fatalf("render skipped tools %q, warehouses %q", out.SkippedTools, out.SkippedWarehouses)
	}
	return out
}

func TestDecode_EveryRouteShape(t *testing.T) {
	out := renderEveryShape(t)

	_, routes, err := decode(out.RDS, func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} })
	if err != nil {
		t.Fatalf("decode rds: %v", err)
	}
	rc := routes[0].(*routev3.RouteConfiguration)
	toolName := "t-" + shapesToolSID
	var vhosts []string
	var tool *routev3.VirtualHost
	for _, vh := range rc.GetVirtualHosts() {
		vhosts = append(vhosts, vh.GetName())
		if vh.GetName() == toolName {
			tool = vh
		}
	}
	if want := []string{"wh-" + whA, "catalog", toolName, "default"}; !slices.Equal(vhosts, want) {
		t.Fatalf("virtual hosts = %v, want %v", vhosts, want)
	}

	toolRoute := tool.GetRoutes()[0]
	if got := toolRoute.GetRoute().GetUpgradeConfigs(); len(got) != 1 || got[0].GetUpgradeType() != "websocket" {
		t.Errorf("tool route upgrade configs = %v, want websocket", got)
	}
	authz, ok := toolRoute.GetTypedPerFilterConfig()["envoy.filters.http.ext_authz"]
	if !ok {
		t.Fatalf("tool route has no ext_authz per-filter config: %v", toolRoute.GetTypedPerFilterConfig())
	}
	if want := "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute"; authz.GetTypeUrl() != want {
		t.Errorf("tool ext_authz type = %s, want %s", authz.GetTypeUrl(), want)
	}

	// protojson can decode or render an Any only when its type is registered,
	// and this file does not register ExtAuthzPerRoute, so the decode above
	// and this marshal pass only through server.go's import.
	js, err := protojson.Marshal(rc)
	if err != nil {
		t.Fatalf("protojson.Marshal of the decoded routes: %v", err)
	}
	for _, want := range []string{
		`"contextExtensions"`,
		`"` + domain.GatewayToolSessionIDKey + `":"` + shapesToolSID + `"`,
		`"` + domain.GatewayToolOwnerSubKey + `":"` + shapesToolSub + `"`,
	} {
		if !strings.Contains(strings.ReplaceAll(string(js), " ", ""), want) {
			t.Errorf("decoded routes do not carry %s:\n%s", want, js)
		}
	}

	_, clusters, err := decode(out.CDS, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	if err != nil {
		t.Fatalf("decode cds: %v", err)
	}
	if want := []string{"wh-" + whA, "catalog", toolName, "unrouted"}; !slices.Equal(resourceNames(clusters), want) {
		t.Errorf("clusters = %v, want %v", resourceNames(clusters), want)
	}
}

func TestPublish_EveryRouteShape(t *testing.T) {
	out := renderEveryShape(t)
	s := newTestServer()
	if err := s.Publish(context.Background(), out.RDS, out.CDS, []string{whA}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if s.rdsVersion == "" || s.cdsVersion == "" {
		t.Errorf("versions after Publish = %q, %q, want the render's", s.rdsVersion, s.cdsVersion)
	}
}
