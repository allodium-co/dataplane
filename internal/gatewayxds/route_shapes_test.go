package gatewayxds

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/allodium-co/dataplane/internal/domain"
)

// This file must not import the ext_authz filter package. Importing it would
// register ExtAuthzPerRoute in the test binary and hide a missing import in
// server.go, which is what these tests prove is there.

const (
	shapesToolSID   = "5e6f7a8b-0000-4000-8000-00000000000a"
	shapesToolSub   = "auth0|tool-owner"
	shapesKernelSID = "6f7a8b9c-0000-4000-8000-00000000000b"
	shapesKernelSub = "auth0|kernel-owner"
)

// renderEveryShape renders one virtual host of every kind: a warehouse, the
// catalog, a tool session, a tool session with a kernel identity, the
// kernel callback host and the default.
func renderEveryShape(t *testing.T) domain.GatewayRoutes {
	t.Helper()
	out, err := domain.RenderGatewayRoutes(testDomain, testOrigin,
		[]domain.WarehouseUpstream{{ID: whA, Host: "trino-0a1b2c3d.compute.svc.cluster.local", Port: 8080}},
		&domain.CatalogUpstream{Host: "polaris.compute.svc.cluster.local", Port: 8181},
		[]domain.ToolUpstream{
			{SessionID: shapesToolSID, OwnerSub: shapesToolSub, Host: "nb-5e6f7a8b.tools.svc.cluster.local", Port: 8888},
			{SessionID: shapesKernelSID, OwnerSub: shapesKernelSub, Host: "nb-6f7a8b9c.tools.svc.cluster.local", Port: 8888, IdentityPort: 8091},
		})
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
	kernelName := "t-" + shapesKernelSID
	if want := []string{"wh-" + whA, "catalog", toolName, kernelName, "tools-callback", "default"}; !slices.Equal(vhosts, want) {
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
	if want := []string{"wh-" + whA, "catalog", toolName, kernelName, kernelName + ".identity", "unrouted"}; !slices.Equal(resourceNames(clusters), want) {
		t.Errorf("clusters = %v, want %v", resourceNames(clusters), want)
	}
}

// decodedVirtualHost is the named virtual host of the decoded routes.
func decodedVirtualHost(t *testing.T, rc *routev3.RouteConfiguration, name string) *routev3.VirtualHost {
	t.Helper()
	for _, vh := range rc.GetVirtualHosts() {
		if vh.GetName() == name {
			return vh
		}
	}
	t.Fatalf("decoded routes have no virtual host %s", name)
	return nil
}

// compactJSON is m as protojson without whitespace, which protojson adds at
// random to keep callers from depending on its exact output.
func compactJSON(t *testing.T, m proto.Message) string {
	t.Helper()
	js, err := protojson.Marshal(m)
	if err != nil {
		t.Fatalf("protojson.Marshal: %v", err)
	}
	return strings.ReplaceAll(string(js), " ", "")
}

// A kernel-identity session's identity route and the callback host's
// redirect decode into the Envoy types they are meant to be: the identity
// route keeps the check with the landing path among its extensions, and the
// redirect disables the check, which decodes only through server.go's
// ExtAuthzPerRoute registration.
func TestDecode_KernelIdentityShapes(t *testing.T) {
	out := renderEveryShape(t)
	_, routes, err := decode(out.RDS, func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} })
	if err != nil {
		t.Fatalf("decode rds: %v", err)
	}
	rc := routes[0].(*routev3.RouteConfiguration)
	kernelName := "t-" + shapesKernelSID

	kernel := decodedVirtualHost(t, rc, kernelName).GetRoutes()
	if len(kernel) != 2 {
		t.Fatalf("kernel tool host has %d routes, want 2", len(kernel))
	}
	identity := kernel[0]
	if got := identity.GetMatch().GetPrefix(); got != domain.ToolKernelPathPrefix {
		t.Errorf("identity route prefix = %q, want %q", got, domain.ToolKernelPathPrefix)
	}
	if got := identity.GetRoute().GetCluster(); got != kernelName+".identity" {
		t.Errorf("identity route cluster = %q", got)
	}
	if got := identity.GetRoute().GetTimeout().AsDuration(); got != 30*time.Second {
		t.Errorf("identity route timeout = %v, want 30s", got)
	}
	if got := identity.GetRoute().GetUpgradeConfigs(); len(got) != 0 {
		t.Errorf("identity route upgrade configs = %v, want none", got)
	}
	for i, r := range kernel {
		js := compactJSON(t, r)
		for _, want := range []string{
			`"` + domain.GatewayToolSessionIDKey + `":"` + shapesKernelSID + `"`,
			`"` + domain.GatewayToolOwnerSubKey + `":"` + shapesKernelSub + `"`,
			`"` + domain.GatewayToolLandingPathKey + `":"` + domain.ToolKernelLoginPath + `"`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("kernel tool route %d does not carry %s:\n%s", i, want, js)
			}
		}
		if strings.Contains(js, `"disabled"`) {
			t.Errorf("kernel tool route %d disables a filter:\n%s", i, js)
		}
	}

	callback := decodedVirtualHost(t, rc, domain.ToolKernelCallbackHostLabel)
	if got, want := callback.GetDomains(), []string{domain.ToolKernelCallbackHostLabel + "." + testDomain}; !slices.Equal(got, want) {
		t.Errorf("callback host domains = %v, want %v", got, want)
	}
	if len(callback.GetTypedPerFilterConfig()) != 0 {
		t.Errorf("callback host carries per-filter config %v, want no CORS policy", callback.GetTypedPerFilterConfig())
	}
	if len(callback.GetRoutes()) != 1 {
		t.Fatalf("callback host has %d routes, want 1", len(callback.GetRoutes()))
	}
	bounce := callback.GetRoutes()[0]
	if got := bounce.GetMatch().GetPath(); got != "/"+shapesKernelSID {
		t.Errorf("callback route path = %q", got)
	}
	if bounce.GetRoute() != nil || bounce.GetDirectResponse() != nil {
		t.Errorf("callback route has another action besides its redirect: %v", bounce)
	}
	redirect := bounce.GetRedirect()
	if !redirect.GetHttpsRedirect() || redirect.GetHostRedirect() != kernelName+"."+testDomain ||
		redirect.GetPathRedirect() != domain.ToolKernelCallbackPath || redirect.GetResponseCode() != routev3.RedirectAction_FOUND ||
		redirect.GetStripQuery() {
		t.Errorf("callback redirect = %v", redirect)
	}
	authz, ok := bounce.GetTypedPerFilterConfig()["envoy.filters.http.ext_authz"]
	if !ok || authz.GetTypeUrl() != "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute" {
		t.Fatalf("callback route ext_authz config = %v", bounce.GetTypedPerFilterConfig())
	}
	if js := compactJSON(t, bounce); !strings.Contains(js, `"disabled":true`) {
		t.Errorf("callback route does not disable ext_authz:\n%s", js)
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
