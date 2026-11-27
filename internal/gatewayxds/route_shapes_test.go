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
// catalog, a tool session, a tool session with a kernel identity and its
// identity host, the kernel callback host and the default.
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
	identityName := "k-" + shapesKernelSID
	if want := []string{"wh-" + whA, "catalog", toolName, kernelName, identityName, "tools-callback", "default"}; !slices.Equal(vhosts, want) {
		t.Fatalf("virtual hosts = %v, want %v", vhosts, want)
	}

	toolRoute := tool.GetRoutes()[0]
	if got := toolRoute.GetRoute().GetUpgradeConfigs(); len(got) != 1 || got[0].GetUpgradeType() != "websocket" {
		t.Errorf("tool route upgrade configs = %v, want websocket", got)
	}
	msd := toolRoute.GetRoute().GetMaxStreamDuration()
	if got := msd.GetMaxStreamDuration().AsDuration(); got != domain.GatewayToolMaxStreamDuration {
		t.Errorf("tool route max_stream_duration = %v, want %v", got, domain.GatewayToolMaxStreamDuration)
	}
	if got := msd.GetGrpcTimeoutHeaderMax().AsDuration(); got != domain.GatewayToolMaxStreamDuration {
		t.Errorf("tool route grpc_timeout_header_max = %v, want %v", got, domain.GatewayToolMaxStreamDuration)
	}
	if got, want := toolRoute.GetRequestHeadersToRemove(), []string{domain.GatewayToolStreamDeadlineHeader}; !slices.Equal(got, want) {
		t.Errorf("tool route request_headers_to_remove = %v, want %v", got, want)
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
	if want := []string{"wh-" + whA, "catalog", toolName, kernelName, identityName, "unrouted"}; !slices.Equal(resourceNames(clusters), want) {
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

// A kernel-identity session's tool host, identity host and the callback
// host's redirect decode into the Envoy types they are meant to be: the
// tool host keeps its one route with the landing URL, the identity host's
// routes keep the check with their own extensions, and the redirect
// disables the check, which decodes only through server.go's
// ExtAuthzPerRoute registration.
func TestDecode_KernelIdentityShapes(t *testing.T) {
	out := renderEveryShape(t)
	_, routes, err := decode(out.RDS, func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} })
	if err != nil {
		t.Fatalf("decode rds: %v", err)
	}
	rc := routes[0].(*routev3.RouteConfiguration)
	kernelName := "t-" + shapesKernelSID
	identityName := domain.ToolIdentityHostPrefix + shapesKernelSID

	assertDecodedKernelToolHost(t, decodedVirtualHost(t, rc, kernelName), kernelName)
	assertDecodedIdentityHost(t, decodedVirtualHost(t, rc, identityName), identityName)
	assertDecodedCallbackHost(t, decodedVirtualHost(t, rc, domain.ToolKernelCallbackHostLabel), identityName)
}

func assertDecodedKernelToolHost(t *testing.T, vh *routev3.VirtualHost, name string) {
	t.Helper()
	if got, want := vh.GetDomains(), []string{name + "." + testDomain}; !slices.Equal(got, want) {
		t.Errorf("kernel tool host domains = %v, want %v", got, want)
	}
	if len(vh.GetRoutes()) != 1 {
		t.Fatalf("kernel tool host has %d routes, want 1", len(vh.GetRoutes()))
	}
	r := vh.GetRoutes()[0]
	if r.GetMatch().GetPrefix() != "/" || r.GetRoute().GetCluster() != name {
		t.Errorf("kernel tool host route = %v, want / to its own cluster", r)
	}
	js := compactJSON(t, r)
	landingURL := "https://" + domain.ToolIdentityHostPrefix + shapesKernelSID + "." + testDomain + domain.ToolKernelLoginPath
	for _, want := range []string{
		`"` + domain.GatewayToolSessionIDKey + `":"` + shapesKernelSID + `"`,
		`"` + domain.GatewayToolOwnerSubKey + `":"` + shapesKernelSub + `"`,
		`"` + domain.GatewayToolLandingURLKey + `":"` + landingURL + `"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("kernel tool route does not carry %s:\n%s", want, js)
		}
	}
	for _, absent := range []string{domain.GatewayToolLandingPathKey, domain.GatewayToolCookieOnlyKey, `"disabled"`} {
		if strings.Contains(js, absent) {
			t.Errorf("kernel tool route carries %s:\n%s", absent, js)
		}
	}
}

func assertDecodedIdentityHost(t *testing.T, vh *routev3.VirtualHost, name string) {
	t.Helper()
	if got, want := vh.GetDomains(), []string{name + "." + testDomain}; !slices.Equal(got, want) {
		t.Errorf("identity host domains = %v, want %v", got, want)
	}
	if len(vh.GetTypedPerFilterConfig()) != 0 {
		t.Errorf("identity host carries per-filter config %v, want no CORS policy", vh.GetTypedPerFilterConfig())
	}
	rs := vh.GetRoutes()
	if len(rs) != 2 {
		t.Fatalf("identity host has %d routes, want 2", len(rs))
	}
	if got := rs[0].GetMatch().GetPath(); got != domain.ToolKernelCallbackPath {
		t.Errorf("identity callback route path = %q, want %q", got, domain.ToolKernelCallbackPath)
	}
	if got := rs[1].GetMatch().GetPrefix(); got != "/" {
		t.Errorf("identity catch-all route prefix = %q, want /", got)
	}
	extra := []string{
		`"` + domain.GatewayToolCookieOnlyKey + `":"true"`,
		`"` + domain.GatewayToolLandingPathKey + `":"` + domain.ToolKernelLoginPath + `"`,
	}
	for i, r := range rs {
		if got := r.GetRoute().GetCluster(); got != name {
			t.Errorf("identity route %d cluster = %q, want %q", i, got, name)
		}
		if got := r.GetRoute().GetTimeout().AsDuration(); got != 30*time.Second {
			t.Errorf("identity route %d timeout = %v, want 30s", i, got)
		}
		if got := r.GetRoute().GetUpgradeConfigs(); len(got) != 0 {
			t.Errorf("identity route %d upgrade configs = %v, want none", i, got)
		}
		if got, want := r.GetRequestHeadersToRemove(), []string{domain.GatewayToolStreamDeadlineHeader}; !slices.Equal(got, want) {
			t.Errorf("identity route %d request_headers_to_remove = %v, want %v", i, got, want)
		}
		js := compactJSON(t, r)
		for _, want := range []string{
			`"` + domain.GatewayToolSessionIDKey + `":"` + shapesKernelSID + `"`,
			`"` + domain.GatewayToolOwnerSubKey + `":"` + shapesKernelSub + `"`,
			extra[i],
		} {
			if !strings.Contains(js, want) {
				t.Errorf("identity route %d does not carry %s:\n%s", i, want, js)
			}
		}
		for _, absent := range []string{extra[1-i], domain.GatewayToolLandingURLKey, `"disabled"`} {
			if strings.Contains(js, absent) {
				t.Errorf("identity route %d carries %s:\n%s", i, absent, js)
			}
		}
	}
}

func assertDecodedCallbackHost(t *testing.T, callback *routev3.VirtualHost, identityName string) {
	t.Helper()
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
	if !redirect.GetHttpsRedirect() || redirect.GetHostRedirect() != identityName+"."+testDomain ||
		redirect.GetPathRedirect() != domain.ToolKernelCallbackPath || redirect.GetResponseCode() != routev3.RedirectAction_FOUND ||
		redirect.GetStripQuery() {
		t.Errorf("callback redirect = %v, want a bounce to the identity host's callback", redirect)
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
