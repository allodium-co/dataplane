package gatewayxds

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	corsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	_ "github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	testDomain = "dp.example.com"
	testOrigin = "https://acme.app.example.com"
)

func renderRoutes(t *testing.T, ids ...string) (rdsDoc, cdsDoc []byte) {
	t.Helper()
	ups := make([]domain.WarehouseUpstream, 0, len(ids))
	for _, id := range ids {
		ups = append(ups, domain.WarehouseUpstream{ID: id, Host: "trino-" + id[:8] + ".compute.svc.cluster.local", Port: 8080})
	}
	out, err := domain.RenderGatewayRoutes(domain.GatewayDomains{Dataplane: testDomain, Tools: testDomain}, testOrigin, ups,
		domain.GatewayServices{Catalog: &domain.CatalogUpstream{Host: "polaris.compute.svc.cluster.local", Port: 8181}}, nil)
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	return out.RDS, out.CDS
}

func resourceNames(resources []types.Resource) []string {
	out := make([]string, 0, len(resources))
	for _, r := range resources {
		out = append(out, r.(interface{ GetName() string }).GetName())
	}
	return out
}

func TestDecode_RealRender(t *testing.T) {
	rdsDoc, cdsDoc := renderRoutes(t, whA, whB)

	rdsVersion, routes, err := decode(rdsDoc, func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} })
	if err != nil {
		t.Fatalf("decode rds: %v", err)
	}
	if got := resourceNames(routes); !slices.Equal(got, []string{"warehouses"}) {
		t.Fatalf("route configurations = %v, want [warehouses]", got)
	}
	rc := routes[0].(*routev3.RouteConfiguration)
	var vhosts []string
	for _, vh := range rc.GetVirtualHosts() {
		vhosts = append(vhosts, vh.GetName())
		var cors corsv3.CorsPolicy
		if err := vh.GetTypedPerFilterConfig()["envoy.filters.http.cors"].UnmarshalTo(&cors); err != nil {
			t.Errorf("virtual host %s CORS policy: %v", vh.GetName(), err)
		}
	}
	if want := []string{"wh-" + whA, "wh-" + whB, "catalog", "default"}; !slices.Equal(vhosts, want) {
		t.Errorf("virtual hosts = %v, want %v", vhosts, want)
	}

	cdsVersion, clusters, err := decode(cdsDoc, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	if err != nil {
		t.Fatalf("decode cds: %v", err)
	}
	if want := []string{"wh-" + whA, "wh-" + whB, "catalog", "unrouted"}; !slices.Equal(resourceNames(clusters), want) {
		t.Errorf("clusters = %v, want %v", resourceNames(clusters), want)
	}
	if len(rdsVersion) != 64 || len(cdsVersion) != 64 {
		t.Errorf("versions = %q, %q, want the render's sha256 digests", rdsVersion, cdsVersion)
	}
}

func TestDecode_Errors(t *testing.T) {
	_, cdsDoc := renderRoutes(t, whA)
	cases := []struct {
		name    string
		doc     string
		wantErr string
	}{
		{name: "not JSON", doc: "{", wantErr: "unexpected"},
		{name: "no version", doc: `{"resources": []}`, wantErr: "no version_info"},
		{name: "wrong resource type", doc: string(cdsDoc), wantErr: "envoy.config.cluster.v3.Cluster"},
		{
			name:    "invalid resource",
			doc:     `{"version_info": "v1", "resources": [{"@type": "type.googleapis.com/envoy.config.route.v3.RouteConfiguration", "virtual_hosts": [{"name": "x", "domains": []}]}]}`,
			wantErr: "Domains",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := decode([]byte(tc.doc), func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} })
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("decode err = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

func newTestServer() *Server {
	return New(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestPublish(t *testing.T) {
	rdsDoc, cdsDoc := renderRoutes(t, whA)
	s := newTestServer()
	ctx := context.Background()

	if err := s.Publish(ctx, rdsDoc, cdsDoc, []string{whA}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	first, err := s.cache.GetSnapshot(snapshotKey)
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	if got := first.GetVersion(rds); got != s.rdsVersion || got == "" {
		t.Errorf("snapshot route version = %q, want the render's %q", got, s.rdsVersion)
	}

	if err := s.Publish(ctx, rdsDoc, cdsDoc, []string{whA}); err != nil {
		t.Fatalf("Publish again: %v", err)
	}
	if again, _ := s.cache.GetSnapshot(snapshotKey); again != first {
		t.Error("publishing the same render replaced the snapshot")
	}

	if err := s.Publish(ctx, []byte("{"), cdsDoc, nil); err == nil || !strings.Contains(err.Error(), "decode gateway routes") {
		t.Errorf("Publish(bad rds) err = %v", err)
	}
	if err := s.Publish(ctx, rdsDoc, []byte("{"), nil); err == nil || !strings.Contains(err.Error(), "decode gateway clusters") {
		t.Errorf("Publish(bad cds) err = %v", err)
	}
}

func TestServe_ListenerError(t *testing.T) {
	lis := bufconn.Listen(1 << 16)
	_ = lis.Close()
	if err := newTestServer().Serve(context.Background(), lis); err == nil {
		t.Error("Serve on a closed listener returned nil")
	}
}

// fakeEnvoy is one ADS stream, as a gateway Envoy opens it.
type fakeEnvoy struct {
	t      *testing.T
	stream discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesClient
}

func (e *fakeEnvoy) send(req *discoveryv3.DiscoveryRequest) {
	e.t.Helper()
	if err := e.stream.Send(req); err != nil {
		e.t.Fatalf("send %s: %v", req.GetTypeUrl(), err)
	}
}

func (e *fakeEnvoy) recv(typeURL string) *discoveryv3.DiscoveryResponse {
	e.t.Helper()
	resp, err := e.stream.Recv()
	if err != nil {
		e.t.Fatalf("recv %s: %v", typeURL, err)
	}
	if resp.GetTypeUrl() != typeURL {
		e.t.Fatalf("received %s, want %s", resp.GetTypeUrl(), typeURL)
	}
	return resp
}

func (e *fakeEnvoy) ack(resp *discoveryv3.DiscoveryResponse) {
	e.t.Helper()
	e.send(&discoveryv3.DiscoveryRequest{TypeUrl: resp.GetTypeUrl(), VersionInfo: resp.GetVersionInfo(), ResponseNonce: resp.GetNonce()})
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func serveForTest(t *testing.T, ctx context.Context, s *Server) (<-chan error, *grpc.ClientConn) {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, lis) }()

	conn, err := grpc.NewClient("passthrough:///gateway-xds",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(protoCodec{})))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return served, conn
}

func waitServed(t *testing.T, served <-chan error) {
	t.Helper()
	select {
	case err := <-served:
		if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Errorf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop after its context was cancelled")
	}
}

func TestServe_EnvoyACKsRouteTheWarehouse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newTestServer()
	served, conn := serveForTest(t, ctx, s)
	streamCtx, closeStream := context.WithCancel(ctx)
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(streamCtx)
	if err != nil {
		t.Fatalf("open ADS stream: %v", err)
	}
	envoy := &fakeEnvoy{t: t, stream: stream}

	envoy.send(&discoveryv3.DiscoveryRequest{
		Node:    &corev3.Node{Id: "gw-0", Cluster: "allodium-gateway"},
		TypeUrl: cds,
	})
	rdsDoc, cdsDoc := renderRoutes(t, whA)
	if err := s.Publish(ctx, rdsDoc, cdsDoc, []string{whA}); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	clusters := envoy.recv(cds)
	if len(clusters.GetResources()) != 3 {
		t.Errorf("CDS resources = %d, want the warehouse, the catalog and unrouted", len(clusters.GetResources()))
	}
	envoy.ack(clusters)
	envoy.send(&discoveryv3.DiscoveryRequest{TypeUrl: rds, ResourceNames: []string{"warehouses"}})
	if s.Routed([]string{"gw-0"}, whA) {
		t.Error("routed before the RDS ACK")
	}
	routes := envoy.recv(rds)
	var rc routev3.RouteConfiguration
	if err := routes.GetResources()[0].UnmarshalTo(&rc); err != nil || rc.GetName() != "warehouses" {
		t.Errorf("RDS resource = %q, %v, want the warehouses route configuration", rc.GetName(), err)
	}
	envoy.ack(routes)

	eventually(t, "gw-0 routes the warehouse", func() bool { return s.Routed([]string{"gw-0"}, whA) })
	if s.Routed([]string{"gw-0", "gw-1"}, whA) {
		t.Error("routed for gw-0 and gw-1, but gw-1 never connected")
	}

	closeStream()
	eventually(t, "the closed stream forgets gw-0", func() bool { return !s.Routed([]string{"gw-0"}, whA) })

	cancel()
	waitServed(t, served)
}

func TestServe_StopsWithAStreamOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newTestServer()
	served, conn := serveForTest(t, ctx, s)
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(context.Background())
	if err != nil {
		t.Fatalf("open ADS stream: %v", err)
	}
	envoy := &fakeEnvoy{t: t, stream: stream}
	envoy.send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "gw-0"}, TypeUrl: cds, VersionInfo: "c1"})
	eventually(t, "the stream is open", func() bool {
		s.tracker.mu.Lock()
		defer s.tracker.mu.Unlock()
		return len(s.tracker.streams) == 1
	})

	cancel()
	waitServed(t, served)
}

func TestServe_OnRoutingChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newTestServer()
	changes := make(chan struct{}, 8)
	s.OnRoutingChange(func() { changes <- struct{}{} })
	served, conn := serveForTest(t, ctx, s)
	streamCtx, closeStream := context.WithCancel(ctx)
	stream, err := discoveryv3.NewAggregatedDiscoveryServiceClient(conn).StreamAggregatedResources(streamCtx)
	if err != nil {
		t.Fatalf("open ADS stream: %v", err)
	}
	envoy := &fakeEnvoy{t: t, stream: stream}
	expect := func(what string) {
		t.Helper()
		select {
		case <-changes:
		case <-time.After(5 * time.Second):
			t.Fatalf("no routing change after %s", what)
		}
	}

	envoy.send(&discoveryv3.DiscoveryRequest{Node: &corev3.Node{Id: "gw-0"}, TypeUrl: cds, VersionInfo: "c1"})
	expect("an ACK")
	closeStream()
	expect("the stream closed")
	if len(changes) != 0 {
		t.Errorf("%d extra routing changes", len(changes))
	}

	cancel()
	waitServed(t, served)
}

func TestProtoCodec_RejectsNonProtoValues(t *testing.T) {
	c := protoCodec{}
	if _, err := c.Marshal("not a message"); err == nil {
		t.Error("Marshal of a non-proto value: want an error")
	}
	if err := c.Unmarshal(nil, new(string)); err == nil {
		t.Error("Unmarshal into a non-proto value: want an error")
	}
	if got := c.Name(); got != "proto" {
		t.Errorf("Name() = %q, want proto", got)
	}
}
