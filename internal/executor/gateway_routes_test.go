package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	gwNamespace    = "compute"
	gwDomain       = "dp.example.com"
	gwOrigin       = "https://acme.app.example.com"
	gwSelector     = "app.kubernetes.io/name=allodium-gateway,app.kubernetes.io/component=gateway"
	gwServicesPath = "/api/v1/namespaces/compute/services?labelSelector=app=trino-warehouse,managed-by=platform-agent"
	gwPodsPath     = "/api/v1/namespaces/compute/pods?labelSelector=app.kubernetes.io%2Fname%3Dallodium-gateway%2Capp.kubernetes.io%2Fcomponent%3Dgateway"
	gwWarehouseA   = "0a1b2c3d-0000-4000-8000-000000000001"
	gwWarehouseB   = "7f8e9d0c-0000-4000-8000-000000000002"
)

type gatewayPublish struct {
	rds, cds     string
	warehouseIDs []string
}

// fakeGateway records what the executor publishes and answers Routed with
// routed, recording the node IDs it was asked about.
type fakeGateway struct {
	publishes  []gatewayPublish
	publishErr error
	routed     bool
	askedNodes []string
	askedWH    string
}

func (g *fakeGateway) Publish(_ context.Context, rds, cds []byte, warehouseIDs []string) error {
	g.publishes = append(g.publishes, gatewayPublish{rds: string(rds), cds: string(cds), warehouseIDs: warehouseIDs})
	return g.publishErr
}

func (g *fakeGateway) Routed(nodeIDs []string, warehouseID string) bool {
	g.askedNodes, g.askedWH = nodeIDs, warehouseID
	return g.routed
}

// servicesJSON is a Service list as the API server returns it, with one item
// per warehouse ID plus one without a warehouse-id label.
func servicesJSON(ids ...string) []byte {
	items := []map[string]any{{"metadata": map[string]any{"name": "stray", "labels": map[string]string{"app": appLabel}}}}
	for _, id := range ids {
		items = append(items, map[string]any{"metadata": map[string]any{
			"name":   whShortName(id),
			"labels": whLabels(id),
		}})
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return b
}

// rendered is what the gateway should be sent for ids and services.
func rendered(t *testing.T, services domain.GatewayServices, ids ...string) gatewayPublish {
	t.Helper()
	ups := make([]domain.WarehouseUpstream, 0, len(ids))
	for _, id := range ids {
		ups = append(ups, domain.WarehouseUpstream{ID: id, Host: whShortName(id) + "." + gwNamespace + ".svc.cluster.local", Port: trinoPort})
	}
	out, err := domain.RenderGatewayRoutes(domain.GatewayDomains{Dataplane: gwDomain, Tools: gwDomain}, gwOrigin, ups, services, nil)
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	return gatewayPublish{rds: string(out.RDS), cds: string(out.CDS), warehouseIDs: ids}
}

func newGatewayExecutor(f *fakeK8s, g *fakeGateway) *Executor {
	e := newWithClient(Config{
		Namespace:              gwNamespace,
		GatewayDomain:          gwDomain,
		GatewayWorkspaceOrigin: gwOrigin,
		GatewayPodSelector:     gwSelector,
	}, f)
	e.gateway = g
	return e
}

func TestSyncWarehouseRoutes_OffWhenNoDomain(t *testing.T) {
	f := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}}
	g := &fakeGateway{}
	e := newWithClient(Config{Namespace: gwNamespace}, f)
	e.gateway = g

	if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
		t.Fatalf("SyncWarehouseRoutes: %v", err)
	}
	if len(f.gets)+len(f.posts)+len(f.patches)+len(f.deletes)+len(g.publishes) != 0 {
		t.Errorf("expected nothing with the gateway off, got gets=%v posts=%v patches=%v deletes=%v publishes=%d",
			f.gets, f.posts, f.patches, f.deletes, len(g.publishes))
	}
}

func TestSyncWarehouseRoutes_Publishes(t *testing.T) {
	cases := []struct {
		name     string
		services []string
		want     []string
	}{
		{name: "warehouses are sorted by ID", services: []string{gwWarehouseB, gwWarehouseA}, want: []string{gwWarehouseA, gwWarehouseB}},
		{name: "an invalid ID is skipped and the others routed", services: []string{gwWarehouseA, "Not_A_Label"}, want: []string{gwWarehouseA}},
		{name: "no warehouses still publishes the route configuration", services: nil, want: []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{getByPath: map[string]fakeGetResp{
				gwServicesPath: {body: servicesJSON(tc.services...), status: http.StatusOK},
			}}
			g := &fakeGateway{}
			e := newGatewayExecutor(f, g)

			if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
				t.Fatalf("SyncWarehouseRoutes: %v", err)
			}
			if len(f.posts)+len(f.patches)+len(f.deletes) != 0 {
				t.Errorf("expected no k8s writes, got posts=%v patches=%v deletes=%v", f.posts, f.patches, f.deletes)
			}
			if len(g.publishes) != 1 {
				t.Fatalf("publishes = %d, want 1", len(g.publishes))
			}
			got, want := g.publishes[0], rendered(t, domain.GatewayServices{}, tc.want...)
			if got.rds != want.rds || got.cds != want.cds {
				t.Errorf("published routes do not match the render for %v:\n%s\n%s", tc.want, got.rds, got.cds)
			}
			if !slices.Equal(slices.Sorted(slices.Values(got.warehouseIDs)), want.warehouseIDs) {
				t.Errorf("published warehouse IDs = %v, want %v", got.warehouseIDs, want.warehouseIDs)
			}
		})
	}
}

func TestSyncWarehouseRoutes_PointsAtTheCoordinatorService(t *testing.T) {
	f := &fakeK8s{getByPath: map[string]fakeGetResp{
		gwServicesPath: {body: servicesJSON(gwWarehouseA), status: http.StatusOK},
	}}
	g := &fakeGateway{}
	if err := newGatewayExecutor(f, g).SyncWarehouseRoutes(context.Background()); err != nil {
		t.Fatalf("SyncWarehouseRoutes: %v", err)
	}
	if !strings.Contains(g.publishes[0].cds, "trino-0a1b2c3d.compute.svc.cluster.local") {
		t.Errorf("cds does not point at the coordinator Service:\n%s", g.publishes[0].cds)
	}
}

func TestSyncWarehouseRoutes_Errors(t *testing.T) {
	errBoom := errors.New("connection refused")
	okServices := fakeGetResp{body: servicesJSON(gwWarehouseA), status: http.StatusOK}
	cases := []struct {
		name       string
		domain     string
		origin     string
		gets       map[string]fakeGetResp
		publishErr error
		noGateway  bool
		wantInErr  string
	}{
		{name: "no xDS server", noGateway: true, wantInErr: "no xDS server"},
		{name: "list error", gets: map[string]fakeGetResp{gwServicesPath: {err: errBoom}}, wantInErr: "connection refused"},
		{name: "list non-200", gets: map[string]fakeGetResp{gwServicesPath: {status: http.StatusForbidden}}, wantInErr: "HTTP 403"},
		{name: "list undecodable", gets: map[string]fakeGetResp{gwServicesPath: {body: []byte("{"), status: http.StatusOK}}, wantInErr: "decode warehouse services"},
		{name: "invalid domain", domain: "*.example.com", gets: map[string]fakeGetResp{gwServicesPath: okServices}, wantInErr: "render gateway routes"},
		{name: "invalid origin", origin: "http://evil.localhost.io", gets: map[string]fakeGetResp{gwServicesPath: okServices}, wantInErr: "workspace origin"},
		{name: "publish error", gets: map[string]fakeGetResp{gwServicesPath: okServices}, publishErr: errBoom, wantInErr: "publish gateway routes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{getByPath: tc.gets}
			g := &fakeGateway{publishErr: tc.publishErr}
			e := newWithClient(Config{
				Namespace:              gwNamespace,
				GatewayDomain:          orDef(tc.domain, gwDomain),
				GatewayWorkspaceOrigin: orDef(tc.origin, gwOrigin),
			}, f)
			if !tc.noGateway {
				e.gateway = g
			}

			err := e.SyncWarehouseRoutes(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("SyncWarehouseRoutes err = %v, want one containing %q", err, tc.wantInErr)
			}
			if tc.publishErr == nil && len(g.publishes) != 0 {
				t.Errorf("published %d renders on an error, want none", len(g.publishes))
			}
		})
	}
}

func TestSyncWarehouseRoutes_CatalogRoute(t *testing.T) {
	cases := []struct {
		name        string
		restURL     string
		wantCatalog *domain.CatalogUpstream
	}{
		{
			name:        "a Polaris URL adds the catalog route",
			restURL:     "http://polaris:8181/api/catalog",
			wantCatalog: &domain.CatalogUpstream{Host: "polaris.compute.svc.cluster.local", Port: 8181},
		},
		// Without a usable URL the warehouses are still routed: the catalog
		// route is dropped, not the sync.
		{name: "no URL routes the warehouses only", restURL: ""},
		{name: "an unusable URL routes the warehouses only", restURL: "polaris:8181"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{getByPath: map[string]fakeGetResp{
				gwServicesPath: {body: servicesJSON(gwWarehouseA), status: http.StatusOK},
			}}
			g := &fakeGateway{}
			e := newGatewayExecutor(f, g)
			e.cfg.IcebergRestURL = tc.restURL

			if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
				t.Fatalf("SyncWarehouseRoutes: %v", err)
			}
			if len(g.publishes) != 1 {
				t.Fatalf("publishes = %d, want 1", len(g.publishes))
			}
			got, want := g.publishes[0], rendered(t, domain.GatewayServices{Catalog: tc.wantCatalog}, gwWarehouseA)
			if got.rds != want.rds || got.cds != want.cds {
				t.Errorf("published routes do not match the render:\n%s", got.rds)
			}
			if has := strings.Contains(got.rds, `"catalog.`+gwDomain+`"`); has != (tc.wantCatalog != nil) {
				t.Errorf("rds carries the catalog virtual host = %v, want %v", has, tc.wantCatalog != nil)
			}
		})
	}
}

func TestSyncWarehouseRoutes_QueryLogRoute(t *testing.T) {
	catalog := &domain.CatalogUpstream{Host: "polaris.compute.svc.cluster.local", Port: 8181}
	cases := []struct {
		name         string
		queryLogURL  string
		wantQueryLog *domain.QueryLogUpstream
	}{
		{
			name:         "a reader URL adds the query-log route",
			queryLogURL:  "http://query-log-reader:8080",
			wantQueryLog: &domain.QueryLogUpstream{Host: "query-log-reader.compute.svc.cluster.local", Port: 8080},
		},
		{
			name:         "the path of the URL is ignored",
			queryLogURL:  "https://query-log-reader.dataplane.svc.cluster.local/api",
			wantQueryLog: &domain.QueryLogUpstream{Host: "query-log-reader.dataplane.svc.cluster.local", Port: 443},
		},
		// No URL is the query log turned off. An unusable one drops only the
		// query-log route: the warehouses and the catalog are still routed.
		{name: "no URL leaves the query-log route out", queryLogURL: ""},
		{name: "an invalid port drops only the query-log route", queryLogURL: "http://query-log-reader:99999"},
		{name: "an invalid host drops only the query-log route", queryLogURL: "http://[::1]:8080"},
		{name: "a scheme with no default port drops only the query-log route", queryLogURL: "grpc://query-log-reader"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{getByPath: map[string]fakeGetResp{
				gwServicesPath: {body: servicesJSON(gwWarehouseA), status: http.StatusOK},
			}}
			g := &fakeGateway{}
			e := newGatewayExecutor(f, g)
			e.cfg.IcebergRestURL = "http://polaris:8181/api/catalog"
			e.cfg.GatewayQueryLogURL = tc.queryLogURL

			if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
				t.Fatalf("SyncWarehouseRoutes: %v", err)
			}
			if len(g.publishes) != 1 {
				t.Fatalf("publishes = %d, want 1", len(g.publishes))
			}
			got := g.publishes[0]
			want := rendered(t, domain.GatewayServices{Catalog: catalog, QueryLog: tc.wantQueryLog}, gwWarehouseA)
			if got.rds != want.rds || got.cds != want.cds {
				t.Errorf("published routes do not match the render:\n%s\n%s", got.rds, got.cds)
			}
			if has := strings.Contains(got.rds, `"query-log.`+gwDomain+`"`); has != (tc.wantQueryLog != nil) {
				t.Errorf("rds carries the query-log virtual host = %v, want %v", has, tc.wantQueryLog != nil)
			}
			if !strings.Contains(got.rds, `"catalog.`+gwDomain+`"`) {
				t.Error("rds lost the catalog virtual host")
			}
		})
	}
}

// gatewayPodsJSON is a pod list; each pod is named, Ready or not, and
// terminating or not.
func gatewayPodsJSON(pods ...testPod) []byte {
	items := make([]map[string]any, 0, len(pods))
	for _, p := range pods {
		meta := map[string]any{"name": p.name}
		if p.terminating {
			meta["deletionTimestamp"] = "2026-11-16T10:00:00Z"
		}
		status := map[string]any{"conditions": []map[string]string{
			{"type": "PodScheduled", "status": "True"},
			{"type": "Ready", "status": p.ready},
		}}
		items = append(items, map[string]any{"metadata": meta, "status": status})
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return b
}

type testPod struct {
	name        string
	ready       string
	terminating bool
}

func TestWarehouseRouted(t *testing.T) {
	errBoom := errors.New("connection refused")
	cases := []struct {
		name      string
		pods      fakeGetResp
		routed    bool
		want      bool
		wantNodes []string
		wantInErr string
	}{
		{
			name: "only Ready, live pods are asked about",
			pods: fakeGetResp{status: http.StatusOK, body: gatewayPodsJSON(
				testPod{name: "gw-0", ready: "True"},
				testPod{name: "gw-1", ready: "False"},
				testPod{name: "gw-2", ready: "True", terminating: true},
				testPod{name: "gw-3", ready: "True"},
			)},
			routed: true, want: true, wantNodes: []string{"gw-0", "gw-3"},
		},
		{
			name:   "the tracker's answer is passed through",
			pods:   fakeGetResp{status: http.StatusOK, body: gatewayPodsJSON(testPod{name: "gw-0", ready: "True"})},
			routed: false, want: false, wantNodes: []string{"gw-0"},
		},
		{
			name: "no Ready pods asks with an empty list",
			pods: fakeGetResp{status: http.StatusOK, body: gatewayPodsJSON(testPod{name: "gw-0", ready: "Unknown"})},
			want: false, wantNodes: []string{},
		},
		{name: "list error", pods: fakeGetResp{err: errBoom}, wantInErr: "connection refused"},
		{name: "list non-200", pods: fakeGetResp{status: http.StatusForbidden}, wantInErr: "HTTP 403"},
		{name: "list undecodable", pods: fakeGetResp{status: http.StatusOK, body: []byte("{")}, wantInErr: "decode gateway pods"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{getByPath: map[string]fakeGetResp{gwPodsPath: tc.pods}, getDefault: fakeGetResp{status: http.StatusNotFound}}
			g := &fakeGateway{routed: tc.routed}

			got, err := newGatewayExecutor(f, g).WarehouseRouted(context.Background(), gwWarehouseA)
			if tc.wantInErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantInErr) {
					t.Fatalf("WarehouseRouted err = %v, want one containing %q", err, tc.wantInErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("WarehouseRouted: %v", err)
			}
			if got != tc.want {
				t.Errorf("WarehouseRouted = %v, want %v", got, tc.want)
			}
			if !reflect.DeepEqual(g.askedNodes, tc.wantNodes) || g.askedWH != gwWarehouseA {
				t.Errorf("asked about %v for %s, want %v for %s", g.askedNodes, g.askedWH, tc.wantNodes, gwWarehouseA)
			}
		})
	}
}

func TestWarehouseRouted_GatewayOffOrUnwired(t *testing.T) {
	f := &fakeK8s{}
	off := newWithClient(Config{Namespace: gwNamespace}, f)
	if got, err := off.WarehouseRouted(context.Background(), gwWarehouseA); !got || err != nil {
		t.Errorf("WarehouseRouted with the gateway off = %v, %v; want true, nil", got, err)
	}
	if len(f.gets) != 0 {
		t.Errorf("gets = %v, want none with the gateway off", f.gets)
	}

	unwired := newWithClient(Config{Namespace: gwNamespace, GatewayDomain: gwDomain}, f)
	if got, err := unwired.WarehouseRouted(context.Background(), gwWarehouseA); got || !errors.Is(err, errNoGatewayXDS) {
		t.Errorf("WarehouseRouted with no xDS server = %v, %v; want false, %v", got, err, errNoGatewayXDS)
	}
}

func TestParseServiceUpstream(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    *domain.ServiceUpstream
		wantErr string
	}{
		{
			name: "short Service name is qualified into the namespace",
			raw:  "http://polaris:8181/api/catalog",
			want: &domain.ServiceUpstream{Host: "polaris.compute.svc.cluster.local", Port: 8181},
		},
		{
			name: "an FQDN is kept as it is",
			raw:  "http://polaris.dataplane.svc.cluster.local:8181/api/catalog",
			want: &domain.ServiceUpstream{Host: "polaris.dataplane.svc.cluster.local", Port: 8181},
		},
		{
			name: "upper case is folded to the lowercase name DNS matches",
			raw:  "http://Polaris.Dataplane.svc.cluster.local:8181",
			want: &domain.ServiceUpstream{Host: "polaris.dataplane.svc.cluster.local", Port: 8181},
		},
		{
			name: "http without a port defaults to 80",
			raw:  "http://polaris/api/catalog",
			want: &domain.ServiceUpstream{Host: "polaris.compute.svc.cluster.local", Port: 80},
		},
		{
			name: "https without a port defaults to 443",
			raw:  "https://catalog.acme.internal/api/catalog",
			want: &domain.ServiceUpstream{Host: "catalog.acme.internal", Port: 443},
		},
		{
			name: "an IPv4 address is not qualified",
			raw:  "http://10.0.0.7:8181",
			want: &domain.ServiceUpstream{Host: "10.0.0.7", Port: 8181},
		},
		{
			name: "the query-log reader's Service URL",
			raw:  "http://query-log-reader:8080",
			want: &domain.ServiceUpstream{Host: "query-log-reader.compute.svc.cluster.local", Port: 8080},
		},
		{name: "empty", raw: "", wantErr: "not set"},
		{name: "unparseable", raw: "http://polaris:port/api", wantErr: "parse"},
		{name: "control character", raw: "http://polaris\x7f:8181", wantErr: "parse"},
		{name: "no scheme", raw: "polaris:8181", wantErr: "no default port"},
		{name: "unknown scheme without port", raw: "grpc://polaris", wantErr: "no default port"},
		{name: "no host", raw: "http:///api/catalog", wantErr: "no usable host"},
		{name: "port out of range", raw: "http://polaris:99999", wantErr: "no usable host"},
		{name: "port too large to parse", raw: "http://polaris:99999999999999999999", wantErr: "out of range"},
		{name: "IPv6 literal", raw: "http://[::1]:8181", wantErr: "no usable host"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseServiceUpstream(tc.raw, gwNamespace)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("parseServiceUpstream(%q) = %+v, %v; want an error containing %q", tc.raw, got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseServiceUpstream(%q): %v", tc.raw, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parseServiceUpstream(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}
}

// With the gateway on, a missing workspace origin is a config error: nothing
// is published, so whatever routes Envoy already serves stay as they are.
func TestSyncWarehouseRoutes_EmptyOriginWithDomainIsAnError(t *testing.T) {
	f := &fakeK8s{getByPath: map[string]fakeGetResp{
		gwServicesPath: {body: servicesJSON(gwWarehouseA), status: http.StatusOK},
	}}
	g := &fakeGateway{}
	e := newWithClient(Config{Namespace: gwNamespace, GatewayDomain: gwDomain}, f)
	e.gateway = g

	err := e.SyncWarehouseRoutes(context.Background())
	if err == nil || !strings.Contains(err.Error(), "workspace origin") {
		t.Fatalf("SyncWarehouseRoutes err = %v, want a workspace origin error", err)
	}
	if len(g.publishes) != 0 {
		t.Errorf("published %d renders, want none", len(g.publishes))
	}
}

const (
	gwToolServicesPath = "/api/v1/namespaces/compute/services?labelSelector=app=tool-session,managed-by=platform-agent"
	gwToolA            = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	gwToolB            = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	gwToolsDomain      = "dp-tools.example.net"
)

// toolServicesJSON is a tool session Service list: one Service per session,
// owned by owner-<first letter>, plus one without a session label.
func toolServicesJSON(ids ...string) []byte {
	items := []map[string]any{{"metadata": map[string]any{"name": "stray", "labels": map[string]string{"app": "tool-session"}}}}
	for _, id := range ids {
		items = append(items, map[string]any{
			"metadata": map[string]any{
				"name":        "t-" + id,
				"labels":      map[string]string{"app": "tool-session", "managed-by": "platform-agent", "tool-session-id": id},
				"annotations": map[string]string{"allodium.dev/tool-owner-sub": "owner-" + id[:1]},
			},
			"spec": map[string]any{"ports": []map[string]any{{"name": "http", "port": 2718, "targetPort": "http"}}},
		})
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return b
}

func TestSyncWarehouseRoutes_RoutesToolSessions(t *testing.T) {
	for _, tc := range []struct {
		name, toolsDomain, wantToolsDomain string
	}{
		{name: "on the gateway domain when no tools domain is set", toolsDomain: "", wantToolsDomain: gwDomain},
		{name: "on the tools domain when one is set", toolsDomain: gwToolsDomain, wantToolsDomain: gwToolsDomain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{getByPath: map[string]fakeGetResp{
				gwServicesPath:     {body: servicesJSON(gwWarehouseA), status: http.StatusOK},
				gwToolServicesPath: {body: toolServicesJSON(gwToolB, gwToolA), status: http.StatusOK},
			}}
			g := &fakeGateway{}
			e := newGatewayExecutor(f, g)
			e.cfg.ToolsDomain = tc.toolsDomain
			if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
				t.Fatalf("SyncWarehouseRoutes: %v", err)
			}
			if len(g.publishes) != 1 {
				t.Fatalf("publishes = %d, want 1", len(g.publishes))
			}

			tools := []domain.ToolUpstream{
				{SessionID: gwToolB, OwnerSub: "owner-b", Host: "t-" + gwToolB + ".compute.svc.cluster.local", Port: 2718},
				{SessionID: gwToolA, OwnerSub: "owner-a", Host: "t-" + gwToolA + ".compute.svc.cluster.local", Port: 2718},
			}
			ups := []domain.WarehouseUpstream{{ID: gwWarehouseA, Host: whShortName(gwWarehouseA) + ".compute.svc.cluster.local", Port: trinoPort}}
			want, err := domain.RenderGatewayRoutes(domain.GatewayDomains{Dataplane: gwDomain, Tools: tc.wantToolsDomain}, gwOrigin, ups, domain.GatewayServices{}, tools)
			if err != nil {
				t.Fatalf("RenderGatewayRoutes: %v", err)
			}
			got := g.publishes[0]
			if got.rds != string(want.RDS) || got.cds != string(want.CDS) {
				t.Errorf("published routes do not match the render with tools:\n%s\n%s", got.rds, got.cds)
			}
			for _, host := range []string{
				`"t-` + gwToolA + `.` + tc.wantToolsDomain + `"`,
				`"t-` + gwToolB + `.` + tc.wantToolsDomain + `"`,
				`"wh-` + gwWarehouseA + `.` + gwDomain + `"`,
			} {
				if !strings.Contains(got.rds, host) {
					t.Errorf("rds has no virtual host %s", host)
				}
			}
			if !reflect.DeepEqual(got.warehouseIDs, []string{gwWarehouseA}) {
				t.Errorf("warehouse IDs = %v, want only the warehouse", got.warehouseIDs)
			}
		})
	}
}

// Warehouse routes never share fate with tool routes: when the tool session
// Services cannot be listed, the warehouses are still routed.
func TestSyncWarehouseRoutes_ToolListFailureKeepsWarehouseRoutes(t *testing.T) {
	cases := []struct {
		name  string
		tools fakeGetResp
	}{
		{name: "list error", tools: fakeGetResp{err: errors.New("connection refused")}},
		{name: "list non-200", tools: fakeGetResp{status: http.StatusForbidden}},
		{name: "list undecodable", tools: fakeGetResp{body: []byte("{"), status: http.StatusOK}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{getByPath: map[string]fakeGetResp{
				gwServicesPath:     {body: servicesJSON(gwWarehouseA), status: http.StatusOK},
				gwToolServicesPath: tc.tools,
			}}
			g := &fakeGateway{}
			if err := newGatewayExecutor(f, g).SyncWarehouseRoutes(context.Background()); err != nil {
				t.Fatalf("SyncWarehouseRoutes: %v", err)
			}
			if len(g.publishes) != 1 {
				t.Fatalf("publishes = %d, want 1", len(g.publishes))
			}
			got, want := g.publishes[0], rendered(t, domain.GatewayServices{}, gwWarehouseA)
			if got.rds != want.rds || got.cds != want.cds {
				t.Errorf("published routes do not match the warehouse-only render:\n%s", got.rds)
			}
		})
	}
}

// A Service the renderer cannot route, with no owner or no port, is skipped
// and the rest are routed.
func TestToolUpstreams_PassesUnroutableServicesOn(t *testing.T) {
	body, _ := json.Marshal(map[string]any{"items": []map[string]any{
		{"metadata": map[string]any{"labels": map[string]string{"tool-session-id": gwToolA}}},
	}})
	f := &fakeK8s{getByPath: map[string]fakeGetResp{gwToolServicesPath: {body: body, status: http.StatusOK}}}
	got, err := newGatewayExecutor(f, &fakeGateway{}).toolUpstreams(context.Background())
	if err != nil {
		t.Fatalf("toolUpstreams: %v", err)
	}
	want := []domain.ToolUpstream{{SessionID: gwToolA, Host: "t-" + gwToolA + ".compute.svc.cluster.local"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("toolUpstreams = %+v, want %+v", got, want)
	}
}

// The port named identity is the identity container's, and the tool's port
// is the first other one, whichever order the Service lists them in.
func TestToolUpstreams_IdentityPort(t *testing.T) {
	type port = map[string]any
	cases := []struct {
		name         string
		ports        []port
		wantPort     int
		wantIdentity int
	}{
		{name: "no identity port", ports: []port{{"name": "http", "port": 2718}}, wantPort: 2718},
		{name: "identity after the tool", ports: []port{{"name": "http", "port": 2718}, {"name": "identity", "port": 8091}}, wantPort: 2718, wantIdentity: 8091},
		{name: "identity before the tool", ports: []port{{"name": "identity", "port": 8091}, {"name": "http", "port": 2718}}, wantPort: 2718, wantIdentity: 8091},
		{name: "an unnamed tool port", ports: []port{{"port": 2718}, {"name": "identity", "port": 8091}}, wantPort: 2718, wantIdentity: 8091},
		{name: "a port named otherwise is not the identity's", ports: []port{{"name": "http", "port": 2718}, {"name": "Identity", "port": 8091}}, wantPort: 2718},
		{name: "only an identity port", ports: []port{{"name": "identity", "port": 8091}}, wantIdentity: 8091},
		{name: "no ports", ports: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{"items": []map[string]any{{
				"metadata": map[string]any{
					"labels":      map[string]string{"tool-session-id": gwToolA},
					"annotations": map[string]string{"allodium.dev/tool-owner-sub": "owner-a"},
				},
				"spec": map[string]any{"ports": tc.ports},
			}}})
			f := &fakeK8s{getByPath: map[string]fakeGetResp{gwToolServicesPath: {body: body, status: http.StatusOK}}}
			got, err := newGatewayExecutor(f, &fakeGateway{}).toolUpstreams(context.Background())
			if err != nil {
				t.Fatalf("toolUpstreams: %v", err)
			}
			want := []domain.ToolUpstream{{
				SessionID:    gwToolA,
				OwnerSub:     "owner-a",
				Host:         "t-" + gwToolA + ".compute.svc.cluster.local",
				Port:         tc.wantPort,
				IdentityPort: tc.wantIdentity,
			}}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("toolUpstreams = %+v, want %+v", got, want)
			}
		})
	}
}
