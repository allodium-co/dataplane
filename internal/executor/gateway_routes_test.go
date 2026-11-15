package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	gwNamespace     = "compute"
	gwDomain        = "dp.example.com"
	gwOrigin        = "https://acme.app.example.com"
	gwServicesPath  = "/api/v1/namespaces/compute/services?labelSelector=app=trino-warehouse,managed-by=platform-agent"
	gwConfigMapPath = "/api/v1/namespaces/compute/configmaps/gateway-routes"
	gwCollection    = "/api/v1/namespaces/compute/configmaps"
	gwWarehouseA    = "0a1b2c3d-0000-4000-8000-000000000001"
	gwWarehouseB    = "7f8e9d0c-0000-4000-8000-000000000002"
)

// patchRecordingK8s extends fakeK8s with the patch bodies and a scripted patch
// error, which the shared fake does not keep.
type patchRecordingK8s struct {
	*fakeK8s
	patchBodies [][]byte
	patchErr    error
}

func (p *patchRecordingK8s) Patch(ctx context.Context, path string, body []byte) error {
	_ = p.fakeK8s.Patch(ctx, path, body)
	p.patchBodies = append(p.patchBodies, body)
	return p.patchErr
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

// renderedData is what the ConfigMap should hold for ids, with no catalog.
func renderedData(t *testing.T, ids ...string) map[string]string {
	t.Helper()
	return renderedDataWithCatalog(t, nil, ids...)
}

// renderedDataWithCatalog is what the ConfigMap should hold for ids and
// catalog.
func renderedDataWithCatalog(t *testing.T, catalog *domain.CatalogUpstream, ids ...string) map[string]string {
	t.Helper()
	ups := make([]domain.WarehouseUpstream, 0, len(ids))
	for _, id := range ids {
		ups = append(ups, domain.WarehouseUpstream{ID: id, Host: whShortName(id) + "." + gwNamespace + ".svc.cluster.local", Port: trinoPort})
	}
	rds, cds, _, err := domain.RenderGatewayRoutes(gwDomain, gwOrigin, ups, catalog)
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	return map[string]string{"rds.yaml": string(rds), "cds.yaml": string(cds)}
}

func configMapJSON(data map[string]string) []byte {
	b, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{"name": gatewayRoutesConfigMap, "namespace": gwNamespace},
		"data":     data,
	})
	return b
}

func newGatewayExecutor(f *fakeK8s) (*Executor, *patchRecordingK8s) {
	k := &patchRecordingK8s{fakeK8s: f}
	return newWithClient(Config{Namespace: gwNamespace, GatewayDomain: gwDomain, GatewayWorkspaceOrigin: gwOrigin}, k), k
}

func TestSyncWarehouseRoutes_OffWhenNoDomain(t *testing.T) {
	f := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}}
	e := newWithClient(Config{Namespace: gwNamespace}, f)

	if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
		t.Fatalf("SyncWarehouseRoutes: %v", err)
	}
	if len(f.gets)+len(f.posts)+len(f.patches)+len(f.deletes) != 0 {
		t.Errorf("expected no k8s calls with the gateway off, got gets=%v posts=%v patches=%v deletes=%v",
			f.gets, f.posts, f.patches, f.deletes)
	}
}

func TestSyncWarehouseRoutes_CreatesConfigMapOn404(t *testing.T) {
	f := &fakeK8s{
		getByPath: map[string]fakeGetResp{
			gwServicesPath:  {body: servicesJSON(gwWarehouseB, gwWarehouseA), status: http.StatusOK},
			gwConfigMapPath: {status: http.StatusNotFound},
		},
		postDefault: http.StatusCreated,
	}
	e, k := newGatewayExecutor(f)

	if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
		t.Fatalf("SyncWarehouseRoutes: %v", err)
	}
	if len(f.posts) != 1 || f.posts[0] != gwCollection {
		t.Fatalf("posts = %v, want one POST to %s", f.posts, gwCollection)
	}
	if len(k.patchBodies) != 0 || len(f.deletes) != 0 {
		t.Errorf("expected no patch or delete on create, got patches=%d deletes=%v", len(k.patchBodies), f.deletes)
	}

	var cm struct {
		Kind     string `json:"kind"`
		Metadata struct {
			Name      string            `json:"name"`
			Namespace string            `json:"namespace"`
			Labels    map[string]string `json:"labels"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(f.postBodies[0], &cm); err != nil {
		t.Fatalf("POST body: %v", err)
	}
	if cm.Kind != "ConfigMap" || cm.Metadata.Name != "gateway-routes" || cm.Metadata.Namespace != gwNamespace {
		t.Errorf("created %s %s/%s, want ConfigMap %s/gateway-routes", cm.Kind, cm.Metadata.Namespace, cm.Metadata.Name, gwNamespace)
	}
	wantLabels := map[string]string{"managed-by": "platform-agent", "app.kubernetes.io/component": "gateway-routes"}
	if !reflect.DeepEqual(cm.Metadata.Labels, wantLabels) {
		t.Errorf("labels = %v, want %v", cm.Metadata.Labels, wantLabels)
	}
	if want := renderedData(t, gwWarehouseA, gwWarehouseB); !reflect.DeepEqual(cm.Data, want) {
		t.Errorf("data does not match the rendered routes for both warehouses:\n%v", cm.Data)
	}
	if !strings.Contains(cm.Data["cds.yaml"], "trino-0a1b2c3d.compute.svc.cluster.local") {
		t.Errorf("cds.yaml does not point at the coordinator Service:\n%s", cm.Data["cds.yaml"])
	}
}

func TestSyncWarehouseRoutes_PatchesWhenDataDiffers(t *testing.T) {
	f := &fakeK8s{getByPath: map[string]fakeGetResp{
		gwServicesPath:  {body: servicesJSON(gwWarehouseA, gwWarehouseB), status: http.StatusOK},
		gwConfigMapPath: {body: configMapJSON(renderedData(t, gwWarehouseA)), status: http.StatusOK},
	}}
	e, k := newGatewayExecutor(f)

	if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
		t.Fatalf("SyncWarehouseRoutes: %v", err)
	}
	if len(f.posts) != 0 || len(f.deletes) != 0 {
		t.Errorf("an existing ConfigMap must be patched in place, got posts=%v deletes=%v", f.posts, f.deletes)
	}
	if len(f.patches) != 1 || f.patches[0] != gwConfigMapPath {
		t.Fatalf("patches = %v, want one PATCH to %s", f.patches, gwConfigMapPath)
	}
	var patch struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(k.patchBodies[0], &patch); err != nil {
		t.Fatalf("PATCH body: %v", err)
	}
	if want := renderedData(t, gwWarehouseA, gwWarehouseB); !reflect.DeepEqual(patch.Data, want) {
		t.Errorf("patched data does not match the rendered routes for both warehouses:\n%v", patch.Data)
	}
	if patch.Metadata.Labels["app.kubernetes.io/component"] != "gateway-routes" {
		t.Errorf("patch labels = %v, want the gateway-routes component label", patch.Metadata.Labels)
	}
}

func TestSyncWarehouseRoutes_NoWriteWhenUnchanged(t *testing.T) {
	current := renderedData(t, gwWarehouseA, gwWarehouseB)
	// A key the agent does not own must not make the data look changed.
	current["notes"] = "added by an operator"
	f := &fakeK8s{getByPath: map[string]fakeGetResp{
		gwServicesPath:  {body: servicesJSON(gwWarehouseB, gwWarehouseA), status: http.StatusOK},
		gwConfigMapPath: {body: configMapJSON(current), status: http.StatusOK},
	}}
	e, _ := newGatewayExecutor(f)

	if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
		t.Fatalf("SyncWarehouseRoutes: %v", err)
	}
	if len(f.posts)+len(f.patches)+len(f.deletes) != 0 {
		t.Errorf("expected no writes for an unchanged set, got posts=%v patches=%v deletes=%v", f.posts, f.patches, f.deletes)
	}
}

func TestSyncWarehouseRoutes_InvalidIDSkippedOthersRouted(t *testing.T) {
	f := &fakeK8s{
		getByPath: map[string]fakeGetResp{
			gwServicesPath:  {body: servicesJSON(gwWarehouseA, "Not_A_Label"), status: http.StatusOK},
			gwConfigMapPath: {status: http.StatusNotFound},
		},
		postDefault: http.StatusCreated,
	}
	e, _ := newGatewayExecutor(f)

	if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
		t.Fatalf("SyncWarehouseRoutes: %v", err)
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(f.postBodies[0], &cm); err != nil {
		t.Fatalf("POST body: %v", err)
	}
	if want := renderedData(t, gwWarehouseA); !reflect.DeepEqual(cm.Data, want) {
		t.Errorf("data should route only the valid warehouse:\n%v", cm.Data)
	}
}

func TestSyncWarehouseRoutes_Errors(t *testing.T) {
	errBoom := errors.New("connection refused")
	okServices := fakeGetResp{body: servicesJSON(gwWarehouseA), status: http.StatusOK}
	stale := fakeGetResp{body: configMapJSON(map[string]string{"rds.yaml": "old"}), status: http.StatusOK}
	cases := []struct {
		name      string
		domain    string
		origin    string
		gets      map[string]fakeGetResp
		postSeq   []fakePostResp
		patchErr  error
		wantInErr string
	}{
		{name: "list error", gets: map[string]fakeGetResp{gwServicesPath: {err: errBoom}}, wantInErr: "connection refused"},
		{name: "list non-200", gets: map[string]fakeGetResp{gwServicesPath: {status: http.StatusForbidden}}, wantInErr: "HTTP 403"},
		{name: "list undecodable", gets: map[string]fakeGetResp{gwServicesPath: {body: []byte("{"), status: http.StatusOK}}, wantInErr: "decode warehouse services"},
		{name: "invalid domain", domain: "*.example.com", gets: map[string]fakeGetResp{gwServicesPath: okServices}, wantInErr: "render gateway routes"},
		{name: "invalid origin", origin: "http://evil.localhost.io", gets: map[string]fakeGetResp{gwServicesPath: okServices}, wantInErr: "workspace origin"},
		{name: "configmap get error", gets: map[string]fakeGetResp{gwServicesPath: okServices, gwConfigMapPath: {err: errBoom}}, wantInErr: "connection refused"},
		{name: "configmap get non-200", gets: map[string]fakeGetResp{gwServicesPath: okServices, gwConfigMapPath: {status: http.StatusInternalServerError}}, wantInErr: "HTTP 500"},
		{name: "configmap undecodable", gets: map[string]fakeGetResp{gwServicesPath: okServices, gwConfigMapPath: {body: []byte("nope"), status: http.StatusOK}}, wantInErr: "decode configmap"},
		{name: "create error", gets: map[string]fakeGetResp{gwServicesPath: okServices, gwConfigMapPath: {status: http.StatusNotFound}}, postSeq: []fakePostResp{{err: errBoom}}, wantInErr: "connection refused"},
		{name: "create rejected", gets: map[string]fakeGetResp{gwServicesPath: okServices, gwConfigMapPath: {status: http.StatusNotFound}}, postSeq: []fakePostResp{{status: http.StatusConflict}}, wantInErr: "HTTP 409"},
		{name: "patch error", gets: map[string]fakeGetResp{gwServicesPath: okServices, gwConfigMapPath: stale}, patchErr: errBoom, wantInErr: "patch configmap"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{getByPath: tc.gets, postSeq: tc.postSeq}
			k := &patchRecordingK8s{fakeK8s: f, patchErr: tc.patchErr}
			e := newWithClient(Config{
				Namespace:              gwNamespace,
				GatewayDomain:          orDef(tc.domain, gwDomain),
				GatewayWorkspaceOrigin: orDef(tc.origin, gwOrigin),
			}, k)

			err := e.SyncWarehouseRoutes(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("SyncWarehouseRoutes err = %v, want one containing %q", err, tc.wantInErr)
			}
			if len(f.deletes) != 0 {
				t.Errorf("the route ConfigMap must never be deleted, got deletes=%v", f.deletes)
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
			f := &fakeK8s{
				getByPath: map[string]fakeGetResp{
					gwServicesPath:  {body: servicesJSON(gwWarehouseA), status: http.StatusOK},
					gwConfigMapPath: {status: http.StatusNotFound},
				},
				postDefault: http.StatusCreated,
			}
			e := newWithClient(Config{
				Namespace:              gwNamespace,
				IcebergRestURL:         tc.restURL,
				GatewayDomain:          gwDomain,
				GatewayWorkspaceOrigin: gwOrigin,
			}, f)

			if err := e.SyncWarehouseRoutes(context.Background()); err != nil {
				t.Fatalf("SyncWarehouseRoutes: %v", err)
			}
			if len(f.postBodies) != 1 {
				t.Fatalf("posts = %v, want one ConfigMap create", f.posts)
			}
			var cm struct {
				Data map[string]string `json:"data"`
			}
			if err := json.Unmarshal(f.postBodies[0], &cm); err != nil {
				t.Fatalf("POST body: %v", err)
			}
			if want := renderedDataWithCatalog(t, tc.wantCatalog, gwWarehouseA); !reflect.DeepEqual(cm.Data, want) {
				t.Errorf("data does not match the rendered routes:\n%v", cm.Data)
			}
			if got := strings.Contains(cm.Data["rds.yaml"], `"catalog.`+gwDomain+`"`); got != (tc.wantCatalog != nil) {
				t.Errorf("rds.yaml carries the catalog virtual host = %v, want %v:\n%s", got, tc.wantCatalog != nil, cm.Data["rds.yaml"])
			}
		})
	}
}

func TestParseCatalogUpstream(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    *domain.CatalogUpstream
		wantErr string
	}{
		{
			name: "short Service name is qualified into the namespace",
			raw:  "http://polaris:8181/api/catalog",
			want: &domain.CatalogUpstream{Host: "polaris.compute.svc.cluster.local", Port: 8181},
		},
		{
			name: "an FQDN is kept as it is",
			raw:  "http://polaris.dataplane.svc.cluster.local:8181/api/catalog",
			want: &domain.CatalogUpstream{Host: "polaris.dataplane.svc.cluster.local", Port: 8181},
		},
		{
			name: "upper case is folded to the lowercase name DNS matches",
			raw:  "http://Polaris.Dataplane.svc.cluster.local:8181",
			want: &domain.CatalogUpstream{Host: "polaris.dataplane.svc.cluster.local", Port: 8181},
		},
		{
			name: "http without a port defaults to 80",
			raw:  "http://polaris/api/catalog",
			want: &domain.CatalogUpstream{Host: "polaris.compute.svc.cluster.local", Port: 80},
		},
		{
			name: "https without a port defaults to 443",
			raw:  "https://catalog.acme.internal/api/catalog",
			want: &domain.CatalogUpstream{Host: "catalog.acme.internal", Port: 443},
		},
		{
			name: "an IPv4 address is not qualified",
			raw:  "http://10.0.0.7:8181",
			want: &domain.CatalogUpstream{Host: "10.0.0.7", Port: 8181},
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
			got, err := parseCatalogUpstream(tc.raw, gwNamespace)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("parseCatalogUpstream(%q) = %+v, %v; want an error containing %q", tc.raw, got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCatalogUpstream(%q): %v", tc.raw, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parseCatalogUpstream(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}
}

// With the gateway on, a missing workspace origin is a config error: nothing
// is written, so whatever routes Envoy already serves stay as they are.
func TestSyncWarehouseRoutes_EmptyOriginWithDomainIsAnError(t *testing.T) {
	f := &fakeK8s{
		getByPath: map[string]fakeGetResp{
			gwServicesPath:  {body: servicesJSON(gwWarehouseA), status: http.StatusOK},
			gwConfigMapPath: {status: http.StatusNotFound},
		},
		postDefault: http.StatusCreated,
	}
	e := newWithClient(Config{Namespace: gwNamespace, GatewayDomain: gwDomain}, f)

	err := e.SyncWarehouseRoutes(context.Background())
	if err == nil || !strings.Contains(err.Error(), "workspace origin") {
		t.Fatalf("SyncWarehouseRoutes err = %v, want a workspace origin error", err)
	}
	if len(f.posts)+len(f.patches)+len(f.deletes) != 0 {
		t.Errorf("expected no writes, got posts=%v patches=%v deletes=%v", f.posts, f.patches, f.deletes)
	}
}
