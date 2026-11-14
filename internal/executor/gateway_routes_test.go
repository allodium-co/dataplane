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

// renderedData is what the ConfigMap should hold for ids.
func renderedData(t *testing.T, ids ...string) map[string]string {
	t.Helper()
	ups := make([]domain.WarehouseUpstream, 0, len(ids))
	for _, id := range ids {
		ups = append(ups, domain.WarehouseUpstream{ID: id, Host: whShortName(id) + "." + gwNamespace + ".svc.cluster.local", Port: trinoPort})
	}
	rds, cds, _, err := domain.RenderGatewayRoutes(gwDomain, gwOrigin, ups)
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
