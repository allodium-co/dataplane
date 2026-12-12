package domain

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	testGatewayDomain   = "dp.example.com"
	testGatewayTools    = "dp-tools.example.net"
	testWorkspaceOrigin = "https://acme.app.example.com"
	testWarehouseA      = "0a1b2c3d-0000-4000-8000-000000000001"
	testWarehouseB      = "7f8e9d0c-0000-4000-8000-000000000002"
	testWarehouseC      = "f0e1d2c3-0000-4000-8000-000000000003"
)

var testGatewayDomains = GatewayDomains{Dataplane: testGatewayDomain, Tools: testGatewayTools}

func upstream(id string) WarehouseUpstream {
	short := id
	if len(short) > 8 {
		short = short[:8]
	}
	return WarehouseUpstream{ID: id, Host: "trino-" + short + ".compute.svc.cluster.local", Port: 8080}
}

// decoded is the rendered pair unmarshalled back into generic JSON, so tests
// assert on the structure Envoy will parse rather than on formatting.
type decoded struct {
	rds map[string]any
	cds map[string]any
}

func render(t *testing.T, ups []WarehouseUpstream) (decoded, []string) {
	t.Helper()
	return renderWithCatalog(t, ups, nil)
}

func renderWithCatalog(t *testing.T, ups []WarehouseUpstream, catalog *CatalogUpstream) (decoded, []string) {
	t.Helper()
	out, err := RenderGatewayRoutes(testGatewayDomains, testWorkspaceOrigin, ups, GatewayServices{Catalog: catalog}, nil)
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	if out.SkippedTools != nil {
		t.Errorf("SkippedTools = %q with no tool sessions, want none", out.SkippedTools)
	}
	return decodeRender(t, out), out.SkippedWarehouses
}

func decodeRender(t *testing.T, out GatewayRoutes) decoded {
	t.Helper()
	var d decoded
	if err := json.Unmarshal(out.RDS, &d.rds); err != nil {
		t.Fatalf("rds is not JSON: %v\n%s", err, out.RDS)
	}
	if err := json.Unmarshal(out.CDS, &d.cds); err != nil {
		t.Fatalf("cds is not JSON: %v\n%s", err, out.CDS)
	}
	return d
}

// virtualHosts returns every virtual host but the default, after checking
// that the default is the last one and has its exact shape.
func (d decoded) virtualHosts(t *testing.T) []any {
	t.Helper()
	vhs := d.allVirtualHosts(t)
	if len(vhs) == 0 {
		t.Fatal("virtual_hosts is empty, want at least the default virtual host")
	}
	if last := vhs[len(vhs)-1]; !reflect.DeepEqual(last, wantDefaultVirtualHost()) {
		t.Fatalf("last virtual host =\n%#v\nwant the default\n%#v", last, wantDefaultVirtualHost())
	}
	return vhs[:len(vhs)-1]
}

func (d decoded) allVirtualHosts(t *testing.T) []any {
	t.Helper()
	resources := d.rds["resources"].([]any)
	if len(resources) != 1 {
		t.Fatalf("rds resources = %d, want exactly one RouteConfiguration", len(resources))
	}
	vhs, ok := resources[0].(map[string]any)["virtual_hosts"].([]any)
	if !ok {
		t.Fatalf("virtual_hosts is not a JSON array: %#v", resources[0])
	}
	return vhs
}

func wantDefaultVirtualHost() map[string]any {
	return map[string]any{
		"name":    "default",
		"domains": []any{"*"},
		"routes": []any{map[string]any{
			"match": map[string]any{"prefix": "/"},
			"route": map[string]any{"cluster": "unrouted", "timeout": "60s"},
		}},
		"typed_per_filter_config": map[string]any{"envoy.filters.http.cors": wantCORSPolicy()},
	}
}

// clusters returns every cluster but the unrouted one, after checking that
// it is the last one and has its exact shape.
func (d decoded) clusters(t *testing.T) []any {
	t.Helper()
	clusters, ok := d.cds["resources"].([]any)
	if !ok {
		t.Fatalf("cds resources is not a JSON array: %#v", d.cds["resources"])
	}
	if len(clusters) == 0 {
		t.Fatal("cds resources is empty, want at least the unrouted cluster")
	}
	if last := clusters[len(clusters)-1]; !reflect.DeepEqual(last, wantUnroutedCluster()) {
		t.Fatalf("last cluster =\n%#v\nwant the unrouted cluster\n%#v", last, wantUnroutedCluster())
	}
	return clusters[:len(clusters)-1]
}

func wantUnroutedCluster() map[string]any {
	return map[string]any{
		"@type":           "type.googleapis.com/envoy.config.cluster.v3.Cluster",
		"name":            "unrouted",
		"type":            "STATIC",
		"connect_timeout": "5s",
		"load_assignment": map[string]any{"cluster_name": "unrouted", "endpoints": []any{}},
	}
}

func names(items []any) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.(map[string]any)["name"].(string))
	}
	return out
}

// The golden files are a render of warehouses and the catalog with no tool
// sessions. A render without tool sessions must match them byte for byte:
// any change to these bytes changes every version_info and makes every
// gateway Envoy reload.
func TestRenderGatewayRoutes_WithoutToolsMatchesGolden(t *testing.T) {
	ups := []WarehouseUpstream{
		{ID: "w2", Host: "trino-w2-coordinator.tenant.svc.cluster.local", Port: 8080},
		{ID: "w1", Host: "trino-w1-coordinator.tenant.svc.cluster.local", Port: 8080},
		{ID: "Bad_ID", Host: "x.tenant.svc.cluster.local", Port: 8080},
		{ID: "w1", Host: "dup.tenant.svc.cluster.local", Port: 9090},
	}
	catalogs := map[string]*CatalogUpstream{
		"with_catalog": {Host: "polaris.tenant.svc.cluster.local", Port: 8181},
		"no_catalog":   nil,
	}
	tools := map[string][]ToolUpstream{"nil tools": nil, "empty tools": {}}
	for golden, catalog := range catalogs {
		for toolsName, ts := range tools {
			t.Run(golden+"/"+toolsName, func(t *testing.T) {
				out, err := RenderGatewayRoutes(GatewayDomains{Dataplane: "lakehouse.example.com", Tools: "lakehouse.example.com"}, "https://workspace.example.com", ups, GatewayServices{Catalog: catalog}, ts)
				if err != nil {
					t.Fatalf("RenderGatewayRoutes: %v", err)
				}
				for ext, got := range map[string][]byte{"rds": out.RDS, "cds": out.CDS} {
					want, err := os.ReadFile(filepath.Join("testdata", "gateway_routes_"+golden+"."+ext+".json"))
					if err != nil {
						t.Fatalf("read golden: %v", err)
					}
					if !bytes.Equal(got, want) {
						t.Errorf("%s differs from testdata:\n%s\nwant\n%s", ext, got, want)
					}
				}
				if out.SkippedTools != nil {
					t.Errorf("SkippedTools = %q, want none", out.SkippedTools)
				}
			})
		}
	}
}

// wantWarehouseRoutes is a warehouse host's routes: Trino's client protocol
// to the warehouse's cluster, and nothing else.
func wantWarehouseRoutes(cluster string) []any {
	forward := func(match map[string]any) any {
		return map[string]any{"match": match, "route": map[string]any{"cluster": cluster, "timeout": "60s"}}
	}
	return []any{
		map[string]any{"match": map[string]any{"safe_regex": map[string]any{"regex": ".*;.*"}}, "direct_response": map[string]any{"status": float64(404)}},
		forward(map[string]any{"path": "/v1/statement"}),
		forward(map[string]any{"prefix": "/v1/statement/"}),
		forward(map[string]any{"path": "/v1/info"}),
	}
}

// A warehouse host forwards what Trino's clients send, a statement and the
// nextUri paths that follow it, and the server info, and matches nothing
// else: Trino's query API and web UI would show a reader each query's plan,
// with the filter and mask SQL it ran under and the query-local mask's salt.
func TestRenderGatewayRoutes_WarehouseForwardsOnlyTheClientProtocol(t *testing.T) {
	d, _ := render(t, []WarehouseUpstream{upstream(testWarehouseA)})
	vh := d.virtualHosts(t)[0].(map[string]any)
	if vh["name"] != "wh-"+testWarehouseA {
		t.Fatalf("first virtual host = %v, want the warehouse's", vh["name"])
	}
	routes := vh["routes"].([]any)
	cases := []struct {
		method, path string
		forward      bool
	}{
		{"POST", "/v1/statement", true},
		{"OPTIONS", "/v1/statement", true},
		{"GET", "/v1/statement/queued/20261207_000000_00000_abcde/y1/1", true},
		{"GET", "/v1/statement/executing/20261207_000000_00000_abcde/y1/2", true},
		{"DELETE", "/v1/statement/executing/20261207_000000_00000_abcde/y1/2", true},
		{"GET", "/v1/info", true},
		{"GET", "/v1/query", false},
		{"GET", "/v1/query/20261207_000000_00000_abcde", false},
		{"GET", "/ui/", false},
		{"GET", "/ui/api/query/20261207_000000_00000_abcde", false},
		{"GET", "/v1/info/state", false},
		{"GET", "/v1/node", false},
		{"GET", "/v1/thread", false},
		{"GET", "/v1/statementx", false},
		{"GET", "/", false},
		{"GET", "/v1/statement/..;/query/20261207_000000_00000_abcde", false},
		{"GET", "/v1/statement;x/executing/20261207_000000_00000_abcde/y1/2", false},
	}
	for _, tc := range cases {
		r := routeFor(routes, tc.method, tc.path)
		if got := r != nil && r["route"] != nil; got != tc.forward {
			t.Errorf("%s %s forwarded = %v, want %v", tc.method, tc.path, got, tc.forward)
		}
	}
}

func TestRenderGatewayRoutes_OneWarehouseExactShape(t *testing.T) {
	d, skipped := render(t, []WarehouseUpstream{upstream(testWarehouseA)})
	if len(skipped) != 0 {
		t.Errorf("skipped = %v, want none", skipped)
	}

	wantRoute := map[string]any{
		"@type": "type.googleapis.com/envoy.config.route.v3.RouteConfiguration",
		"name":  "warehouses",
		"virtual_hosts": []any{map[string]any{
			"name":    "wh-" + testWarehouseA,
			"domains": []any{"wh-" + testWarehouseA + "." + testGatewayDomain},
			"routes":                  wantWarehouseRoutes("wh-" + testWarehouseA),
			"typed_per_filter_config": map[string]any{"envoy.filters.http.cors": wantCORSPolicy()},
		}, wantDefaultVirtualHost()},
	}
	if got := d.rds["resources"]; !reflect.DeepEqual(got, []any{wantRoute}) {
		t.Errorf("rds resources =\n%#v\nwant\n%#v", got, []any{wantRoute})
	}

	wantCluster := map[string]any{
		"@type":             "type.googleapis.com/envoy.config.cluster.v3.Cluster",
		"name":              "wh-" + testWarehouseA,
		"type":              "STRICT_DNS",
		"connect_timeout":   "5s",
		"dns_lookup_family": "V4_ONLY",
		"load_assignment": map[string]any{
			"cluster_name": "wh-" + testWarehouseA,
			"endpoints": []any{map[string]any{
				"lb_endpoints": []any{map[string]any{
					"endpoint": map[string]any{"address": map[string]any{"socket_address": map[string]any{
						"address":    "trino-0a1b2c3d.compute.svc.cluster.local",
						"port_value": float64(8080),
					}}},
				}},
			}},
		},
	}
	if got := d.cds["resources"]; !reflect.DeepEqual(got, []any{wantCluster, wantUnroutedCluster()}) {
		t.Errorf("cds resources =\n%#v\nwant\n%#v", got, []any{wantCluster, wantUnroutedCluster()})
	}

	for name, doc := range map[string]map[string]any{"rds": d.rds, "cds": d.cds} {
		if v, _ := doc["version_info"].(string); len(v) != 64 {
			t.Errorf("%s version_info = %q, want a sha256 hex digest", name, v)
		}
	}
}

func TestRenderGatewayRoutes_WarehouseSets(t *testing.T) {
	cases := []struct {
		name        string
		ups         []WarehouseUpstream
		wantNames   []string
		wantSkipped []string
	}{
		{
			name:      "zero warehouses render an empty but valid config",
			ups:       nil,
			wantNames: []string{},
		},
		{
			name:      "one warehouse",
			ups:       []WarehouseUpstream{upstream(testWarehouseA)},
			wantNames: []string{"wh-" + testWarehouseA},
		},
		{
			name:      "several warehouses are sorted by ID",
			ups:       []WarehouseUpstream{upstream(testWarehouseC), upstream(testWarehouseA), upstream(testWarehouseB)},
			wantNames: []string{"wh-" + testWarehouseA, "wh-" + testWarehouseB, "wh-" + testWarehouseC},
		},
		{
			name: "invalid IDs are skipped without dropping the valid ones",
			ups: []WarehouseUpstream{
				upstream(testWarehouseB),
				upstream("Upper-Case"),
				upstream("evil.example.com"),
				upstream("*"),
				upstream(""),
				upstream("-leading"),
				upstream("trailing-"),
				upstream(strings.Repeat("a", 61)),
				upstream(testWarehouseA),
			},
			wantNames:   []string{"wh-" + testWarehouseA, "wh-" + testWarehouseB},
			wantSkipped: []string{"", "*", "-leading", "Upper-Case", strings.Repeat("a", 61), "evil.example.com", "trailing-"},
		},
		{
			name:      "an ID of exactly 60 characters still fits one DNS label",
			ups:       []WarehouseUpstream{upstream(strings.Repeat("a", 60))},
			wantNames: []string{"wh-" + strings.Repeat("a", 60)},
		},
		{
			name:      "a duplicated ID renders once, since Envoy rejects repeated domains",
			ups:       []WarehouseUpstream{upstream(testWarehouseA), upstream(testWarehouseA)},
			wantNames: []string{"wh-" + testWarehouseA},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, skipped := render(t, tc.ups)
			if got := names(d.virtualHosts(t)); !reflect.DeepEqual(got, tc.wantNames) {
				t.Errorf("virtual hosts = %v, want %v", got, tc.wantNames)
			}
			if got := names(d.clusters(t)); !reflect.DeepEqual(got, tc.wantNames) {
				t.Errorf("clusters = %v, want %v", got, tc.wantNames)
			}
			if !reflect.DeepEqual(skipped, tc.wantSkipped) {
				t.Errorf("skipped = %q, want %q", skipped, tc.wantSkipped)
			}
		})
	}
}

func TestRenderGatewayRoutes_ZeroWarehousesRenderOnlyTheDefaults(t *testing.T) {
	d, _ := render(t, nil)
	if got := d.virtualHosts(t); len(got) != 0 {
		t.Errorf("virtual hosts = %v, want only the default", names(got))
	}
	if got := d.clusters(t); len(got) != 0 {
		t.Errorf("clusters = %v, want only the unrouted cluster", names(got))
	}
}

func TestRenderGatewayRoutes_OnlyTheDefaultVirtualHostIsCatchAll(t *testing.T) {
	d, _ := renderWithCatalog(t, []WarehouseUpstream{upstream(testWarehouseA), upstream(testWarehouseB)}, testCatalog())
	for _, vh := range d.virtualHosts(t) {
		for _, dom := range vh.(map[string]any)["domains"].([]any) {
			if s := dom.(string); strings.Contains(s, "*") || !strings.HasSuffix(s, "."+testGatewayDomain) {
				t.Errorf("virtual host domain %q is not an exact hostname under the gateway domain", s)
			}
		}
	}
	for _, c := range d.clusters(t) {
		if names([]any{c})[0] == "unrouted" {
			t.Errorf("a cluster other than the last is named unrouted: %v", c)
		}
	}
}

func TestRenderGatewayRoutes_Deterministic(t *testing.T) {
	cases := []struct {
		name    string
		catalog func() *CatalogUpstream
	}{
		{name: "without the catalog", catalog: func() *CatalogUpstream { return nil }},
		{name: "with the catalog", catalog: testCatalog},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			forward := []WarehouseUpstream{upstream(testWarehouseA), upstream(testWarehouseB), upstream(testWarehouseC)}
			reversed := []WarehouseUpstream{upstream(testWarehouseC), upstream(testWarehouseB), upstream(testWarehouseA)}

			rds1, cds1 := mustRender(t, forward, tc.catalog())
			rds2, cds2 := mustRender(t, reversed, tc.catalog())
			if !bytes.Equal(rds1, rds2) || !bytes.Equal(cds1, cds2) {
				t.Error("the same input in a different order rendered different bytes")
			}
			if forward[0].ID != testWarehouseA {
				t.Error("RenderGatewayRoutes reordered the caller's slice")
			}

			rds3, cds3 := mustRender(t, forward[:2], tc.catalog())
			if versionOf(t, rds1) == versionOf(t, rds3) || versionOf(t, cds1) == versionOf(t, cds3) {
				t.Error("a different warehouse set kept the same version_info")
			}
		})
	}
}

func TestRenderGatewayRoutes_CatalogChangesTheVersion(t *testing.T) {
	ups := []WarehouseUpstream{upstream(testWarehouseA)}
	rdsOff, cdsOff := mustRender(t, ups, nil)
	rdsOn, cdsOn := mustRender(t, ups, testCatalog())
	moved := &CatalogUpstream{Host: "polaris.other.svc.cluster.local", Port: 8181}
	rdsMoved, cdsMoved := mustRender(t, ups, moved)

	if versionOf(t, rdsOff) == versionOf(t, rdsOn) || versionOf(t, cdsOff) == versionOf(t, cdsOn) {
		t.Error("adding the catalog kept the same version_info")
	}
	if versionOf(t, rdsOn) != versionOf(t, rdsMoved) {
		t.Error("moving only the catalog's endpoint changed the route version, which does not name it")
	}
	if versionOf(t, cdsOn) == versionOf(t, cdsMoved) {
		t.Error("moving the catalog's endpoint kept the same cluster version_info")
	}
}

func mustRender(t *testing.T, ups []WarehouseUpstream, catalog *CatalogUpstream) (rds, cds []byte) {
	t.Helper()
	out, err := RenderGatewayRoutes(testGatewayDomains, testWorkspaceOrigin, ups, GatewayServices{Catalog: catalog}, nil)
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	return out.RDS, out.CDS
}

func versionOf(t *testing.T, doc []byte) string {
	t.Helper()
	var v struct {
		VersionInfo string `json:"version_info"`
	}
	if err := json.Unmarshal(doc, &v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return v.VersionInfo
}

func TestRenderGatewayRoutes_RejectsUnusableDomain(t *testing.T) {
	for _, dom := range []string{
		"",
		"Example.com",
		"*.example.com",
		"example.com:443",
		"example.com.",
		"exa mple.com",
		"localhost",
		strings.Repeat("a.", 95) + "com",
	} {
		t.Run(dom, func(t *testing.T) {
			for _, domains := range []GatewayDomains{
				{Dataplane: dom, Tools: testGatewayDomain},
				{Dataplane: testGatewayDomain, Tools: dom},
			} {
				if _, err := RenderGatewayRoutes(domains, testWorkspaceOrigin, []WarehouseUpstream{upstream(testWarehouseA)}, GatewayServices{Catalog: testCatalog()}, nil); err == nil {
					t.Errorf("RenderGatewayRoutes(%+v) returned no error", domains)
				}
			}
		})
	}
}

func TestValidGatewayWarehouseID(t *testing.T) {
	cases := map[string]bool{
		testWarehouseA:          true,
		"a":                     true,
		"0":                     true,
		strings.Repeat("a", 60): true,
		strings.Repeat("a", 61): false,
		"":                      false,
		"A":                     false,
		"a_b":                   false,
		"a.b":                   false,
		"-a":                    false,
		"a-":                    false,
		"a\nb":                  false,
	}
	for id, want := range cases {
		if got := ValidGatewayWarehouseID(id); got != want {
			t.Errorf("ValidGatewayWarehouseID(%q) = %v, want %v", id, got, want)
		}
	}
}

// wantCORSPolicy is the CORS block every warehouse virtual host must carry,
// written out in full so a change to any header list shows up here.
func wantCORSPolicy() map[string]any {
	return map[string]any{
		"@type":                     "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
		"allow_origin_string_match": []any{map[string]any{"exact": testWorkspaceOrigin}},
		"allow_methods":             "GET, POST, DELETE, OPTIONS",
		"allow_headers": "authorization, dpop, content-type, x-trino-source, x-trino-catalog, " +
			"x-trino-schema, x-trino-path, x-trino-time-zone, x-trino-language, " +
			"x-trino-session, x-trino-role, x-trino-prepared-statement, x-trino-transaction-id, " +
			"x-trino-client-info, x-trino-client-tags, x-trino-client-capabilities, " +
			"x-trino-resource-estimate, x-trino-query-data-encoding",
		"expose_headers": "www-authenticate, retry-after, x-trino-set-catalog, x-trino-set-schema, x-trino-set-path, " +
			"x-trino-set-session, x-trino-clear-session, x-trino-set-role, x-trino-added-prepare, " +
			"x-trino-deallocated-prepare, x-trino-started-transaction-id, x-trino-clear-transaction-id, " +
			"x-trino-set-authorization-user, x-trino-reset-authorization-user",
		"allow_credentials": false,
		"max_age":           "600",
	}
}

func TestRenderGatewayRoutes_EveryVirtualHostCarriesTheCORSPolicy(t *testing.T) {
	d, _ := render(t, []WarehouseUpstream{upstream(testWarehouseA), upstream(testWarehouseB), upstream(testWarehouseC)})
	for _, vh := range d.allVirtualHosts(t) {
		got := vh.(map[string]any)["typed_per_filter_config"]
		want := map[string]any{"envoy.filters.http.cors": wantCORSPolicy()}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("virtual host %v CORS config =\n%#v\nwant\n%#v", vh.(map[string]any)["name"], got, want)
		}
	}
}

func TestRenderGatewayRoutes_CORSNeverAdvertisesIdentityHeaders(t *testing.T) {
	// The gateway strips these so identity only comes from the verified token.
	for _, h := range []string{"x-trino-user", "x-trino-original-user"} {
		for _, field := range strings.Split(gatewayCORSAllowHeaders, ", ") {
			if field == h {
				t.Errorf("allow_headers advertises %s", h)
			}
		}
	}
}

func TestRenderGatewayRoutes_RequiresAValidWorkspaceOrigin(t *testing.T) {
	for _, origin := range []string{"", "http://evil.example.com", "https://Acme.example.com/"} {
		t.Run(origin, func(t *testing.T) {
			_, err := RenderGatewayRoutes(testGatewayDomains, origin, []WarehouseUpstream{upstream(testWarehouseA)}, GatewayServices{Catalog: testCatalog()}, nil)
			if err == nil || !strings.Contains(err.Error(), "workspace origin") {
				t.Errorf("RenderGatewayRoutes with origin %q: err = %v, want a workspace origin error", origin, err)
			}
		})
	}
}

func TestValidGatewayWorkspaceOrigin(t *testing.T) {
	cases := []struct {
		origin string
		want   bool
	}{
		{"https://acme.app.allodium.io", true},
		{"https://acme.app.allodium.io:8443", true},
		{"https://localhost", true},
		{"https://a", true},
		{"http://localhost", true},
		{"http://localhost:5173", true},
		{"http://acme.localhost", true},
		{"http://acme.localhost:3000", true},
		{"", false},
		{"http://acme.app.allodium.io", false},
		{"http://evil.localhost.io", false},
		{"http://localhost.evil.io", false},
		{"http://evillocalhost", false},
		{"https://acme.app.allodium.io/", false},
		{"https://acme.app.allodium.io/path", false},
		{"https://acme.app.allodium.io?q=1", false},
		{"https://Acme.app.allodium.io", false},
		{"HTTPS://acme.app.allodium.io", false},
		{"https://*.allodium.io", false},
		{"https://acme.app.allodium.io:123456", false},
		{"https://user@acme.app.allodium.io", false},
		{"https://-acme.io", false},
		{"https://acme.io.", false},
		{"acme.app.allodium.io", false},
		{"null", false},
		{"*", false},
		{"https://acme.app.allodium.io\nhttps://evil.io", false},
	}
	for _, tc := range cases {
		if got := ValidGatewayWorkspaceOrigin(tc.origin); got != tc.want {
			t.Errorf("ValidGatewayWorkspaceOrigin(%q) = %v, want %v", tc.origin, got, tc.want)
		}
	}
}

// The blocked credential paths, written out so a change to either regex
// shows up here.
const (
	testStorageAccessRegex   = `^/api/catalog/v1/[^/]+/namespaces/[^/]+/tables/[^/]+/(credentials|sign|plan(/[^/]+)?|tasks)/?$`
	testPrincipalRotateRegex = `^/api/management/v1/principals/[^/]+/(rotate|reset)/?$`
)

func testCatalog() *CatalogUpstream {
	return &CatalogUpstream{Host: "polaris.dataplane.svc.cluster.local", Port: 8181}
}

// wantCatalogVirtualHost is the catalog virtual host written out in full, so
// a change to a route, its order or the CORS policy shows up here.
func wantCatalogVirtualHost() map[string]any {
	forward := func(prefix string) map[string]any {
		return map[string]any{
			"match":                     map[string]any{"prefix": prefix},
			"route":                     map[string]any{"cluster": "catalog", "timeout": "60s"},
			"request_headers_to_remove": wantCatalogForwardHeadersRemoved(),
			"typed_per_filter_config":   map[string]any{"envoy.filters.http.ext_authz": wantCatalogGuardExtAuthz()},
		}
	}
	return map[string]any{
		"name":    "catalog",
		"domains": []any{"catalog." + testGatewayDomain},
		"routes": []any{
			map[string]any{
				"match":           map[string]any{"prefix": "/api/catalog/v1/oauth/"},
				"direct_response": map[string]any{"status": float64(404)},
			},
			map[string]any{
				"match":           map[string]any{"safe_regex": map[string]any{"regex": ".*;.*"}},
				"direct_response": map[string]any{"status": float64(404)},
			},
			map[string]any{
				"match":           map[string]any{"safe_regex": map[string]any{"regex": testStorageAccessRegex}},
				"direct_response": map[string]any{"status": float64(404)},
			},
			map[string]any{
				"match":           map[string]any{"safe_regex": map[string]any{"regex": testPrincipalRotateRegex}},
				"direct_response": map[string]any{"status": float64(404)},
			},
			wantCatalogListRoute(),
			wantGroupsRoute(),
			wantToolSignInRoute(),
			wantRulesRoute(),
			wantRulesExportRoute(),
			wantRulesImportRoute(),
			wantRulesHistoryRoute(),
			wantRulesStatusRoute(),
			forward("/api/catalog/"),
			forward("/api/management/v1/"),
		},
		"typed_per_filter_config": map[string]any{"envoy.filters.http.cors": map[string]any{
			"@type":                     "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
			"allow_origin_string_match": []any{map[string]any{"exact": testWorkspaceOrigin}},
			"allow_methods":             "GET, HEAD, POST, PUT, DELETE, OPTIONS",
			"allow_headers":             "authorization, dpop, content-type, if-none-match",
			"expose_headers":            "www-authenticate, retry-after, etag, content-disposition",
			"allow_credentials":         false,
			"max_age":                   "600",
		}},
	}
}

// wantCatalogForwardHeadersRemoved is what a route to Polaris strips: the
// headers that ask for storage access, and every method-override header a
// framework might read in place of :method.
func wantCatalogForwardHeadersRemoved() []any {
	return []any{"x-iceberg-access-delegation", "polaris-generic-table-access-delegation",
		"x-http-method-override", "x-http-method", "x-method-override"}
}

// polarisStorageAccessHeaders is every request header Polaris 1.9.1 knows
// that asks it to hand the caller storage access with a response. It is what
// that release knows, not what every release will: revisit it on each
// Polaris upgrade, and add any new one here and to the catalog forwards'
// removed headers.
var polarisStorageAccessHeaders = []string{
	"X-Iceberg-Access-Delegation",
	"Polaris-Generic-Table-Access-Delegation",
}

// No catalog response the gateway forwards can carry a storage credential.
// Every route, on any virtual host, that forwards to the Polaris cluster
// strips every header that asks Polaris for storage access, so a route added
// later without them fails here; and the endpoints that hand out storage
// access are answered by Envoy, for every method, before any forward.
func TestRenderGatewayRoutes_NoCatalogResponseCarriesStorageAccess(t *testing.T) {
	out, err := RenderGatewayRoutes(testGatewayDomains, testWorkspaceOrigin,
		[]WarehouseUpstream{upstream(testWarehouseA)}, GatewayServices{Catalog: testCatalog(), QueryLog: testQueryLog()},
		[]ToolUpstream{identityTool(testToolA), tool(testToolB)})
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	d := decodeRender(t, out)
	polaris := clustersAt(d.clusters(t), testCatalog().Host)
	if len(polaris) == 0 {
		t.Fatal("no cluster sends to the catalog upstream")
	}
	forwards := 0
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		for _, r := range vh["routes"].([]any) {
			r := r.(map[string]any)
			action, _ := r["route"].(map[string]any)
			if cluster, _ := action["cluster"].(string); !polaris[cluster] {
				continue
			}
			forwards++
			removed, _ := r["request_headers_to_remove"].([]any)
			for _, h := range polarisStorageAccessHeaders {
				if !containsFold(removed, h) {
					t.Errorf("virtual host %v route %v forwards to Polaris without removing %s", vh["name"], r["match"], h)
				}
			}
		}
	}
	if forwards == 0 {
		t.Fatal("no route forwards to Polaris, so nothing was checked")
	}

	var routes []any
	for _, vh := range d.virtualHosts(t) {
		if vh := vh.(map[string]any); vh["name"] == "catalog" {
			routes = vh["routes"].([]any)
		}
	}
	for _, path := range []string{
		"/api/catalog/v1/acme/namespaces/sales/tables/orders/credentials",
		"/api/catalog/v1/acme/namespaces/sales%1Feu/tables/orders/credentials/",
		"/api/catalog/v1/acme/namespaces/sales/tables/orders/sign",
		"/api/catalog/v1/acme/namespaces/sales/tables/orders/plan",
		"/api/catalog/v1/acme/namespaces/sales/tables/orders/plan/p-123",
		"/api/catalog/v1/acme/namespaces/sales/tables/orders/tasks",
	} {
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE"} {
			r := routeFor(routes, method, path)
			if r == nil || !reflect.DeepEqual(r["direct_response"], map[string]any{"status": float64(404)}) {
				t.Errorf("%s %s: first matching route %v, want Envoy's 404", method, path, r)
			}
		}
	}
}

func clustersAt(clusters []any, host string) map[string]bool {
	out := map[string]bool{}
	for _, c := range clusters {
		c := c.(map[string]any)
		la, _ := c["load_assignment"].(map[string]any)
		eps, _ := la["endpoints"].([]any)
		for _, ep := range eps {
			lbs, _ := ep.(map[string]any)["lb_endpoints"].([]any)
			for _, lb := range lbs {
				addr := lb.(map[string]any)["endpoint"].(map[string]any)["address"].(map[string]any)["socket_address"].(map[string]any)
				if addr["address"] == host {
					out[c["name"].(string)] = true
				}
			}
		}
	}
	return out
}

// containsFold reports whether the JSON strings in items hold name, compared
// as HTTP compares header names: without case.
func containsFold(items []any, name string) bool {
	return slices.ContainsFunc(items, func(it any) bool {
		s, _ := it.(string)
		return strings.EqualFold(s, name)
	})
}

// wantCatalogGuardExtAuthz is the ext_authz check of a route to Polaris: the
// guard mark, and the whole body, up to 256 KiB, packed as bytes, or none.
func wantCatalogGuardExtAuthz() map[string]any {
	return map[string]any{
		"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
		"check_settings": map[string]any{
			"context_extensions": map[string]any{"catalog_guard": "true"},
			"with_request_body": map[string]any{
				"max_request_bytes":     float64(262144),
				"allow_partial_message": false,
				"pack_as_bytes":         true,
			},
		},
	}
}

func wantCatalogListRoute() map[string]any {
	return wantVerifierRoute("/api/allodium/v1/catalogs", "^(GET|OPTIONS)$")
}

func wantGroupsRoute() map[string]any {
	return wantVerifierRoute("/api/allodium/v1/groups", "^(GET|POST|OPTIONS)$")
}

func wantToolSignInRoute() map[string]any {
	return wantVerifierRoute("/api/allodium/v1/tool-sign-in-codes", "^(POST|OPTIONS)$")
}

func wantRulesRoute() map[string]any {
	return wantVerifierRoute("/api/allodium/v1/rules", "^(GET|POST|PUT|DELETE|OPTIONS)$")
}

func wantRulesExportRoute() map[string]any {
	return wantVerifierRoute("/api/allodium/v1/rules/export", "^(GET|OPTIONS)$")
}

func wantRulesImportRoute() map[string]any {
	return wantVerifierRoute("/api/allodium/v1/rules/import", "^(POST|OPTIONS)$")
}

func wantRulesHistoryRoute() map[string]any {
	return wantVerifierRoute("/api/allodium/v1/rules/history", "^(GET|OPTIONS)$")
}

func wantRulesStatusRoute() map[string]any {
	return wantVerifierRoute("/api/allodium/v1/rules/status", "^(GET|OPTIONS)$")
}

func wantVerifierRoute(path, methods string) map[string]any {
	return map[string]any{
		"match": map[string]any{
			"path": path,
			"headers": []any{map[string]any{
				"name":         ":method",
				"string_match": map[string]any{"safe_regex": map[string]any{"regex": methods}},
			}},
		},
		"route": map[string]any{"cluster": "authz-catalogs", "timeout": "60s"},
	}
}

func TestRenderGatewayRoutes_CatalogExactShape(t *testing.T) {
	d, _ := renderWithCatalog(t, []WarehouseUpstream{upstream(testWarehouseA)}, testCatalog())

	vhs := d.virtualHosts(t)
	if got, want := names(vhs), []string{"wh-" + testWarehouseA, "catalog"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("virtual hosts = %v, want %v", got, want)
	}
	if got := vhs[1]; !reflect.DeepEqual(got, wantCatalogVirtualHost()) {
		t.Errorf("catalog virtual host =\n%#v\nwant\n%#v", got, wantCatalogVirtualHost())
	}

	clusters := d.clusters(t)
	if got, want := names(clusters), []string{"wh-" + testWarehouseA, "catalog"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("clusters = %v, want %v", got, want)
	}
	wantCluster := map[string]any{
		"@type":             "type.googleapis.com/envoy.config.cluster.v3.Cluster",
		"name":              "catalog",
		"type":              "STRICT_DNS",
		"connect_timeout":   "5s",
		"dns_lookup_family": "V4_ONLY",
		"load_assignment": map[string]any{
			"cluster_name": "catalog",
			"endpoints": []any{map[string]any{
				"lb_endpoints": []any{map[string]any{
					"endpoint": map[string]any{"address": map[string]any{"socket_address": map[string]any{
						"address":    "polaris.dataplane.svc.cluster.local",
						"port_value": float64(8181),
					}}},
				}},
			}},
		},
	}
	if got := clusters[1]; !reflect.DeepEqual(got, wantCluster) {
		t.Errorf("catalog cluster =\n%#v\nwant\n%#v", got, wantCluster)
	}
}

func TestRenderGatewayRoutes_CatalogPresence(t *testing.T) {
	cases := []struct {
		name      string
		ups       []WarehouseUpstream
		catalog   *CatalogUpstream
		wantNames []string
	}{
		{
			name:      "no catalog renders warehouses only",
			ups:       []WarehouseUpstream{upstream(testWarehouseB), upstream(testWarehouseA)},
			wantNames: []string{"wh-" + testWarehouseA, "wh-" + testWarehouseB},
		},
		{
			name:      "the catalog alone, with no warehouses yet",
			catalog:   testCatalog(),
			wantNames: []string{"catalog"},
		},
		{
			name:      "the catalog follows the sorted warehouses",
			ups:       []WarehouseUpstream{upstream(testWarehouseC), upstream(testWarehouseA)},
			catalog:   testCatalog(),
			wantNames: []string{"wh-" + testWarehouseA, "wh-" + testWarehouseC, "catalog"},
		},
		{
			name:      "a skipped warehouse does not drop the catalog",
			ups:       []WarehouseUpstream{upstream("Not_A_Label"), upstream(testWarehouseA)},
			catalog:   &CatalogUpstream{Host: "10.0.0.7", Port: 443},
			wantNames: []string{"wh-" + testWarehouseA, "catalog"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := renderWithCatalog(t, tc.ups, tc.catalog)
			if got := names(d.virtualHosts(t)); !reflect.DeepEqual(got, tc.wantNames) {
				t.Errorf("virtual hosts = %v, want %v", got, tc.wantNames)
			}
			if got := names(d.clusters(t)); !reflect.DeepEqual(got, tc.wantNames) {
				t.Errorf("clusters = %v, want %v", got, tc.wantNames)
			}
		})
	}
}

func TestRenderGatewayRoutes_CatalogRoutes(t *testing.T) {
	d, _ := renderWithCatalog(t, nil, testCatalog())
	routes := d.virtualHosts(t)[0].(map[string]any)["routes"].([]any)
	if len(routes) != 14 {
		t.Fatalf("catalog routes = %d, want 14", len(routes))
	}
	cases := []struct {
		name        string
		match       map[string]any
		wantForward bool
	}{
		// The token endpoint, matrix-parameter paths and credential endpoints
		// are answered before the forwarding prefixes they would otherwise
		// fall under.
		{name: "token endpoint is a 404", match: map[string]any{"prefix": "/api/catalog/v1/oauth/"}},
		{name: "matrix parameters are a 404", match: map[string]any{"safe_regex": map[string]any{"regex": ".*;.*"}}},
		{name: "table storage access is a 404", match: map[string]any{"safe_regex": map[string]any{"regex": testStorageAccessRegex}}},
		{name: "principal secret rotate and reset are a 404", match: map[string]any{"safe_regex": map[string]any{"regex": testPrincipalRotateRegex}}},
		// Before the forwards, though neither prefix covers it: nothing
		// added to them later may take the path from the verifier.
		{name: "catalog list goes to the verifier", match: wantCatalogListRoute()["match"].(map[string]any), wantForward: true},
		{name: "groups go to the verifier", match: wantGroupsRoute()["match"].(map[string]any), wantForward: true},
		{name: "tool sign-in codes go to the verifier", match: wantToolSignInRoute()["match"].(map[string]any), wantForward: true},
		{name: "rules go to the verifier", match: wantRulesRoute()["match"].(map[string]any), wantForward: true},
		{name: "rules export goes to the verifier", match: wantRulesExportRoute()["match"].(map[string]any), wantForward: true},
		{name: "rules import goes to the verifier", match: wantRulesImportRoute()["match"].(map[string]any), wantForward: true},
		{name: "rule history goes to the verifier", match: wantRulesHistoryRoute()["match"].(map[string]any), wantForward: true},
		{name: "rules status goes to the verifier", match: wantRulesStatusRoute()["match"].(map[string]any), wantForward: true},
		{name: "catalog API is forwarded", match: map[string]any{"prefix": "/api/catalog/"}, wantForward: true},
		{name: "management API is forwarded", match: map[string]any{"prefix": "/api/management/v1/"}, wantForward: true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := routes[i].(map[string]any)
			if !reflect.DeepEqual(r["match"], tc.match) {
				t.Errorf("route %d match = %v, want %v", i, r["match"], tc.match)
			}
			_, forwards := r["route"]
			_, answers := r["direct_response"]
			if forwards != tc.wantForward || answers == tc.wantForward {
				t.Errorf("route %d forwards=%v answers=%v, want forwards=%v", i, forwards, answers, tc.wantForward)
			}
			toPolaris := tc.wantForward && r["route"].(map[string]any)["cluster"] == "catalog"
			if toPolaris && !reflect.DeepEqual(r["request_headers_to_remove"], wantCatalogForwardHeadersRemoved()) {
				t.Errorf("route %d request_headers_to_remove = %v, want the access delegation and method-override headers", i, r["request_headers_to_remove"])
			}
			if !tc.wantForward && !reflect.DeepEqual(r["direct_response"], map[string]any{"status": float64(404)}) {
				t.Errorf("route %d direct_response = %v, want a 404", i, r["direct_response"])
			}
		})
	}
}

// The verifier decides a catalog write on its body, so the routes that
// forward to Polaris, and only those, mark their checks with the guard key
// and have Envoy buffer the whole body for it. A warehouse statement, a
// tool's traffic, a query-log read and the verifier's own routes never have
// their bodies sent to the verifier.
func TestRenderGatewayRoutes_OnlyCatalogForwardsBufferBodies(t *testing.T) {
	if GatewayCatalogGuardKey != "catalog_guard" || GatewayCatalogMaxBodyBytes != 262144 {
		t.Fatalf("guard key = %q, max body = %d", GatewayCatalogGuardKey, GatewayCatalogMaxBodyBytes)
	}
	out, err := RenderGatewayRoutes(testGatewayDomains, testWorkspaceOrigin,
		[]WarehouseUpstream{upstream(testWarehouseA)}, GatewayServices{Catalog: testCatalog(), QueryLog: testQueryLog()},
		[]ToolUpstream{identityTool(testToolA), tool(testToolB)})
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	d := decodeRender(t, out)
	var guarded []string
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		for _, r := range vh["routes"].([]any) {
			r := r.(map[string]any)
			filters, _ := r["typed_per_filter_config"].(map[string]any)
			authz, _ := filters["envoy.filters.http.ext_authz"].(map[string]any)
			settings, _ := authz["check_settings"].(map[string]any)
			ext, _ := settings["context_extensions"].(map[string]any)
			_, buffers := settings["with_request_body"]
			_, marked := ext[GatewayCatalogGuardKey]
			action, _ := r["route"].(map[string]any)
			toPolaris := vh["name"] == "catalog" && action["cluster"] == "catalog"
			if !toPolaris {
				if buffers || marked {
					t.Errorf("virtual host %v route %v buffers=%v guard=%v, want neither", vh["name"], r["match"], buffers, marked)
				}
				continue
			}
			guarded = append(guarded, r["match"].(map[string]any)["prefix"].(string))
			if !reflect.DeepEqual(authz, wantCatalogGuardExtAuthz()) {
				t.Errorf("catalog route %v ext_authz =\n%#v\nwant\n%#v", r["match"], authz, wantCatalogGuardExtAuthz())
			}
			if _, cors := filters["envoy.filters.http.cors"]; cors || len(filters) != 1 {
				t.Errorf("catalog route %v per-filter config = %v, want ext_authz alone so the virtual host's CORS policy applies", r["match"], filters)
			}
		}
	}
	if want := []string{"/api/catalog/", "/api/management/v1/"}; !slices.Equal(guarded, want) {
		t.Errorf("guarded routes = %v, want %v", guarded, want)
	}
	if n := bytes.Count(out.RDS, []byte(`"with_request_body"`)); n != 2 {
		t.Errorf("rds buffers a body on %d routes, want 2", n)
	}
}

// The first catalog route a path matches, in Envoy's order, decides whether
// it is answered with a 404 or forwarded. Go's regexp is RE2, the engine
// behind Envoy's safe_regex, and like Envoy the paths here have no query
// string and are already normalised.
func TestRenderGatewayRoutes_CatalogBlockedPaths(t *testing.T) {
	d, _ := renderWithCatalog(t, nil, testCatalog())
	routes := d.virtualHosts(t)[0].(map[string]any)["routes"].([]any)
	cases := []struct {
		path        string
		wantForward bool
	}{
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/credentials"},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/credentials/"},
		{path: "/api/catalog/v1/acme/namespaces/sales%1Feu/tables/orders/credentials"},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/sign"},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/plan"},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/plan/p-123"},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/plan/p-123/"},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/tasks"},
		{path: "/api/management/v1/principals/engine_trino/rotate"},
		{path: "/api/management/v1/principals/gateway-identity-sync/reset"},
		{path: "/api/management/v1/principals/user-42/rotate/"},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders", wantForward: true},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/credentials", wantForward: true},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/credentialsx", wantForward: true},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/metrics", wantForward: true},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/plan", wantForward: true},
		{path: "/api/catalog/v1/acme/namespaces/sales/tables/orders/plan/p-123/x", wantForward: true},
		{path: "/api/catalog/v1/acme/namespaces/sales/views/report", wantForward: true},
		{path: "/api/management/v1/principals/user-42", wantForward: true},
		{path: "/api/management/v1/principals/rotate", wantForward: true},
		{path: "/api/management/v1/principals/user-42/principal-roles", wantForward: true},
		{path: "/api/management/v1/principal-roles/analysts/reset", wantForward: true},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			r := firstMatchingRoute(t, routes, tc.path)
			if _, forwards := r["route"]; forwards != tc.wantForward {
				t.Errorf("%s: first matching route %v, want forwarded=%v", tc.path, r["match"], tc.wantForward)
			}
		})
	}
}

func firstMatchingRoute(t *testing.T, routes []any, path string) map[string]any {
	t.Helper()
	r := routeFor(routes, "GET", path)
	if r == nil {
		t.Fatalf("%s matches no catalog route", path)
	}
	return r
}

// routeFor is the first route matching method and path, or nil, for the
// match fields the agent renders. Envoy's safe_regex must match the whole
// value, so each regex is anchored here.
func routeFor(routes []any, method, path string) map[string]any {
	for _, r := range routes {
		route := r.(map[string]any)
		m := route["match"].(map[string]any)
		if pathMatches(m, path) && methodMatches(m, method) {
			return route
		}
	}
	return nil
}

func pathMatches(m map[string]any, path string) bool {
	if prefix, ok := m["prefix"].(string); ok {
		return strings.HasPrefix(path, prefix)
	}
	if exact, ok := m["path"].(string); ok {
		return path == exact
	}
	re := m["safe_regex"].(map[string]any)["regex"].(string)
	return regexp.MustCompile("^(?:" + re + ")$").MatchString(path)
}

func methodMatches(m map[string]any, method string) bool {
	headers, _ := m["headers"].([]any)
	for _, h := range headers {
		h := h.(map[string]any)
		if h["name"] != ":method" {
			continue
		}
		re := h["string_match"].(map[string]any)["safe_regex"].(map[string]any)["regex"].(string)
		if !regexp.MustCompile("^(?:" + re + ")$").MatchString(method) {
			return false
		}
	}
	return true
}

// The catalog list is the verifier's for GET and the preflight on exactly
// its path, the groups for GET, POST and the preflight on exactly theirs,
// the tool sign-in codes for POST and the preflight on exactly theirs, and
// the rules for reads and writes on theirs, the export and history for
// reads, and the import for POST, each with the preflight. Any other method
// or path under /api/allodium/ matches no route, so Envoy answers 404 and
// neither the verifier nor Polaris sees it.
func TestRenderGatewayRoutes_CatalogListRoute(t *testing.T) {
	d, _ := renderWithCatalog(t, nil, testCatalog())
	routes := d.virtualHosts(t)[0].(map[string]any)["routes"].([]any)
	cases := []struct {
		method, path string
		wantCluster  string
	}{
		{method: "GET", path: "/api/allodium/v1/catalogs", wantCluster: "authz-catalogs"},
		{method: "OPTIONS", path: "/api/allodium/v1/catalogs", wantCluster: "authz-catalogs"},
		{method: "HEAD", path: "/api/allodium/v1/catalogs"},
		{method: "POST", path: "/api/allodium/v1/catalogs"},
		{method: "PUT", path: "/api/allodium/v1/catalogs"},
		{method: "DELETE", path: "/api/allodium/v1/catalogs"},
		{method: "get", path: "/api/allodium/v1/catalogs"},
		{method: "GET", path: "/api/allodium/v1/catalogs/"},
		{method: "GET", path: "/api/allodium/v1/catalogs/sales"},
		{method: "GET", path: "/api/allodium/v1/catalogsx"},
		{method: "GET", path: "/api/allodium/v1/"},
		{method: "GET", path: "/api/allodium/"},
		{method: "GET", path: "/api/management/v1/catalogs", wantCluster: "catalog"},
		{method: "GET", path: "/api/allodium/v1/groups", wantCluster: "authz-catalogs"},
		{method: "POST", path: "/api/allodium/v1/groups", wantCluster: "authz-catalogs"},
		{method: "OPTIONS", path: "/api/allodium/v1/groups", wantCluster: "authz-catalogs"},
		{method: "HEAD", path: "/api/allodium/v1/groups"},
		{method: "PUT", path: "/api/allodium/v1/groups"},
		{method: "DELETE", path: "/api/allodium/v1/groups"},
		{method: "PATCH", path: "/api/allodium/v1/groups"},
		{method: "post", path: "/api/allodium/v1/groups"},
		{method: "POST", path: "/api/allodium/v1/groups/"},
		{method: "GET", path: "/api/allodium/v1/groups/analysts"},
		{method: "POST", path: "/api/allodium/v1/groupsx"},
		{method: "POST", path: "/api/allodium/v1/"},
		{method: "GET", path: "/api/management/v1/principal-roles", wantCluster: "catalog"},
		{method: "POST", path: "/api/allodium/v1/tool-sign-in-codes", wantCluster: "authz-catalogs"},
		{method: "OPTIONS", path: "/api/allodium/v1/tool-sign-in-codes", wantCluster: "authz-catalogs"},
		{method: "GET", path: "/api/allodium/v1/tool-sign-in-codes"},
		{method: "HEAD", path: "/api/allodium/v1/tool-sign-in-codes"},
		{method: "PUT", path: "/api/allodium/v1/tool-sign-in-codes"},
		{method: "DELETE", path: "/api/allodium/v1/tool-sign-in-codes"},
		{method: "post", path: "/api/allodium/v1/tool-sign-in-codes"},
		{method: "POST", path: "/api/allodium/v1/tool-sign-in-codes/"},
		{method: "POST", path: "/api/allodium/v1/tool-sign-in-codes/nb-7f3a"},
		{method: "POST", path: "/api/allodium/v1/tool-sign-in-codesx"},
		{method: "GET", path: "/api/allodium/v1/rules", wantCluster: "authz-catalogs"},
		{method: "POST", path: "/api/allodium/v1/rules", wantCluster: "authz-catalogs"},
		{method: "PUT", path: "/api/allodium/v1/rules", wantCluster: "authz-catalogs"},
		{method: "DELETE", path: "/api/allodium/v1/rules", wantCluster: "authz-catalogs"},
		{method: "OPTIONS", path: "/api/allodium/v1/rules", wantCluster: "authz-catalogs"},
		{method: "HEAD", path: "/api/allodium/v1/rules"},
		{method: "PATCH", path: "/api/allodium/v1/rules"},
		{method: "delete", path: "/api/allodium/v1/rules"},
		{method: "DELETE", path: "/api/allodium/v1/rules/"},
		{method: "DELETE", path: "/api/allodium/v1/rules/r1"},
		{method: "GET", path: "/api/allodium/v1/rulesx"},
		{method: "GET", path: "/api/allodium/v1/rules/export", wantCluster: "authz-catalogs"},
		{method: "OPTIONS", path: "/api/allodium/v1/rules/export", wantCluster: "authz-catalogs"},
		{method: "POST", path: "/api/allodium/v1/rules/export"},
		{method: "HEAD", path: "/api/allodium/v1/rules/export"},
		{method: "GET", path: "/api/allodium/v1/rules/history", wantCluster: "authz-catalogs"},
		{method: "OPTIONS", path: "/api/allodium/v1/rules/history", wantCluster: "authz-catalogs"},
		{method: "POST", path: "/api/allodium/v1/rules/history"},
		{method: "DELETE", path: "/api/allodium/v1/rules/history"},
		{method: "GET", path: "/api/allodium/v1/rules/status", wantCluster: "authz-catalogs"},
		{method: "OPTIONS", path: "/api/allodium/v1/rules/status", wantCluster: "authz-catalogs"},
		{method: "POST", path: "/api/allodium/v1/rules/status"},
		{method: "HEAD", path: "/api/allodium/v1/rules/status"},
		{method: "GET", path: "/api/allodium/v1/rules/status/"},
		{method: "POST", path: "/api/allodium/v1/rules/import", wantCluster: "authz-catalogs"},
		{method: "OPTIONS", path: "/api/allodium/v1/rules/import", wantCluster: "authz-catalogs"},
		{method: "GET", path: "/api/allodium/v1/rules/import"},
		{method: "PUT", path: "/api/allodium/v1/rules/import"},
		{method: "DELETE", path: "/api/allodium/v1/rules/import"},
		{method: "POST", path: "/api/allodium/v1/rules/import/"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := routeFor(routes, tc.method, tc.path)
			var got string
			if r != nil {
				action, ok := r["route"].(map[string]any)
				if !ok {
					t.Fatalf("matched %v, which forwards nowhere", r["match"])
				}
				got = action["cluster"].(string)
			}
			if got != tc.wantCluster {
				t.Fatalf("cluster = %q, want %q", got, tc.wantCluster)
			}
		})
	}
}

// The workspace UI calls the catalog list, the groups, the tool sign-in
// codes and the rules cross-origin with its token and proof, so the catalog
// CORS policy must admit GET, POST, PUT and DELETE with a JSON or YAML body
// (both are content-type, which is not CORS-safelisted for either), the
// preflight and both headers from the workspace origin, and let the script
// read the file name a rules export names in content-disposition.
func TestRenderGatewayRoutes_CatalogCORSAdmitsTheCatalogList(t *testing.T) {
	d, _ := renderWithCatalog(t, nil, testCatalog())
	cors := d.virtualHosts(t)[0].(map[string]any)["typed_per_filter_config"].(map[string]any)["envoy.filters.http.cors"].(map[string]any)
	if !reflect.DeepEqual(cors["allow_origin_string_match"], []any{map[string]any{"exact": testWorkspaceOrigin}}) {
		t.Errorf("origins = %v", cors["allow_origin_string_match"])
	}
	for field, want := range map[string][]string{
		"allow_methods":  {"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		"allow_headers":  {"authorization", "dpop", "content-type"},
		"expose_headers": {"content-disposition"},
	} {
		have := strings.Split(cors[field].(string), ", ")
		for _, w := range want {
			if !slices.Contains(have, w) {
				t.Errorf("%s = %v, missing %s", field, have, w)
			}
		}
	}
}

func TestRenderGatewayRoutes_CatalogCORSIsItsOwn(t *testing.T) {
	d, _ := renderWithCatalog(t, []WarehouseUpstream{upstream(testWarehouseA)}, testCatalog())
	vhs := d.virtualHosts(t)
	warehouse := vhs[0].(map[string]any)["typed_per_filter_config"].(map[string]any)["envoy.filters.http.cors"]
	catalog := vhs[1].(map[string]any)["typed_per_filter_config"].(map[string]any)["envoy.filters.http.cors"].(map[string]any)

	if !reflect.DeepEqual(warehouse, wantCORSPolicy()) {
		t.Errorf("adding the catalog changed the warehouse CORS policy:\n%#v", warehouse)
	}
	if reflect.DeepEqual(catalog, wantCORSPolicy()) {
		t.Error("the catalog virtual host carries the warehouse CORS policy")
	}
	if !reflect.DeepEqual(catalog["allow_origin_string_match"], wantCORSPolicy()["allow_origin_string_match"]) {
		t.Errorf("catalog CORS origins = %v, want the one workspace origin", catalog["allow_origin_string_match"])
	}
	for _, field := range strings.Split(catalog["allow_headers"].(string), ", ") {
		storageAccess := slices.ContainsFunc(polarisStorageAccessHeaders, func(h string) bool { return strings.EqualFold(h, field) })
		if storageAccess || strings.HasPrefix(field, "x-trino-") {
			t.Errorf("catalog allow_headers advertises %s", field)
		}
	}
}

func TestRenderGatewayRoutes_RejectsInvalidCatalog(t *testing.T) {
	cases := map[string]CatalogUpstream{
		"empty host": {Host: "", Port: 8181},
		"zero port":  {Host: "polaris.ns.svc.cluster.local", Port: 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := RenderGatewayRoutes(testGatewayDomains, testWorkspaceOrigin, nil, GatewayServices{Catalog: &c}, nil)
			if err == nil || !strings.Contains(err.Error(), "catalog upstream") {
				t.Errorf("RenderGatewayRoutes with catalog %+v: err = %v, want a catalog upstream error", c, err)
			}
		})
	}
}

// Envoy rejects a whole RouteConfiguration over a route with no action or
// more than one, so every route of every kind carries exactly one of a
// route, a direct response or a redirect, and every route that reaches an
// upstream names a rendered cluster or the verifier's static one.
func TestRenderGatewayRoutes_EveryRouteHasExactlyOneAction(t *testing.T) {
	identity := ToolUpstream{SessionID: "kernel", OwnerSub: "user-k", Host: "t-kernel.tools.svc.cluster.local", Port: 2718, IdentityPort: 8091}
	out, err := RenderGatewayRoutes(testGatewayDomains, testWorkspaceOrigin,
		[]WarehouseUpstream{upstream(testWarehouseA)}, GatewayServices{Catalog: testCatalog(), QueryLog: testQueryLog()},
		[]ToolUpstream{identity, {SessionID: "plain", OwnerSub: "user-p", Host: "t-plain.tools.svc.cluster.local", Port: 2718}})
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	d := decodeRender(t, out)
	clusters := map[string]bool{"authz-catalogs": true}
	for _, name := range names(d.cds["resources"].([]any)) {
		clusters[name] = true
	}
	actions := map[string]int{}
	for _, vh := range d.allVirtualHosts(t) {
		for _, r := range vh.(map[string]any)["routes"].([]any) {
			r := r.(map[string]any)
			var kinds []string
			for _, k := range []string{"route", "direct_response", "redirect"} {
				if _, ok := r[k]; ok {
					kinds = append(kinds, k)
				}
			}
			if len(kinds) != 1 {
				t.Errorf("virtual host %v route %v has actions %v, want exactly one", vh.(map[string]any)["name"], r["match"], kinds)
				continue
			}
			actions[kinds[0]]++
			if a, ok := r["route"].(map[string]any); ok && !clusters[a["cluster"].(string)] {
				t.Errorf("route %v reaches cluster %v, which is not rendered", r["match"], a["cluster"])
			}
		}
	}
	if actions["route"] == 0 || actions["direct_response"] == 0 || actions["redirect"] != 1 {
		t.Errorf("route actions = %v, want every kind, one redirect", actions)
	}
}

func TestCatalogUpstream_Valid(t *testing.T) {
	cases := []struct {
		name string
		up   CatalogUpstream
		want bool
	}{
		{"service FQDN", CatalogUpstream{Host: "polaris.dataplane.svc.cluster.local", Port: 8181}, true},
		{"external FQDN", CatalogUpstream{Host: "catalog.acme.internal", Port: 443}, true},
		{"single label", CatalogUpstream{Host: "polaris", Port: 80}, true},
		{"IPv4 address", CatalogUpstream{Host: "10.0.0.7", Port: 8181}, true},
		{"highest port", CatalogUpstream{Host: "polaris", Port: 65535}, true},
		{"empty host", CatalogUpstream{Host: "", Port: 8181}, false},
		{"upper case", CatalogUpstream{Host: "Polaris.ns", Port: 8181}, false},
		{"trailing dot", CatalogUpstream{Host: "polaris.ns.", Port: 8181}, false},
		{"empty label", CatalogUpstream{Host: "polaris..ns", Port: 8181}, false},
		{"IPv6 literal", CatalogUpstream{Host: "::1", Port: 8181}, false},
		{"host with port", CatalogUpstream{Host: "polaris:8181", Port: 8181}, false},
		{"whitespace", CatalogUpstream{Host: "polaris ns", Port: 8181}, false},
		{"too long", CatalogUpstream{Host: strings.Repeat("a.", 127) + "a", Port: 8181}, false},
		{"zero port", CatalogUpstream{Host: "polaris", Port: 0}, false},
		{"port out of range", CatalogUpstream{Host: "polaris", Port: 65536}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.up.Valid(); got != tc.want {
				t.Errorf("%+v.Valid() = %v, want %v", tc.up, got, tc.want)
			}
		})
	}
}

func testQueryLog() *QueryLogUpstream {
	return &QueryLogUpstream{Host: "query-log-reader.dataplane.svc.cluster.local", Port: 8080}
}

// renderWithServices renders ups and tools with services, the way the agent
// does once it knows the catalog and the query-log reader.
func renderWithServices(t *testing.T, ups []WarehouseUpstream, services GatewayServices, tools []ToolUpstream) decoded {
	t.Helper()
	out, err := RenderGatewayRoutes(testGatewayDomains, testWorkspaceOrigin, ups, services, tools)
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	return decodeRender(t, out)
}

// wantQueryLogVirtualHost is the query-log virtual host written out in full,
// so a change to its one route, a per-route config on it, or its CORS
// policy shows up here.
func wantQueryLogVirtualHost() map[string]any {
	return map[string]any{
		"name":    "query-log",
		"domains": []any{"query-log." + testGatewayDomain},
		"routes": []any{map[string]any{
			"match": map[string]any{
				"path": "/api/query-log/v1/queries",
				"headers": []any{map[string]any{
					"name":         ":method",
					"string_match": map[string]any{"safe_regex": map[string]any{"regex": "^(GET|OPTIONS)$"}},
				}},
			},
			"route": map[string]any{"cluster": "query-log", "timeout": "60s"},
		}},
		"typed_per_filter_config": map[string]any{"envoy.filters.http.cors": map[string]any{
			"@type":                     "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
			"allow_origin_string_match": []any{map[string]any{"exact": testWorkspaceOrigin}},
			"allow_methods":             "GET, OPTIONS",
			"allow_headers":             "authorization, dpop",
			"expose_headers":            "www-authenticate, retry-after",
			"allow_credentials":         false,
			"max_age":                   "600",
		}},
	}
}

func TestRenderGatewayRoutes_QueryLogExactShape(t *testing.T) {
	d := renderWithServices(t, []WarehouseUpstream{upstream(testWarehouseA)},
		GatewayServices{Catalog: testCatalog(), QueryLog: testQueryLog()}, []ToolUpstream{tool(testToolA)})

	vhs := d.virtualHosts(t)
	if got, want := names(vhs), []string{"wh-" + testWarehouseA, "catalog", "query-log", "t-" + testToolA}; !reflect.DeepEqual(got, want) {
		t.Fatalf("virtual hosts = %v, want %v", got, want)
	}
	if got := vhs[2]; !reflect.DeepEqual(got, wantQueryLogVirtualHost()) {
		t.Errorf("query-log virtual host =\n%#v\nwant\n%#v", got, wantQueryLogVirtualHost())
	}

	clusters := d.clusters(t)
	if got, want := names(clusters), []string{"wh-" + testWarehouseA, "catalog", "query-log", "t-" + testToolA}; !reflect.DeepEqual(got, want) {
		t.Fatalf("clusters = %v, want %v", got, want)
	}
	wantCluster := map[string]any{
		"@type":             "type.googleapis.com/envoy.config.cluster.v3.Cluster",
		"name":              "query-log",
		"type":              "STRICT_DNS",
		"connect_timeout":   "5s",
		"dns_lookup_family": "V4_ONLY",
		"load_assignment": map[string]any{
			"cluster_name": "query-log",
			"endpoints": []any{map[string]any{
				"lb_endpoints": []any{map[string]any{
					"endpoint": map[string]any{"address": map[string]any{"socket_address": map[string]any{
						"address":    "query-log-reader.dataplane.svc.cluster.local",
						"port_value": float64(8080),
					}}},
				}},
			}},
		},
	}
	if got := clusters[2]; !reflect.DeepEqual(got, wantCluster) {
		t.Errorf("query-log cluster =\n%#v\nwant\n%#v", got, wantCluster)
	}
}

// The query-log host forwards GET and the preflight on exactly the read API
// and nothing else: every other method or path, the reader's health
// endpoint among them, matches no route, so Envoy answers 404 and the reader
// never sees it.
func TestRenderGatewayRoutes_QueryLogRoutesOnlyTheReadAPI(t *testing.T) {
	d := renderWithServices(t, nil, GatewayServices{QueryLog: testQueryLog()}, nil)
	vhs := d.virtualHosts(t)
	if got := names(vhs); !reflect.DeepEqual(got, []string{"query-log"}) {
		t.Fatalf("virtual hosts = %v, want only query-log", got)
	}
	routes := vhs[0].(map[string]any)["routes"].([]any)
	cases := []struct {
		method, path string
		wantRouted   bool
	}{
		{method: "GET", path: "/api/query-log/v1/queries", wantRouted: true},
		{method: "OPTIONS", path: "/api/query-log/v1/queries", wantRouted: true},
		{method: "POST", path: "/api/query-log/v1/queries"},
		{method: "PUT", path: "/api/query-log/v1/queries"},
		{method: "PATCH", path: "/api/query-log/v1/queries"},
		{method: "DELETE", path: "/api/query-log/v1/queries"},
		{method: "HEAD", path: "/api/query-log/v1/queries"},
		{method: "get", path: "/api/query-log/v1/queries"},
		{method: "GET", path: "/healthz"},
		{method: "GET", path: "/"},
		{method: "GET", path: "/api/query-log/v1/queries/"},
		{method: "GET", path: "/api/query-log/v1/queries/q-1"},
		{method: "GET", path: "/api/query-log/v1/queriesx"},
		{method: "GET", path: "/api/query-log/v1/"},
		{method: "GET", path: "/api/catalog/v1/config"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := routeFor(routes, tc.method, tc.path)
			if (r != nil) != tc.wantRouted {
				t.Fatalf("matched route %v, want routed=%v", r, tc.wantRouted)
			}
			if r == nil {
				return
			}
			if got := r["route"].(map[string]any)["cluster"]; got != "query-log" {
				t.Errorf("cluster = %v, want query-log", got)
			}
			if cfg, ok := r["typed_per_filter_config"]; ok {
				t.Errorf("query-log route carries per-filter config %v, want none so ext_authz checks it", cfg)
			}
		})
	}
}

// Adding the query-log reader adds its virtual host and cluster and leaves
// every other one exactly as it was; without it there is no trace of it.
func TestRenderGatewayRoutes_QueryLogLeavesTheRestAsTheyAre(t *testing.T) {
	ups := []WarehouseUpstream{upstream(testWarehouseB), upstream(testWarehouseA)}
	tools := []ToolUpstream{identityTool(testToolA), tool(testToolB)}
	for name, catalog := range map[string]*CatalogUpstream{"without the catalog": nil, "with the catalog": testCatalog()} {
		t.Run(name, func(t *testing.T) {
			without := renderWithServices(t, ups, GatewayServices{Catalog: catalog}, tools)
			with := renderWithServices(t, ups, GatewayServices{Catalog: catalog, QueryLog: testQueryLog()}, tools)

			withoutHosts, withoutClusters := without.allVirtualHosts(t), without.cds["resources"].([]any)
			if slices.Contains(names(withoutHosts), "query-log") || slices.Contains(names(withoutClusters), "query-log") {
				t.Error("a render without the query-log reader names it")
			}
			if got := withoutNamed(t, with.allVirtualHosts(t), "query-log"); !reflect.DeepEqual(got, withoutHosts) {
				t.Errorf("the other virtual hosts changed with the query-log reader:\n%#v\nwant\n%#v", got, withoutHosts)
			}
			if got := withoutNamed(t, with.cds["resources"].([]any), "query-log"); !reflect.DeepEqual(got, withoutClusters) {
				t.Errorf("the other clusters changed with the query-log reader:\n%#v\nwant\n%#v", got, withoutClusters)
			}
		})
	}
}

// withoutNamed is items without the one named name, which must be there
// exactly once.
func withoutNamed(t *testing.T, items []any, name string) []any {
	t.Helper()
	out := make([]any, 0, len(items))
	for _, it := range items {
		if it.(map[string]any)["name"] != name {
			out = append(out, it)
		}
	}
	if len(out) != len(items)-1 {
		t.Fatalf("%d items named %s in %v, want exactly one", len(items)-len(out), name, names(items))
	}
	return out
}

func TestRenderGatewayRoutes_QueryLogChangesTheVersion(t *testing.T) {
	ups := []WarehouseUpstream{upstream(testWarehouseA)}
	render := func(q *QueryLogUpstream) (rds, cds []byte) {
		out, err := RenderGatewayRoutes(testGatewayDomains, testWorkspaceOrigin, ups, GatewayServices{Catalog: testCatalog(), QueryLog: q}, nil)
		if err != nil {
			t.Fatalf("RenderGatewayRoutes: %v", err)
		}
		return out.RDS, out.CDS
	}
	rdsOff, cdsOff := render(nil)
	rdsOn, cdsOn := render(testQueryLog())
	rdsMoved, cdsMoved := render(&QueryLogUpstream{Host: "query-log-reader.other.svc.cluster.local", Port: 8080})

	if versionOf(t, rdsOff) == versionOf(t, rdsOn) || versionOf(t, cdsOff) == versionOf(t, cdsOn) {
		t.Error("adding the query-log reader kept the same version_info")
	}
	if versionOf(t, rdsOn) != versionOf(t, rdsMoved) {
		t.Error("moving only the query-log reader's endpoint changed the route version, which does not name it")
	}
	if versionOf(t, cdsOn) == versionOf(t, cdsMoved) {
		t.Error("moving the query-log reader's endpoint kept the same cluster version_info")
	}
}

// An unusable query-log upstream is an error, as an unusable catalog is:
// Envoy rejects a whole cluster update over one bad endpoint. The agent
// drops such an upstream with a warning before it renders.
func TestRenderGatewayRoutes_RejectsInvalidQueryLog(t *testing.T) {
	cases := map[string]QueryLogUpstream{
		"empty host":        {Host: "", Port: 8080},
		"upper case":        {Host: "Query-Log-Reader.ns", Port: 8080},
		"zero port":         {Host: "query-log-reader.ns.svc.cluster.local", Port: 0},
		"port out of range": {Host: "query-log-reader", Port: 65536},
	}
	for name, q := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := RenderGatewayRoutes(testGatewayDomains, testWorkspaceOrigin, nil, GatewayServices{Catalog: testCatalog(), QueryLog: &q}, nil)
			if err == nil || !strings.Contains(err.Error(), "query-log upstream") {
				t.Errorf("RenderGatewayRoutes with query-log %+v: err = %v, want a query-log upstream error", q, err)
			}
		})
	}
}
