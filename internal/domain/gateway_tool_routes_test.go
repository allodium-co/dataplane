package domain

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	testToolA = "4d5e6f70-0000-4000-8000-00000000000a"
	testToolB = "8a9b0c1d-0000-4000-8000-00000000000b"
	testToolC = "c2d3e4f5-0000-4000-8000-00000000000c"
)

func tool(sid string) ToolUpstream {
	short := sid
	if len(short) > 8 {
		short = short[:8]
	}
	return ToolUpstream{SessionID: sid, OwnerSub: "user-" + short, Host: "nb-" + short + ".tools.svc.cluster.local", Port: 8888}
}

func renderTools(t *testing.T, ups []WarehouseUpstream, catalog *CatalogUpstream, tools []ToolUpstream) (decoded, GatewayRoutes) {
	t.Helper()
	out, err := RenderGatewayRoutes(testGatewayDomain, testWorkspaceOrigin, ups, catalog, tools)
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	return decodeRender(t, out), out
}

// wantToolVirtualHost is a tool session's virtual host written out in full,
// so a change to its match, timeouts, upgrade, ext_authz settings or the
// absence of a CORS policy shows up here.
func wantToolVirtualHost(u ToolUpstream) map[string]any {
	name := "t-" + u.SessionID
	return map[string]any{
		"name":    name,
		"domains": []any{name + "." + testGatewayDomain},
		"routes": []any{map[string]any{
			"match": map[string]any{"prefix": "/"},
			"route": map[string]any{
				"cluster":         name,
				"timeout":         "0s",
				"idle_timeout":    "3600s",
				"upgrade_configs": []any{map[string]any{"upgrade_type": "websocket"}},
			},
			"typed_per_filter_config": map[string]any{"envoy.filters.http.ext_authz": map[string]any{
				"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
				"check_settings": map[string]any{"context_extensions": map[string]any{
					"tool_session_id": u.SessionID,
					"tool_owner_sub":  u.OwnerSub,
				}},
			}},
		}},
	}
}

func wantToolCluster(u ToolUpstream) map[string]any {
	name := "t-" + u.SessionID
	return map[string]any{
		"@type":             "type.googleapis.com/envoy.config.cluster.v3.Cluster",
		"name":              name,
		"type":              "STRICT_DNS",
		"connect_timeout":   "5s",
		"dns_lookup_family": "V4_ONLY",
		"load_assignment": map[string]any{
			"cluster_name": name,
			"endpoints": []any{map[string]any{
				"lb_endpoints": []any{map[string]any{
					"endpoint": map[string]any{"address": map[string]any{"socket_address": map[string]any{
						"address":    u.Host,
						"port_value": float64(u.Port),
					}}},
				}},
			}},
		},
	}
}

func TestRenderGatewayRoutes_OneToolExactShape(t *testing.T) {
	u := tool(testToolA)
	d, out := renderTools(t, nil, nil, []ToolUpstream{u})
	if out.SkippedTools != nil || out.SkippedWarehouses != nil {
		t.Errorf("skipped tools %q, warehouses %q, want none", out.SkippedTools, out.SkippedWarehouses)
	}
	if got, want := d.virtualHosts(t), []any{wantToolVirtualHost(u)}; !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts =\n%#v\nwant\n%#v", got, want)
	}
	if got, want := d.clusters(t), []any{wantToolCluster(u)}; !reflect.DeepEqual(got, want) {
		t.Errorf("clusters =\n%#v\nwant\n%#v", got, want)
	}
}

// The verifier reads the session and its owner under these exact keys, so
// the names are pinned here as well as in the shape above.
func TestRenderGatewayRoutes_ToolContextExtensionsNameSessionAndOwner(t *testing.T) {
	if GatewayToolSessionIDKey != "tool_session_id" || GatewayToolOwnerSubKey != "tool_owner_sub" {
		t.Fatalf("context extension keys = %q, %q", GatewayToolSessionIDKey, GatewayToolOwnerSubKey)
	}
	a, b := tool(testToolA), tool(testToolB)
	b.OwnerSub = "auth0|another-user"
	d, _ := renderTools(t, nil, nil, []ToolUpstream{b, a})
	for i, u := range []ToolUpstream{a, b} {
		got := toolExtAuthz(t, d.virtualHosts(t)[i])["check_settings"].(map[string]any)["context_extensions"]
		want := map[string]any{GatewayToolSessionIDKey: u.SessionID, GatewayToolOwnerSubKey: u.OwnerSub}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("tool %s context_extensions = %#v, want %#v", u.SessionID, got, want)
		}
	}
}

// toolExtAuthz is the ext_authz per-route config on a tool virtual host's one
// route.
func toolExtAuthz(t *testing.T, vh any) map[string]any {
	t.Helper()
	routes := vh.(map[string]any)["routes"].([]any)
	if len(routes) != 1 {
		t.Fatalf("tool virtual host has %d routes, want 1", len(routes))
	}
	filters, ok := routes[0].(map[string]any)["typed_per_filter_config"].(map[string]any)
	if !ok {
		t.Fatalf("tool route has no typed_per_filter_config: %#v", routes[0])
	}
	cfg, ok := filters["envoy.filters.http.ext_authz"].(map[string]any)
	if !ok {
		t.Fatalf("tool route has no ext_authz config: %#v", filters)
	}
	return cfg
}

func TestRenderGatewayRoutes_OnlyToolVirtualHostsLackCORS(t *testing.T) {
	d, _ := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{tool(testToolA), tool(testToolB)})
	vhs := d.virtualHosts(t) // also checks the default, CORS included
	if got, want := names(vhs), []string{"wh-" + testWarehouseA, "catalog", "t-" + testToolA, "t-" + testToolB}; !reflect.DeepEqual(got, want) {
		t.Fatalf("virtual hosts = %v, want %v", got, want)
	}
	if got := vhs[0].(map[string]any)["typed_per_filter_config"]; !reflect.DeepEqual(got, map[string]any{"envoy.filters.http.cors": wantCORSPolicy()}) {
		t.Errorf("adding tools changed the warehouse CORS policy:\n%#v", got)
	}
	if !reflect.DeepEqual(vhs[1], wantCatalogVirtualHost()) {
		t.Errorf("adding tools changed the catalog virtual host:\n%#v", vhs[1])
	}
	for _, vh := range vhs[2:] {
		if cfg, ok := vh.(map[string]any)["typed_per_filter_config"]; ok {
			t.Errorf("tool virtual host %v carries a per-filter config %#v, want no CORS policy", vh.(map[string]any)["name"], cfg)
		}
	}
}

// Envoy's ExtAuthzPerRoute can switch the check off for a route. A tool's
// route only ever adds context to the check, never anything else.
func TestRenderGatewayRoutes_ToolExtAuthzNeverDisabled(t *testing.T) {
	d, out := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{tool(testToolA), tool(testToolB)})
	for _, vh := range d.virtualHosts(t)[2:] {
		cfg := toolExtAuthz(t, vh)
		keys := make([]string, 0, len(cfg))
		for k := range cfg {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if want := []string{"@type", "check_settings"}; !slices.Equal(keys, want) {
			t.Errorf("tool %v ext_authz fields = %v, want %v", vh.(map[string]any)["name"], keys, want)
		}
		settings := cfg["check_settings"].(map[string]any)
		if _, ok := settings["context_extensions"]; !ok || len(settings) != 1 {
			t.Errorf("tool %v check_settings = %#v, want only context_extensions", vh.(map[string]any)["name"], settings)
		}
	}
	if bytes.Contains(out.RDS, []byte(`"disabled"`)) {
		t.Errorf("rds disables a filter somewhere:\n%s", out.RDS)
	}
}

func TestRenderGatewayRoutes_ToolSkips(t *testing.T) {
	withSub := func(u ToolUpstream, sub string) ToolUpstream { u.OwnerSub = sub; return u }
	withHost := func(u ToolUpstream, host string) ToolUpstream { u.Host = host; return u }
	withPort := func(u ToolUpstream, port int) ToolUpstream { u.Port = port; return u }
	cases := []struct {
		name        string
		bad         []ToolUpstream
		wantSkipped []string
	}{
		{name: "a session ID that is not a label", bad: []ToolUpstream{tool("Bad_Sid")}, wantSkipped: []string{"Bad_Sid"}},
		{name: "a session ID with a dot", bad: []ToolUpstream{tool("evil.example.com")}, wantSkipped: []string{"evil.example.com"}},
		{name: "a wildcard session ID", bad: []ToolUpstream{tool("*")}, wantSkipped: []string{"*"}},
		{name: "an empty session ID", bad: []ToolUpstream{tool("")}, wantSkipped: []string{""}},
		{name: "a session ID too long for t- to fit one label", bad: []ToolUpstream{tool(strings.Repeat("a", 62))}, wantSkipped: []string{strings.Repeat("a", 62)}},
		{name: "an empty owner", bad: []ToolUpstream{withSub(tool("nosub"), "")}, wantSkipped: []string{"nosub"}},
		{name: "an upper-case host", bad: []ToolUpstream{withHost(tool("badhost"), "NB.tools.svc")}, wantSkipped: []string{"badhost"}},
		{name: "an empty host", bad: []ToolUpstream{withHost(tool("nohost"), "")}, wantSkipped: []string{"nohost"}},
		{name: "a host with a port", bad: []ToolUpstream{withHost(tool("hostport"), "nb.tools.svc:8888")}, wantSkipped: []string{"hostport"}},
		{name: "a zero port", bad: []ToolUpstream{withPort(tool("noport"), 0)}, wantSkipped: []string{"noport"}},
		{name: "a port out of range", bad: []ToolUpstream{withPort(tool("bigport"), 65536)}, wantSkipped: []string{"bigport"}},
		{
			name:        "a duplicated session ID skips every copy, reported once",
			bad:         []ToolUpstream{withSub(tool("dup"), "alice"), withSub(tool("dup"), "mallory")},
			wantSkipped: []string{"dup"},
		},
		{
			name:        "identical duplicates are skipped too",
			bad:         []ToolUpstream{tool("dup"), tool("dup"), tool("dup")},
			wantSkipped: []string{"dup"},
		},
		{
			name:        "a duplicate of a valid session drops the valid one too",
			bad:         []ToolUpstream{withSub(tool(testToolC), "mallory"), tool(testToolC)},
			wantSkipped: []string{testToolC},
		},
		{
			name:        "several skips are sorted, each once",
			bad:         []ToolUpstream{tool("dup"), withPort(tool("noport"), 0), tool("Bad_Sid"), withSub(tool("dup"), "")},
			wantSkipped: []string{"Bad_Sid", "dup", "noport"},
		},
	}
	wantNames := []string{"wh-" + testWarehouseA, "wh-" + testWarehouseB, "catalog", "t-" + testToolA, "t-" + testToolB}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tools := append([]ToolUpstream{tool(testToolB)}, tc.bad...)
			tools = append(tools, tool(testToolA))
			d, out := renderTools(t, []WarehouseUpstream{upstream(testWarehouseB), upstream(testWarehouseA)}, testCatalog(), tools)
			if !reflect.DeepEqual(out.SkippedTools, tc.wantSkipped) {
				t.Errorf("SkippedTools = %q, want %q", out.SkippedTools, tc.wantSkipped)
			}
			if out.SkippedWarehouses != nil {
				t.Errorf("SkippedWarehouses = %q, want none", out.SkippedWarehouses)
			}
			vhs := d.virtualHosts(t)
			if got := names(vhs); !reflect.DeepEqual(got, wantNames) {
				t.Errorf("virtual hosts = %v, want %v", got, wantNames)
			}
			if got := names(d.clusters(t)); !reflect.DeepEqual(got, wantNames) {
				t.Errorf("clusters = %v, want %v", got, wantNames)
			}
			if len(vhs) == len(wantNames) && !reflect.DeepEqual(vhs[3], wantToolVirtualHost(tool(testToolA))) {
				t.Errorf("a skipped session changed another tool's virtual host:\n%#v", vhs[3])
			}
		})
	}
}

func TestRenderGatewayRoutes_ToolSessionIDOfSixtyOneCharactersFits(t *testing.T) {
	sid := strings.Repeat("a", 61)
	d, out := renderTools(t, nil, nil, []ToolUpstream{tool(sid)})
	if out.SkippedTools != nil {
		t.Errorf("SkippedTools = %q, want none", out.SkippedTools)
	}
	if got, want := names(d.virtualHosts(t)), []string{"t-" + sid}; !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts = %v, want %v", got, want)
	}
}

// A warehouse and a tool session may share an ID: their prefixes keep the
// names, hostnames and clusters apart.
func TestRenderGatewayRoutes_ToolAndWarehouseWithTheSameIDBothRoute(t *testing.T) {
	d, _ := renderTools(t, []WarehouseUpstream{upstream("shared")}, nil, []ToolUpstream{tool("shared")})
	want := []string{"wh-shared", "t-shared"}
	if got := names(d.virtualHosts(t)); !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts = %v, want %v", got, want)
	}
	if got := names(d.clusters(t)); !reflect.DeepEqual(got, want) {
		t.Errorf("clusters = %v, want %v", got, want)
	}
}

func TestRenderGatewayRoutes_ToolsDeterministic(t *testing.T) {
	ups := []WarehouseUpstream{upstream(testWarehouseA)}
	forward := []ToolUpstream{tool(testToolA), tool(testToolB), tool(testToolC)}
	reversed := []ToolUpstream{tool(testToolC), tool(testToolB), tool(testToolA)}
	original := slices.Clone(reversed)

	_, first := renderTools(t, ups, testCatalog(), forward)
	d, second := renderTools(t, ups, testCatalog(), reversed)
	if !bytes.Equal(first.RDS, second.RDS) || !bytes.Equal(first.CDS, second.CDS) {
		t.Error("the same tool sessions in a different order rendered different bytes")
	}
	if !slices.Equal(reversed, original) {
		t.Error("RenderGatewayRoutes reordered the caller's tool slice")
	}
	want := []string{"wh-" + testWarehouseA, "catalog", "t-" + testToolA, "t-" + testToolB, "t-" + testToolC}
	if got := names(d.virtualHosts(t)); !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts = %v, want %v", got, want)
	}
	if got := names(d.clusters(t)); !reflect.DeepEqual(got, want) {
		t.Errorf("clusters = %v, want %v", got, want)
	}

	_, fewer := renderTools(t, ups, testCatalog(), forward[:2])
	if versionOf(t, first.RDS) == versionOf(t, fewer.RDS) || versionOf(t, first.CDS) == versionOf(t, fewer.CDS) {
		t.Error("a different tool session set kept the same version_info")
	}
}

func TestValidGatewayToolSessionID(t *testing.T) {
	cases := map[string]bool{
		testToolA:               true,
		"a":                     true,
		"0":                     true,
		strings.Repeat("a", 61): true,
		strings.Repeat("a", 62): false,
		"":                      false,
		"A":                     false,
		"a_b":                   false,
		"a.b":                   false,
		"*":                     false,
		"-a":                    false,
		"a-":                    false,
		"a\nb":                  false,
	}
	for id, want := range cases {
		if got := ValidGatewayToolSessionID(id); got != want {
			t.Errorf("ValidGatewayToolSessionID(%q) = %v, want %v", id, got, want)
		}
	}
}

// resolveHost picks the virtual host Envoy would for host, for the two kinds
// of domain the renderer emits: an exact name wins, and otherwise the "*"
// virtual host answers.
func resolveHost(t *testing.T, d decoded, host string) map[string]any {
	t.Helper()
	var catchAll map[string]any
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		for _, dom := range vh["domains"].([]any) {
			switch dom {
			case host:
				return vh
			case "*":
				catchAll = vh
			}
		}
	}
	if catchAll == nil {
		t.Fatalf("no virtual host answers %s", host)
	}
	return catchAll
}

// clusterFor follows the route vh gives a GET of path into the rendered
// clusters.
func clusterFor(t *testing.T, d decoded, vh map[string]any, path string) map[string]any {
	t.Helper()
	r := routeFor(vh["routes"].([]any), "GET", path)
	if r == nil {
		t.Fatalf("virtual host %v routes no GET %s", vh["name"], path)
	}
	name := r["route"].(map[string]any)["cluster"]
	for _, c := range d.cds["resources"].([]any) {
		if c.(map[string]any)["name"] == name {
			return c.(map[string]any)
		}
	}
	t.Fatalf("route to cluster %v, which is not rendered", name)
	return nil
}

func endpointCount(c map[string]any) int {
	return len(c["load_assignment"].(map[string]any)["endpoints"].([]any))
}

func TestRenderGatewayRoutes_UnknownHostsReachNothing(t *testing.T) {
	live, ended := tool(testToolA), tool(testToolB)
	ups := []WarehouseUpstream{upstream(testWarehouseA)}
	before, _ := renderTools(t, ups, testCatalog(), []ToolUpstream{live, ended})
	after, _ := renderTools(t, ups, testCatalog(), []ToolUpstream{live})

	cases := []struct {
		name string
		d    decoded
		host string
	}{
		{name: "a host that names nothing", d: before, host: "unknown." + testGatewayDomain},
		{name: "a session that does not exist", d: before, host: "t-nosuch." + testGatewayDomain},
		{name: "a session's host under another domain", d: before, host: "t-" + live.SessionID + "." + testGatewayDomain + ".evil.example"},
		{name: "a session's host with a subdomain in front", d: before, host: "x.t-" + live.SessionID + "." + testGatewayDomain},
		{name: "a session that has ended", d: after, host: "t-" + ended.SessionID + "." + testGatewayDomain},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vh := resolveHost(t, tc.d, tc.host)
			if vh["name"] != "default" {
				t.Fatalf("%s resolves to virtual host %v, want only the default", tc.host, vh["name"])
			}
			c := clusterFor(t, tc.d, vh, "/")
			if c["name"] != "unrouted" || endpointCount(c) != 0 {
				t.Errorf("%s reaches cluster %v with %d endpoints, want unrouted with none", tc.host, c["name"], endpointCount(c))
			}
		})
	}

	for name, d := range map[string]decoded{"before": before, "after": after} {
		vh := resolveHost(t, d, "t-"+live.SessionID+"."+testGatewayDomain)
		if got := clusterFor(t, d, vh, "/ws/kernel"); !reflect.DeepEqual(got, wantToolCluster(live)) {
			t.Errorf("%s: the live session's host reaches\n%#v\nwant its own cluster\n%#v", name, got, wantToolCluster(live))
		}
	}
	if vh := resolveHost(t, before, "t-"+ended.SessionID+"."+testGatewayDomain); !reflect.DeepEqual(clusterFor(t, before, vh, "/"), wantToolCluster(ended)) {
		t.Errorf("before it ended, the session's host did not reach its own cluster")
	}
}
