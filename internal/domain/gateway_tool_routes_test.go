package domain

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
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
	out, err := RenderGatewayRoutes(testGatewayDomain, testWorkspaceOrigin, ups, GatewayServices{Catalog: catalog}, tools)
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	return decodeRender(t, out), out
}

// wantToolVirtualHost is a tool session's virtual host written out in full,
// so a change to its match, timeouts, upgrade, ext_authz settings, frame
// headers or the absence of a CORS policy shows up here.
func wantToolVirtualHost(u ToolUpstream) map[string]any {
	name := "t-" + u.SessionID
	return map[string]any{
		"name":    name,
		"domains": []any{name + "." + testGatewayDomain},
		"routes": []any{map[string]any{
			"match":                     map[string]any{"prefix": "/"},
			"route":                     wantToolRouteAction(name),
			"request_headers_to_remove": []any{"grpc-timeout"},
			"typed_per_filter_config": map[string]any{"envoy.filters.http.ext_authz": map[string]any{
				"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
				"check_settings": map[string]any{"context_extensions": map[string]any{
					"tool_session_id": u.SessionID,
					"tool_owner_sub":  u.OwnerSub,
				}},
			}},
		}},
		"response_headers_to_add": wantToolFrameHeaders(),
	}
}

// wantToolRouteAction is the tool route's action: no request timeout, an
// hour's idle timeout, websockets upgraded, and any stream ended at the
// deadline the verifier names, at most 12 hours, or at 12 hours when it
// names none.
func wantToolRouteAction(cluster string) map[string]any {
	return map[string]any{
		"cluster":             cluster,
		"timeout":             "0s",
		"idle_timeout":        "3600s",
		"upgrade_configs":     []any{map[string]any{"upgrade_type": "websocket"}},
		"max_stream_duration": wantToolMaxStreamDuration(),
	}
}

func wantToolMaxStreamDuration() map[string]any {
	return map[string]any{"max_stream_duration": "43200s", "grpc_timeout_header_max": "43200s"}
}

// wantFrameHeaders is a virtual host's response_headers_to_add for the given
// frame-ancestors and X-Frame-Options values: the policy appended to any the
// upstream sends, the X-Frame-Options value overwriting the upstream's.
func wantFrameHeaders(frameAncestors, frameOptions string) []any {
	return []any{
		map[string]any{
			"header":        map[string]any{"key": "Content-Security-Policy", "value": frameAncestors},
			"append_action": "APPEND_IF_EXISTS_OR_ADD",
		},
		map[string]any{
			"header":        map[string]any{"key": "X-Frame-Options", "value": frameOptions},
			"append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
		},
	}
}

// wantToolFrameHeaders lets a tool host be framed by itself and the
// workspace origin alone.
func wantToolFrameHeaders() []any {
	return wantFrameHeaders("frame-ancestors 'self' "+testWorkspaceOrigin, "SAMEORIGIN")
}

// wantIdentityFrameHeaders lets an identity host be framed by nothing.
func wantIdentityFrameHeaders() []any {
	return wantFrameHeaders("frame-ancestors 'none'", "DENY")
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
		{name: "the identity host of a session that does not exist", d: before, host: "k-nosuch." + testGatewayDomain},
		{name: "the identity host of a session without an identity", d: before, host: "k-" + live.SessionID + "." + testGatewayDomain},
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

// The callback host only ever redirects a live identity session's exact
// callback path to that session's own identity host. Anything else on it,
// an unknown or ended session, a session without an identity, or another
// path, matches no route: it reaches no upstream and is redirected nowhere.
func TestRenderGatewayRoutes_CallbackHostReachesNothingElse(t *testing.T) {
	live, ended, plain := identityTool(testToolA), identityTool(testToolB), tool(testToolC)
	before, _ := renderTools(t, nil, nil, []ToolUpstream{live, ended, plain})
	after, _ := renderTools(t, nil, nil, []ToolUpstream{live, plain})
	host := "tools-callback." + testGatewayDomain

	cases := []struct {
		name string
		d    decoded
		path string
	}{
		{name: "a session that does not exist", d: before, path: "/nosuch"},
		{name: "a session without an identity", d: before, path: "/" + plain.SessionID},
		{name: "a session that has ended", d: after, path: "/" + ended.SessionID},
		{name: "the host's root", d: before, path: "/"},
		{name: "a path below a live session's", d: before, path: "/" + live.SessionID + "/x"},
		{name: "a live session's path with a trailing slash", d: before, path: "/" + live.SessionID + "/"},
		{name: "a prefix of a live session's path", d: before, path: "/" + live.SessionID[:8]},
		{name: "the kernel callback path itself", d: before, path: ToolKernelCallbackPath},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vh := resolveHost(t, tc.d, host)
			if vh["name"] != "tools-callback" {
				t.Fatalf("%s resolves to virtual host %v, want the callback host", host, vh["name"])
			}
			if r := routeFor(vh["routes"].([]any), "GET", tc.path); r != nil {
				t.Errorf("GET %s on the callback host matches route %#v, want none", tc.path, r)
			}
		})
	}

	for name, d := range map[string]decoded{"before": before, "after": after} {
		vh := resolveHost(t, d, host)
		r := routeFor(vh["routes"].([]any), "GET", "/"+live.SessionID)
		if !reflect.DeepEqual(r, wantCallbackRoute(live.SessionID)) {
			t.Errorf("%s: the live session's callback routes to\n%#v\nwant its redirect", name, r)
		}
	}

	// With no identity session left the host is not rendered at all, so it
	// falls to the default, which reaches nothing.
	none, _ := renderTools(t, nil, nil, []ToolUpstream{plain})
	vh := resolveHost(t, none, host)
	if vh["name"] != "default" {
		t.Fatalf("with no identity session %s resolves to %v, want the default", host, vh["name"])
	}
	if c := clusterFor(t, none, vh, "/"+live.SessionID); c["name"] != "unrouted" || endpointCount(c) != 0 {
		t.Errorf("%s reaches cluster %v, want unrouted with no endpoints", host, c["name"])
	}
}

const testIdentityPort = 8091

// identityTool is a tool session whose pod runs an identity container.
func identityTool(sid string) ToolUpstream {
	u := tool(sid)
	u.IdentityPort = testIdentityPort
	return u
}

// toolFilters is the ext_authz per-route config naming u's session and
// owner, plus extra extensions.
func toolFilters(u ToolUpstream, extra map[string]any) map[string]any {
	ext := map[string]any{
		"tool_session_id": u.SessionID,
		"tool_owner_sub":  u.OwnerSub,
	}
	for k, v := range extra {
		ext[k] = v
	}
	return map[string]any{"envoy.filters.http.ext_authz": map[string]any{
		"@type":          "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
		"check_settings": map[string]any{"context_extensions": ext},
	}}
}

// wantIdentityToolVirtualHost is a kernel-identity session's tool host
// written out in full: the one route to the tool, carrying the landing URL
// on the identity host instead of any landing path, and nothing routed to
// the identity container.
func wantIdentityToolVirtualHost(u ToolUpstream) map[string]any {
	name := "t-" + u.SessionID
	return map[string]any{
		"name":    name,
		"domains": []any{name + "." + testGatewayDomain},
		"routes": []any{map[string]any{
			"match":                     map[string]any{"prefix": "/"},
			"route":                     wantToolRouteAction(name),
			"request_headers_to_remove": []any{"grpc-timeout"},
			"typed_per_filter_config": toolFilters(u, map[string]any{
				"tool_landing_url": "https://k-" + u.SessionID + "." + testGatewayDomain + "/_allodium/kernel/login",
			}),
		}},
		"response_headers_to_add": wantToolFrameHeaders(),
	}
}

// wantIdentityVirtualHost is a kernel-identity session's identity host
// written out in full: the kernel status for GET and its preflight first,
// with the only CORS policy on the host; then the cookie-only kernel
// callback; then the popup login landing on itself; then the rest of the
// host with the login as its landing path. All four go to the identity
// cluster with no cap on stream duration, the host itself carries no CORS
// policy, and it is framed by nothing.
func wantIdentityVirtualHost(u ToolUpstream) map[string]any {
	name := "k-" + u.SessionID
	action := map[string]any{"cluster": name, "timeout": "30s"}
	return map[string]any{
		"name":    name,
		"domains": []any{name + "." + testGatewayDomain},
		"routes": []any{
			wantKernelStatusRoute(u),
			map[string]any{
				"match":                     map[string]any{"path": "/_allodium/kernel/callback"},
				"route":                     action,
				"request_headers_to_remove": []any{"grpc-timeout"},
				"typed_per_filter_config":   toolFilters(u, map[string]any{"tool_cookie_only": "true"}),
			},
			map[string]any{
				"match":                     map[string]any{"path": "/_allodium/kernel/popup-login"},
				"route":                     action,
				"request_headers_to_remove": []any{"grpc-timeout"},
				"typed_per_filter_config":   toolFilters(u, map[string]any{"tool_landing_path": "/_allodium/kernel/popup-login"}),
			},
			map[string]any{
				"match":                     map[string]any{"prefix": "/"},
				"route":                     action,
				"request_headers_to_remove": []any{"grpc-timeout"},
				"typed_per_filter_config":   toolFilters(u, map[string]any{"tool_landing_path": "/_allodium/kernel/login"}),
			},
		},
		"response_headers_to_add": wantIdentityFrameHeaders(),
	}
}

// wantKernelStatusRoute is the identity host's kernel status route written
// out in full: exactly its path for GET and the preflight, to the identity
// cluster, the check marked as the kernel status with no landing or
// cookie-only mark, and a CORS policy admitting the workspace origin alone,
// for a GET with the token and its proof, exposing nothing, without
// credentials.
func wantKernelStatusRoute(u ToolUpstream) map[string]any {
	name := "k-" + u.SessionID
	filters := toolFilters(u, map[string]any{"tool_kernel_status": "true"})
	filters["envoy.filters.http.cors"] = wantKernelStatusCORSPolicy()
	return map[string]any{
		"match": map[string]any{
			"path": "/_allodium/kernel/status",
			"headers": []any{map[string]any{
				"name":         ":method",
				"string_match": map[string]any{"safe_regex": map[string]any{"regex": "^(GET|OPTIONS)$"}},
			}},
		},
		"route":                     map[string]any{"cluster": name, "timeout": "30s"},
		"request_headers_to_remove": []any{"grpc-timeout"},
		"typed_per_filter_config":   filters,
	}
}

func wantKernelStatusCORSPolicy() map[string]any {
	return map[string]any{
		"@type":                     "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
		"allow_origin_string_match": []any{map[string]any{"exact": testWorkspaceOrigin}},
		"allow_methods":             "GET, OPTIONS",
		"allow_headers":             "authorization, dpop",
		"expose_headers":            "retry-after",
		"allow_credentials":         false,
		"max_age":                   "600",
	}
}

// wantIdentityCluster is the tool's cluster renamed and pointed at the
// identity port: the same Service, another port.
func wantIdentityCluster(u ToolUpstream) map[string]any {
	name := "k-" + u.SessionID
	c := wantToolCluster(ToolUpstream{SessionID: u.SessionID, Host: u.Host, Port: u.IdentityPort})
	c["name"] = name
	c["load_assignment"].(map[string]any)["cluster_name"] = name
	return c
}

func wantCallbackRoute(sid string) map[string]any {
	return map[string]any{
		"match": map[string]any{"path": "/" + sid},
		"redirect": map[string]any{
			"https_redirect": true,
			"host_redirect":  "k-" + sid + "." + testGatewayDomain,
			"path_redirect":  "/_allodium/kernel/callback",
			"response_code":  "FOUND",
		},
		"typed_per_filter_config": map[string]any{"envoy.filters.http.ext_authz": map[string]any{
			"@type":    "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
			"disabled": true,
		}},
	}
}

func wantCallbackVirtualHost(sids ...string) map[string]any {
	routes := make([]any, 0, len(sids))
	for _, sid := range sids {
		routes = append(routes, wantCallbackRoute(sid))
	}
	return map[string]any{
		"name":    "tools-callback",
		"domains": []any{"tools-callback." + testGatewayDomain},
		"routes":  routes,
	}
}

func TestRenderGatewayRoutes_OneIdentityToolExactShape(t *testing.T) {
	u := identityTool(testToolA)
	d, out := renderTools(t, nil, nil, []ToolUpstream{u})
	if out.SkippedTools != nil {
		t.Errorf("SkippedTools = %q, want none", out.SkippedTools)
	}
	want := []any{wantIdentityToolVirtualHost(u), wantIdentityVirtualHost(u), wantCallbackVirtualHost(u.SessionID)}
	if got := d.virtualHosts(t); !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts =\n%#v\nwant\n%#v", got, want)
	}
	if got, want := d.clusters(t), []any{wantToolCluster(u), wantIdentityCluster(u)}; !reflect.DeepEqual(got, want) {
		t.Errorf("clusters =\n%#v\nwant\n%#v", got, want)
	}
}

// The verifier reads the landing URL and path under these exact keys. Only
// an identity session's tool route carries the URL, naming that session's
// own identity host, and only its identity host's popup login and catch-all
// routes carry a path, the popup login's own and the kernel's login: on any
// other route the verifier would send a sign-in somewhere no container
// serves.
func TestRenderGatewayRoutes_LandingOnlyWithIdentity(t *testing.T) {
	if GatewayToolLandingURLKey != "tool_landing_url" || GatewayToolLandingPathKey != "tool_landing_path" {
		t.Fatalf("landing keys = %q, %q", GatewayToolLandingURLKey, GatewayToolLandingPathKey)
	}
	d, _ := renderTools(t, nil, nil, []ToolUpstream{identityTool(testToolA), tool(testToolB)})
	vhs := d.virtualHosts(t)
	if got, want := names(vhs), []string{"t-" + testToolA, "k-" + testToolA, "t-" + testToolB, "tools-callback"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("virtual hosts = %v, want %v", got, want)
	}
	toolExt := routeContextExtensions(t, vhs[0].(map[string]any)["routes"].([]any)[0])
	if got, want := toolExt[GatewayToolLandingURLKey], "https://k-"+testToolA+"."+testGatewayDomain+ToolKernelLoginPath; got != want {
		t.Errorf("identity session's tool route landing URL = %v, want %s", got, want)
	}
	if got, ok := toolExt[GatewayToolLandingPathKey]; ok {
		t.Errorf("identity session's tool route landing path = %v, want absent", got)
	}
	identityRoutes := vhs[1].(map[string]any)["routes"].([]any)
	if len(identityRoutes) != 4 {
		t.Fatalf("identity host has %d routes, want 4", len(identityRoutes))
	}
	for i, wantPath := range []any{nil, nil, ToolKernelPopupLoginPath, ToolKernelLoginPath} {
		ext := routeContextExtensions(t, identityRoutes[i])
		if got := ext[GatewayToolLandingPathKey]; got != wantPath {
			t.Errorf("identity host route %d landing path = %v, want %v", i, got, wantPath)
		}
		if got, ok := ext[GatewayToolLandingURLKey]; ok {
			t.Errorf("identity host route %d landing URL = %v, want absent", i, got)
		}
	}
	if !reflect.DeepEqual(vhs[2], wantToolVirtualHost(tool(testToolB))) {
		t.Errorf("a session without an identity changed shape:\n%#v", vhs[2])
	}
	if !reflect.DeepEqual(vhs[3], wantCallbackVirtualHost(testToolA)) {
		t.Errorf("callback host =\n%#v\nwant only the identity session's route", vhs[3])
	}
}

// The verifier reads the cookie-only mark under this exact key. Only the
// identity host's kernel callback route carries it: there the IdP's code
// arrives in a "code" parameter that must not be taken for a sign-in code,
// while on every other route a sign-in code must still be redeemed.
func TestRenderGatewayRoutes_CookieOnlyOnlyOnTheIdentityCallbackRoute(t *testing.T) {
	if GatewayToolCookieOnlyKey != "tool_cookie_only" {
		t.Fatalf("cookie-only key = %q", GatewayToolCookieOnlyKey)
	}
	d, _ := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{identityTool(testToolA), tool(testToolB), identityTool(testToolC)})
	var marked []string
	for _, vh := range d.virtualHosts(t) {
		vh := vh.(map[string]any)
		for _, r := range vh["routes"].([]any) {
			filters, _ := r.(map[string]any)["typed_per_filter_config"].(map[string]any)
			authz, _ := filters["envoy.filters.http.ext_authz"].(map[string]any)
			settings, _ := authz["check_settings"].(map[string]any)
			ext, _ := settings["context_extensions"].(map[string]any)
			v, ok := ext[GatewayToolCookieOnlyKey]
			if !ok {
				continue
			}
			match := r.(map[string]any)["match"].(map[string]any)
			if v != "true" || match["path"] != ToolKernelCallbackPath {
				t.Errorf("virtual host %v route %v cookie-only = %v, want it only on the kernel callback path", vh["name"], match, v)
			}
			marked = append(marked, vh["name"].(string))
		}
	}
	if want := []string{"k-" + testToolA, "k-" + testToolC}; !slices.Equal(marked, want) {
		t.Errorf("cookie-only routes on %v, want one on each identity host %v", marked, want)
	}
}

// The verifier reads the kernel status mark under this exact key, and admits
// a request on a route carrying it by the owner's DPoP-bound token alone.
// Only each identity host's status route carries it, with the session and
// owner and nothing else: no landing path and no cookie-only mark.
func TestRenderGatewayRoutes_KernelStatusOnlyOnTheIdentityStatusRoute(t *testing.T) {
	if GatewayToolKernelStatusKey != "tool_kernel_status" {
		t.Fatalf("kernel status key = %q", GatewayToolKernelStatusKey)
	}
	a, c := identityTool(testToolA), identityTool(testToolC)
	d, _ := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{a, tool(testToolB), c})
	var marked []string
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		for _, r := range vh["routes"].([]any) {
			filters, _ := r.(map[string]any)["typed_per_filter_config"].(map[string]any)
			authz, _ := filters["envoy.filters.http.ext_authz"].(map[string]any)
			settings, _ := authz["check_settings"].(map[string]any)
			ext, _ := settings["context_extensions"].(map[string]any)
			if _, ok := ext[GatewayToolKernelStatusKey]; !ok {
				continue
			}
			marked = append(marked, vh["name"].(string))
			u := map[string]ToolUpstream{"k-" + a.SessionID: a, "k-" + c.SessionID: c}[vh["name"].(string)]
			want := map[string]any{
				GatewayToolSessionIDKey:    u.SessionID,
				GatewayToolOwnerSubKey:     u.OwnerSub,
				GatewayToolKernelStatusKey: "true",
			}
			if !reflect.DeepEqual(ext, want) {
				t.Errorf("virtual host %v route %v context_extensions = %#v, want %#v", vh["name"], r.(map[string]any)["match"], ext, want)
			}
			if match := r.(map[string]any)["match"].(map[string]any); match["path"] != ToolKernelStatusPath {
				t.Errorf("virtual host %v marks route %v as the kernel status, want only %s", vh["name"], match, ToolKernelStatusPath)
			}
		}
	}
	if want := []string{"k-" + testToolA, "k-" + testToolC}; !slices.Equal(marked, want) {
		t.Errorf("kernel status routes on %v, want one on each identity host %v", marked, want)
	}
}

// A browser on the workspace origin may read exactly one thing from a tool
// session's hosts: the identity host's kernel status. Neither the tool host
// nor the identity host carries a CORS policy of its own, and no route but
// each identity host's status route carries one, which admits the
// workspace origin alone, without credentials.
func TestRenderGatewayRoutes_OnlyTheKernelStatusRouteIsReadableCrossOrigin(t *testing.T) {
	d, _ := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{identityTool(testToolA), tool(testToolB), identityTool(testToolC)})
	var readable []string
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		name := vh["name"].(string)
		if cfg, ok := vh["typed_per_filter_config"]; ok && (strings.HasPrefix(name, "t-") || strings.HasPrefix(name, "k-")) {
			t.Errorf("tool session host %s carries a per-filter config %#v, want no CORS policy", name, cfg)
		}
		for _, r := range vh["routes"].([]any) {
			filters, _ := r.(map[string]any)["typed_per_filter_config"].(map[string]any)
			cors, ok := filters["envoy.filters.http.cors"]
			if !ok {
				continue
			}
			match := r.(map[string]any)["match"].(map[string]any)
			readable = append(readable, name+" "+match["path"].(string))
			if !reflect.DeepEqual(cors, wantKernelStatusCORSPolicy()) {
				t.Errorf("virtual host %s route %v CORS policy =\n%#v\nwant\n%#v", name, match, cors, wantKernelStatusCORSPolicy())
			}
		}
	}
	want := []string{"k-" + testToolA + " " + ToolKernelStatusPath, "k-" + testToolC + " " + ToolKernelStatusPath}
	if !slices.Equal(readable, want) {
		t.Errorf("routes with their own CORS policy = %v, want only the kernel status routes %v", readable, want)
	}
}

func routeContextExtensions(t *testing.T, r any) map[string]any {
	t.Helper()
	filters, ok := r.(map[string]any)["typed_per_filter_config"].(map[string]any)
	if !ok {
		t.Fatalf("route has no typed_per_filter_config: %#v", r)
	}
	authz := filters["envoy.filters.http.ext_authz"].(map[string]any)
	return authz["check_settings"].(map[string]any)["context_extensions"].(map[string]any)
}

// Only a session with a kernel identity gets an identity host and cluster,
// and a session without one has none to fall back on: its k- name reaches
// nothing, like any other unknown host.
func TestRenderGatewayRoutes_IdentityHostOnlyForIdentitySessions(t *testing.T) {
	d, out := renderTools(t, []WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(), []ToolUpstream{tool(testToolA), tool(testToolB)})
	for _, n := range append(names(d.virtualHosts(t)), names(d.clusters(t))...) {
		if strings.HasPrefix(n, "k-") || n == "tools-callback" {
			t.Errorf("a render without identity sessions has %s", n)
		}
	}
	for _, key := range []string{"tool_landing", "tool_cookie_only", "tool_kernel_status"} {
		if bytes.Contains(out.RDS, []byte(key)) {
			t.Errorf("a render without identity sessions carries %s:\n%s", key, out.RDS)
		}
	}

	mixed, _ := renderTools(t, nil, nil, []ToolUpstream{identityTool(testToolA), tool(testToolB)})
	vh := resolveHost(t, mixed, "k-"+testToolB+"."+testGatewayDomain)
	if vh["name"] != "default" {
		t.Fatalf("a plain session's identity host resolves to %v, want the default", vh["name"])
	}
	if c := clusterFor(t, mixed, vh, ToolKernelLoginPath); c["name"] != "unrouted" || endpointCount(c) != 0 {
		t.Errorf("a plain session's identity host reaches cluster %v, want unrouted with no endpoints", c["name"])
	}
}

// The callback host's redirect routes are the only routes anywhere that
// switch ext_authz off, and they never reach an upstream. Every route on a
// tool or identity host keeps the check with its context extensions.
func TestRenderGatewayRoutes_ExtAuthzDisabledOnlyOnCallbackRedirects(t *testing.T) {
	d, _ := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{identityTool(testToolA), tool(testToolB), identityTool(testToolC)})
	disabled := 0
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		for _, r := range vh["routes"].([]any) {
			r := r.(map[string]any)
			filters, _ := r["typed_per_filter_config"].(map[string]any)
			authz, _ := filters["envoy.filters.http.ext_authz"].(map[string]any)
			if _, off := authz["disabled"]; !off {
				name := vh["name"].(string)
				if (strings.HasPrefix(name, "t-") || strings.HasPrefix(name, "k-")) && authz["check_settings"] == nil {
					t.Errorf("tool host %v route %v has no ext_authz check settings", vh["name"], r["match"])
				}
				continue
			}
			disabled++
			if vh["name"] != "tools-callback" {
				t.Errorf("virtual host %v disables ext_authz on route %v", vh["name"], r["match"])
			}
			_, toUpstream := r["route"]
			_, direct := r["direct_response"]
			if toUpstream || direct || r["redirect"] == nil {
				t.Errorf("route %v disables ext_authz but is not only a redirect: %#v", r["match"], r)
			}
		}
	}
	if disabled != 2 {
		t.Errorf("%d routes disable ext_authz, want one per identity session (2)", disabled)
	}
}

func TestRenderGatewayRoutes_IdentityToolOrder(t *testing.T) {
	ups := []WarehouseUpstream{upstream(testWarehouseA)}
	tools := []ToolUpstream{identityTool(testToolC), tool(testToolB), identityTool(testToolA)}
	original := slices.Clone(tools)
	d, first := renderTools(t, ups, testCatalog(), tools)
	_, second := renderTools(t, ups, testCatalog(), []ToolUpstream{tools[1], tools[2], tools[0]})
	if !bytes.Equal(first.RDS, second.RDS) || !bytes.Equal(first.CDS, second.CDS) {
		t.Error("the same identity sessions in a different order rendered different bytes")
	}
	if !slices.Equal(tools, original) {
		t.Error("RenderGatewayRoutes reordered the caller's tool slice")
	}
	vhs := d.virtualHosts(t)
	wantVH := []string{"wh-" + testWarehouseA, "catalog", "t-" + testToolA, "k-" + testToolA, "t-" + testToolB, "t-" + testToolC, "k-" + testToolC, "tools-callback"}
	if got := names(vhs); !reflect.DeepEqual(got, wantVH) {
		t.Fatalf("virtual hosts = %v, want %v", got, wantVH)
	}
	if got, want := vhs[7], wantCallbackVirtualHost(testToolA, testToolC); !reflect.DeepEqual(got, want) {
		t.Errorf("callback host =\n%#v\nwant\n%#v", got, want)
	}
	wantClusters := []string{"wh-" + testWarehouseA, "catalog", "t-" + testToolA, "k-" + testToolA, "t-" + testToolB, "t-" + testToolC, "k-" + testToolC}
	if got := names(d.clusters(t)); !reflect.DeepEqual(got, wantClusters) {
		t.Errorf("clusters = %v, want %v", got, wantClusters)
	}

	_, without := renderTools(t, ups, testCatalog(), []ToolUpstream{tool(testToolC), tool(testToolB), tool(testToolA)})
	if versionOf(t, first.RDS) == versionOf(t, without.RDS) || versionOf(t, first.CDS) == versionOf(t, without.CDS) {
		t.Error("adding identity ports kept the same version_info")
	}
}

func TestRenderGatewayRoutes_IdentityToolSkips(t *testing.T) {
	withPorts := func(u ToolUpstream, port, identityPort int) ToolUpstream {
		u.Port, u.IdentityPort = port, identityPort
		return u
	}
	withSub := func(u ToolUpstream, sub string) ToolUpstream { u.OwnerSub = sub; return u }
	cases := []struct {
		name string
		bad  ToolUpstream
	}{
		{name: "an identity port out of range", bad: withPorts(tool("bigid"), 8888, 65536)},
		{name: "a negative identity port", bad: withPorts(tool("negid"), 8888, -1)},
		{name: "a valid identity port on a session without an owner", bad: withSub(identityTool("nosub"), "")},
		{name: "a valid identity port on a session without a tool port", bad: withPorts(tool("noport"), 0, testIdentityPort)},
		{name: "a session ID too long for k- to fit one label", bad: identityTool(strings.Repeat("b", 62))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, out := renderTools(t, nil, nil, []ToolUpstream{tc.bad, identityTool(testToolA)})
			if want := []string{tc.bad.SessionID}; !reflect.DeepEqual(out.SkippedTools, want) {
				t.Errorf("SkippedTools = %q, want %q", out.SkippedTools, want)
			}
			u := identityTool(testToolA)
			want := []any{wantIdentityToolVirtualHost(u), wantIdentityVirtualHost(u), wantCallbackVirtualHost(testToolA)}
			if got := d.virtualHosts(t); !reflect.DeepEqual(got, want) {
				t.Errorf("virtual hosts =\n%#v\nwant only the valid session, its identity host and its callback", got)
			}
			if got, want := names(d.clusters(t)), []string{"t-" + testToolA, "k-" + testToolA}; !reflect.DeepEqual(got, want) {
				t.Errorf("clusters = %v, want %v", got, want)
			}
		})
	}
}

func TestRenderGatewayRoutes_IdentitySessionIDOfSixtyOneCharactersFits(t *testing.T) {
	sid := strings.Repeat("a", 61)
	d, out := renderTools(t, nil, nil, []ToolUpstream{identityTool(sid)})
	if out.SkippedTools != nil {
		t.Errorf("SkippedTools = %q, want none", out.SkippedTools)
	}
	if got, want := names(d.virtualHosts(t)), []string{"t-" + sid, "k-" + sid, "tools-callback"}; !reflect.DeepEqual(got, want) {
		t.Errorf("virtual hosts = %v, want %v", got, want)
	}
}

// On an identity session's tool host every path reaches the tool, the
// kernel's paths included: the identity container is reachable on its own
// host alone, whose origin no user content shares.
func TestRenderGatewayRoutes_NoKernelRouteOnTheToolHost(t *testing.T) {
	u := identityTool(testToolA)
	d, _ := renderTools(t, nil, nil, []ToolUpstream{u})
	vh := resolveHost(t, d, "t-"+u.SessionID+"."+testGatewayDomain)
	routes := vh["routes"].([]any)
	if len(routes) != 1 {
		t.Fatalf("identity session's tool host has %d routes, want 1", len(routes))
	}
	if got := routes[0].(map[string]any)["match"]; !reflect.DeepEqual(got, map[string]any{"prefix": "/"}) {
		t.Errorf("tool host route match = %v, want prefix /", got)
	}
	for _, path := range []string{ToolKernelLoginPath, ToolKernelCallbackPath, ToolKernelPathPrefix + "healthz", "/", "/ws/kernel"} {
		if got := clusterFor(t, d, vh, path); !reflect.DeepEqual(got, wantToolCluster(u)) {
			t.Errorf("GET %s on the tool host reaches cluster %v, want the tool's", path, got["name"])
		}
	}
}

// On an identity host every path reaches the identity container. The exact
// kernel status, for GET and the preflight only, is the status route; the
// exact kernel callback is the cookie-only route; the exact popup login is
// the route that redeems a sign-in code onto itself; everything else, any
// other method on the status and anything after the exact paths included,
// is the route that redeems a sign-in code onto the login.
func TestRenderGatewayRoutes_IdentityHostRoutes(t *testing.T) {
	u := identityTool(testToolA)
	d, _ := renderTools(t, nil, nil, []ToolUpstream{u})
	vh := resolveHost(t, d, "k-"+u.SessionID+"."+testGatewayDomain)
	if vh["name"] != "k-"+u.SessionID {
		t.Fatalf("identity host resolves to %v", vh["name"])
	}
	want := wantIdentityVirtualHost(u)["routes"].([]any)
	cases := []struct {
		method string
		path   string
		route  any
	}{
		{method: "GET", path: ToolKernelStatusPath, route: want[0]},
		{method: "OPTIONS", path: ToolKernelStatusPath, route: want[0]},
		{method: "POST", path: ToolKernelStatusPath, route: want[3]},
		{method: "DELETE", path: ToolKernelStatusPath, route: want[3]},
		{method: "HEAD", path: ToolKernelStatusPath, route: want[3]},
		{method: "GET", path: ToolKernelStatusPath + "/", route: want[3]},
		{method: "GET", path: ToolKernelCallbackPath, route: want[1]},
		{method: "GET", path: ToolKernelPopupLoginPath, route: want[2]},
		{method: "GET", path: ToolKernelPopupLoginPath + "/", route: want[3]},
		{method: "GET", path: ToolKernelLoginPath, route: want[3]},
		{method: "GET", path: ToolKernelCallbackPath + "/", route: want[3]},
		{method: "GET", path: ToolKernelCallbackPath + "x", route: want[3]},
		{method: "GET", path: ToolKernelPathPrefix + "healthz", route: want[3]},
		{method: "GET", path: "/", route: want[3]},
		{method: "GET", path: "/ws/kernel", route: want[3]},
	}
	for _, tc := range cases {
		got := routeFor(vh["routes"].([]any), tc.method, tc.path)
		if !reflect.DeepEqual(got, tc.route) {
			t.Errorf("%s %s on the identity host matches\n%#v\nwant\n%#v", tc.method, tc.path, got, tc.route)
		}
		if got := clusterFor(t, d, vh, tc.path); !reflect.DeepEqual(got, wantIdentityCluster(u)) {
			t.Errorf("GET %s on the identity host reaches cluster %v, want the identity's", tc.path, got["name"])
		}
	}
}

// Every sibling tool host serves another user's code, so each tool session's
// hosts refuse framing by any other origin: a tool host may be framed only
// by itself and the workspace, an identity host by nothing. No other virtual host gains a frame
// header: the warehouses, the catalog and the default keep their
// behaviour, and the callback host only redirects.
func TestRenderGatewayRoutes_ToolHostsRefuseFraming(t *testing.T) {
	d, _ := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{identityTool(testToolA), tool(testToolB), identityTool(testToolC)})
	framed := map[string]int{}
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		name := vh["name"].(string)
		got, ok := vh["response_headers_to_add"]
		var want any
		switch {
		case strings.HasPrefix(name, "t-"):
			want = wantToolFrameHeaders()
		case strings.HasPrefix(name, "k-"):
			want = wantIdentityFrameHeaders()
		default:
			if ok {
				t.Errorf("virtual host %s adds response headers %#v, want none", name, got)
			}
			continue
		}
		framed[name[:2]]++
		if !reflect.DeepEqual(got, want) {
			t.Errorf("virtual host %s response_headers_to_add =\n%#v\nwant\n%#v", name, got, want)
		}
	}
	if want := map[string]int{"t-": 3, "k-": 2}; !reflect.DeepEqual(framed, want) {
		t.Errorf("framed virtual hosts by prefix = %v, want %v", framed, want)
	}
}

// The origin that may frame a tool host is the configured workspace origin,
// whatever it is, and never the workspace's whole domain: rendered with
// another origin, the tool host's policy names that one exactly, and the
// identity host still refuses framing altogether.
func TestRenderGatewayRoutes_ToolHostFramedByTheConfiguredWorkspaceOrigin(t *testing.T) {
	const origin = "http://ws-7.localhost"
	out, err := RenderGatewayRoutes(testGatewayDomain, origin,
		[]WarehouseUpstream{upstream(testWarehouseA)}, GatewayServices{Catalog: testCatalog()}, []ToolUpstream{identityTool(testToolA)})
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	want := map[string]any{
		"t-" + testToolA: wantFrameHeaders("frame-ancestors 'self' "+origin, "SAMEORIGIN"),
		"k-" + testToolA: wantIdentityFrameHeaders(),
	}
	for _, vh := range decodeRender(t, out).allVirtualHosts(t) {
		vh := vh.(map[string]any)
		name := vh["name"].(string)
		w, ok := want[name]
		if !ok {
			continue
		}
		delete(want, name)
		if got := vh["response_headers_to_add"]; !reflect.DeepEqual(got, w) {
			t.Errorf("virtual host %s response_headers_to_add =\n%#v\nwant\n%#v", name, got, w)
		}
	}
	if len(want) > 0 {
		t.Errorf("virtual hosts not rendered: %v", want)
	}
}

// Only the tool route holds a websocket open, so only it caps how long a
// stream lasts: at the deadline the verifier names, never more than the
// session's maximum age. The identity host's routes have a request timeout
// instead.
func TestRenderGatewayRoutes_MaxStreamDurationOnlyOnTheToolRoute(t *testing.T) {
	d, _ := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{identityTool(testToolA), tool(testToolB)})
	var capped []string
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		for _, r := range vh["routes"].([]any) {
			action, _ := r.(map[string]any)["route"].(map[string]any)
			got, ok := action["max_stream_duration"]
			if !ok {
				continue
			}
			capped = append(capped, vh["name"].(string))
			if want := wantToolMaxStreamDuration(); !reflect.DeepEqual(got, want) {
				t.Errorf("virtual host %v max_stream_duration = %#v, want %#v", vh["name"], got, want)
			}
		}
	}
	if want := []string{"t-" + testToolA, "t-" + testToolB}; !slices.Equal(capped, want) {
		t.Errorf("routes with max_stream_duration on %v, want only the tool routes %v", capped, want)
	}
}

// The verifier names a stream's deadline in a header that is Envoy's alone:
// every ext_authz-checked route of a tool session strips it before the
// upstream sees it, and no other route does. The callback host's redirects
// reach no upstream and run no check, and the warehouse, catalog and
// default routes are untouched.
func TestRenderGatewayRoutes_StreamDeadlineStrippedOnToolSessionRoutes(t *testing.T) {
	if GatewayToolStreamDeadlineHeader != "grpc-timeout" {
		t.Fatalf("stream deadline header = %q, Envoy reads grpc-timeout", GatewayToolStreamDeadlineHeader)
	}
	d, _ := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{identityTool(testToolA), tool(testToolB)})
	stripped := map[string]int{}
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		name := vh["name"].(string)
		for _, r := range vh["routes"].([]any) {
			got, ok := r.(map[string]any)["request_headers_to_remove"]
			if !ok || !slices.Contains(got.([]any), any(GatewayToolStreamDeadlineHeader)) {
				continue
			}
			stripped[name]++
			if want := []any{GatewayToolStreamDeadlineHeader}; !reflect.DeepEqual(got, want) {
				t.Errorf("virtual host %s request_headers_to_remove = %#v, want %#v", name, got, want)
			}
		}
	}
	want := map[string]int{"t-" + testToolA: 1, "k-" + testToolA: 4, "t-" + testToolB: 1}
	if !reflect.DeepEqual(stripped, want) {
		t.Errorf("routes stripping %s by virtual host = %v, want %v", GatewayToolStreamDeadlineHeader, stripped, want)
	}
}

// The gateway's ext_authz filter clears the route cache after an allow that
// changes a header, so the route is resolved again with the verifier's
// headers in place. That leaves every request on the route it first matched
// only while no route matches on a header the verifier can set or remove:
// matching on :method alone is safe, since the verifier never changes it.
func TestRenderGatewayRoutes_RoutesMatchOnNoHeaderButMethod(t *testing.T) {
	d, _ := renderTools(t,
		[]WarehouseUpstream{upstream(testWarehouseA)}, testCatalog(),
		[]ToolUpstream{identityTool(testToolA), tool(testToolB)})
	methodMatchers := 0
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		for _, r := range vh["routes"].([]any) {
			match, _ := r.(map[string]any)["match"].(map[string]any)
			headers, _ := match["headers"].([]any)
			for _, h := range headers {
				name := h.(map[string]any)["name"]
				if name != ":method" {
					t.Errorf("virtual host %s has a route matching on header %v", vh["name"], name)
					continue
				}
				methodMatchers++
			}
		}
	}
	if methodMatchers == 0 {
		t.Fatal("no route matches on :method; the walk saw no header matchers at all")
	}
}

func TestGatewayDuration(t *testing.T) {
	cases := map[time.Duration]string{
		0:                            "0s",
		30 * time.Second:             "30s",
		GatewayToolIdleTimeout:       "3600s",
		GatewayToolMaxStreamDuration: "43200s",
	}
	for d, want := range cases {
		if got := gatewayDuration(d); got != want {
			t.Errorf("gatewayDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

// Every CORS policy the gateway renders lets the workspace read
// Retry-After. A subject over its proof quota (429) or a warming replay
// store (503) is denied on any host that takes a DPoP proof, and without
// the header exposed a browser script sees the denial but not how long to
// wait, so it retries into the same denial.
func TestRenderGatewayRoutes_EveryCORSPolicyExposesRetryAfter(t *testing.T) {
	d := renderWithServices(t,
		[]WarehouseUpstream{upstream(testWarehouseA), upstream(testWarehouseB)},
		GatewayServices{Catalog: testCatalog(), QueryLog: testQueryLog()},
		[]ToolUpstream{identityTool(testToolA), tool(testToolB)})
	var seen []string
	check := func(where string, cfg any) {
		filters, _ := cfg.(map[string]any)
		cors, ok := filters["envoy.filters.http.cors"].(map[string]any)
		if !ok {
			return
		}
		seen = append(seen, where)
		exposed, _ := cors["expose_headers"].(string)
		if !slices.Contains(strings.Split(exposed, ", "), "retry-after") {
			t.Errorf("%s CORS policy exposes %q, want retry-after among them", where, exposed)
		}
	}
	for _, vh := range d.allVirtualHosts(t) {
		vh := vh.(map[string]any)
		name := vh["name"].(string)
		check(name, vh["typed_per_filter_config"])
		for _, r := range vh["routes"].([]any) {
			match := r.(map[string]any)["match"].(map[string]any)
			path, _ := match["path"].(string)
			if path == "" {
				path, _ = match["prefix"].(string)
			}
			check(name+" "+path, r.(map[string]any)["typed_per_filter_config"])
		}
	}
	want := []string{
		"wh-" + testWarehouseA, "wh-" + testWarehouseB, "catalog", "query-log",
		"k-" + testToolA + " " + ToolKernelStatusPath, "default",
	}
	if !sameElements(seen, want) {
		t.Errorf("CORS policies found on %v, want %v", seen, want)
	}
}

func sameElements(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
