package domain

import (
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gateway "github.com/allodium-co/dataplane/internal/domain"
)

const (
	toolSID          = "s1"
	toolOwner        = "user-42"
	toolHost         = "t-s1.dp.example.com"
	toolIdentityHost = "k-s1.dp.example.com"
	// toolLandingURL is the landing URL the route renderer sends on the tool
	// route of session s1 under dp.example.com.
	toolLandingURL = "https://" + toolIdentityHost + "/_allodium/kernel/login"
)

// Valid-shaped tokens: 43 base64url characters, as 32 random bytes encode.
var (
	toolCode   = strings.Repeat("c", 42) + "_"
	toolCookie = strings.Repeat("k", 42) + "-"
)

func toolRequest(mod func(r *Request)) Request {
	r := Request{
		Method:        "GET",
		Host:          toolHost,
		Path:          "/",
		Cookie:        ToolCookieName + "=" + toolCookie,
		ToolSessionID: toolSID,
		ToolOwnerSub:  toolOwner,
	}
	if mod != nil {
		mod(&r)
	}
	return r
}

func TestValidToolSessionIDMatchesTheRouteRenderer(t *testing.T) {
	for _, id := range []string{
		"", "s1", "a", "0", "abc-123", "-a", "a-", "A", "a_b", "a.b", "a b", "ä",
		strings.Repeat("a", 61), strings.Repeat("a", 62), strings.Repeat("a", 63),
	} {
		if got, want := ValidToolSessionID(id), gateway.ValidGatewayToolSessionID(id); got != want {
			t.Errorf("ValidToolSessionID(%q) = %v, route renderer says %v", id, got, want)
		}
	}
}

func TestIsToolRequest(t *testing.T) {
	cases := []struct {
		name string
		req  Request
		want bool
	}{
		{name: "tool route", req: toolRequest(nil), want: true},
		{name: "t- host without extensions", req: Request{Host: "t-s1.dp.example.com"}, want: true},
		{name: "upper-case T- host", req: Request{Host: "T-S1.dp.example.com"}, want: true},
		{name: "t- host with port", req: Request{Host: "t-s1:443"}, want: true},
		{name: "owner extension alone", req: Request{Host: testHost, ToolOwnerSub: "u"}, want: true},
		{name: "session extension alone", req: Request{Host: testHost, ToolSessionID: "s"}, want: true},
		{name: "landing path extension alone", req: Request{Host: testHost, ToolLandingPath: "/x"}, want: true},
		{name: "landing URL extension alone", req: Request{Host: testHost, ToolLandingURL: "https://x"}, want: true},
		{name: "cookie-only extension alone", req: Request{Host: testHost, ToolCookieOnly: true}, want: true},
		{name: "k- host without extensions", req: Request{Host: "k-s1.dp.example.com"}, want: true},
		{name: "upper-case K- host", req: Request{Host: "K-S1.dp.example.com"}, want: true},
		{name: "k- host with port", req: Request{Host: "k-s1:443"}, want: true},
		{name: "warehouse", req: Request{Host: testHost}},
		{name: "t- deeper in the host", req: Request{Host: "catalog.t-corp.example.com"}},
		{name: "k- deeper in the host", req: Request{Host: "catalog.k-corp.example.com"}},
		{name: "first label ends in t-", req: Request{Host: "at-1.example.com"}},
		{name: "first label ends in k-", req: Request{Host: "ak-1.example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsToolRequest(tc.req); got != tc.want {
				t.Fatalf("IsToolRequest = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestToolHostPrefixesMatchTheRouteRenderer(t *testing.T) {
	if toolIdentityHostPrefix != gateway.ToolIdentityHostPrefix {
		t.Fatalf("identity host prefix = %q, route renderer uses %q", toolIdentityHostPrefix, gateway.ToolIdentityHostPrefix)
	}
}

// The verifier checks a session only when a stream opens, so the route's
// stream limits are what end a websocket the session no longer covers: a
// silent one at the idle expiry, any one at the maximum age at the latest.
func TestToolSessionLifetimesMatchTheRouteRenderer(t *testing.T) {
	if ToolSessionIdle != gateway.GatewayToolIdleTimeout {
		t.Errorf("session idle expiry = %v, route renderer's idle timeout is %v", ToolSessionIdle, gateway.GatewayToolIdleTimeout)
	}
	if ToolSessionMaxAge != gateway.GatewayToolMaxStreamDuration {
		t.Errorf("session maximum age = %v, route renderer's max stream duration is %v", ToolSessionMaxAge, gateway.GatewayToolMaxStreamDuration)
	}
}

// The verifier names each allowed stream's deadline in a header the tool
// route reads as one, capped at the route's grpc_timeout_header_max: the
// name must be the one the route renderer strips, and the cap the session's
// maximum age, the most the verifier ever names.
func TestToolStreamDeadlineMatchesTheRouteRenderer(t *testing.T) {
	if ToolStreamDeadlineHeader != gateway.GatewayToolStreamDeadlineHeader {
		t.Errorf("stream deadline header = %q, route renderer uses %q", ToolStreamDeadlineHeader, gateway.GatewayToolStreamDeadlineHeader)
	}
	out, err := gateway.RenderGatewayRoutes("dp.example.com", "https://app.example.com", nil, nil,
		[]gateway.ToolUpstream{{SessionID: toolSID, OwnerSub: toolOwner, Host: "nb.tools.svc.cluster.local", Port: 8888}})
	if err != nil {
		t.Fatalf("RenderGatewayRoutes: %v", err)
	}
	want := `"grpc_timeout_header_max":"` + strconv.FormatInt(int64(ToolSessionMaxAge/time.Second), 10) + `s"`
	if !strings.Contains(strings.Join(strings.Fields(string(out.RDS)), ""), want) {
		t.Errorf("rendered routes do not carry %s:\n%s", want, out.RDS)
	}
}

func TestPrecheckTool(t *testing.T) {
	sameOrigin := "https://" + toolHost
	identityOrigin := "https://" + toolIdentityHost
	cases := []struct {
		name string
		req  func(r *Request)
		want Reason
	}{
		{name: "GET without origin"},
		{name: "HEAD without origin", req: func(r *Request) { r.Method = "HEAD" }},
		{name: "OPTIONS without origin", req: func(r *Request) { r.Method = "OPTIONS" }},
		{name: "GET with a foreign origin", req: func(r *Request) { r.Origin = "https://evil.example.com" }},
		{name: "upper-case host", req: func(r *Request) { r.Host = "T-S1.dp.example.com" }},
		{name: "POST from the tool's origin", req: func(r *Request) { r.Method, r.Origin = "POST", sameOrigin }},
		{name: "websocket from the tool's origin", req: func(r *Request) { r.Upgrade, r.Origin = "websocket", sameOrigin }},

		{name: "POST without origin", req: func(r *Request) { r.Method = "POST" }, want: ReasonToolOriginMismatch},
		{name: "PUT without origin", req: func(r *Request) { r.Method = "PUT" }, want: ReasonToolOriginMismatch},
		{name: "DELETE from the workspace", req: func(r *Request) { r.Method, r.Origin = "DELETE", testOrigin }, want: ReasonToolOriginMismatch},
		{name: "lower-case get is not safe", req: func(r *Request) { r.Method = "get" }, want: ReasonToolOriginMismatch},
		{name: "POST from another tool host", req: func(r *Request) { r.Method, r.Origin = "POST", "https://t-s2.dp.example.com" }, want: ReasonToolOriginMismatch},
		{name: "POST from http", req: func(r *Request) { r.Method, r.Origin = "POST", "http://"+toolHost }, want: ReasonToolOriginMismatch},
		{name: "POST with null origin", req: func(r *Request) { r.Method, r.Origin = "POST", "null" }, want: ReasonToolOriginMismatch},
		{name: "websocket without origin", req: func(r *Request) { r.Upgrade = "websocket" }, want: ReasonToolOriginMismatch},
		{name: "WebSocket in any case", req: func(r *Request) { r.Upgrade = "WebSocket" }, want: ReasonToolOriginMismatch},
		{name: "websocket from elsewhere", req: func(r *Request) { r.Upgrade, r.Origin = "websocket", "https://evil.example.com" }, want: ReasonToolOriginMismatch},

		{name: "no extensions", req: func(r *Request) { r.ToolSessionID, r.ToolOwnerSub = "", "" }, want: ReasonToolNotRouted},
		{name: "owner without session", req: func(r *Request) { r.ToolSessionID = "" }, want: ReasonToolNotRouted},
		{name: "session without owner", req: func(r *Request) { r.ToolOwnerSub = "" }, want: ReasonToolOwnerMissing},
		{name: "session ID not a label", req: func(r *Request) { r.ToolSessionID = "S1" }, want: ReasonToolSessionIDBad},
		{name: "host of another session", req: func(r *Request) { r.Host = "t-s2.dp.example.com" }, want: ReasonToolHostMismatch},
		{name: "host whose sid only starts the same", req: func(r *Request) { r.Host = "t-s12.dp.example.com" }, want: ReasonToolHostMismatch},
		{name: "warehouse host", req: func(r *Request) { r.Host = testHost }, want: ReasonToolHostMismatch},
		{name: "landing path on a route without a session", req: func(r *Request) { r.ToolSessionID, r.ToolLandingPath = "", toolLanding }, want: ReasonToolNotRouted},
		{name: "bad landing path", req: func(r *Request) { r.ToolLandingPath = "//evil.example.com/" }, want: ReasonToolLandingPathBad},

		{name: "the session's identity host", req: func(r *Request) { r.Host = toolIdentityHost }},
		{name: "upper-case identity host", req: func(r *Request) { r.Host = "K-S1.dp.example.com" }},
		{name: "POST on the identity host from its origin", req: func(r *Request) { r.Host, r.Method, r.Origin = toolIdentityHost, "POST", identityOrigin }},
		{name: "POST on the identity host from the tool's origin", req: func(r *Request) { r.Host, r.Method, r.Origin = toolIdentityHost, "POST", sameOrigin }, want: ReasonToolOriginMismatch},
		{name: "POST on the tool host from the identity host's origin", req: func(r *Request) { r.Method, r.Origin = "POST", identityOrigin }, want: ReasonToolOriginMismatch},
		{name: "identity host of another session", req: func(r *Request) { r.Host = "k-s2.dp.example.com" }, want: ReasonToolHostMismatch},
		{name: "identity host whose sid only starts the same", req: func(r *Request) { r.Host = "k-s12.dp.example.com" }, want: ReasonToolHostMismatch},
		{name: "another prefix before the sid", req: func(r *Request) { r.Host = "x-s1.dp.example.com" }, want: ReasonToolHostMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			route, err := PrecheckTool(toolRequest(tc.req))
			wantReason(t, err, tc.want)
			if tc.want == "" && route != (ToolRoute{SessionID: toolSID, OwnerSub: toolOwner}) {
				t.Fatalf("route = %+v", route)
			}
		})
	}
}

const toolLanding = "/_allodium/kernel/login"

func TestPrecheckTool_CarriesTheLandingPath(t *testing.T) {
	if toolLanding != gateway.ToolKernelLoginPath {
		t.Fatalf("test landing path %q is not the one the route renderer sends, %q", toolLanding, gateway.ToolKernelLoginPath)
	}
	route, err := PrecheckTool(toolRequest(func(r *Request) { r.ToolLandingPath = toolLanding }))
	if err != nil {
		t.Fatalf("PrecheckTool: %v", err)
	}
	if want := (ToolRoute{SessionID: toolSID, OwnerSub: toolOwner, LandingPath: toolLanding}); route != want {
		t.Fatalf("route = %+v, want %+v", route, want)
	}
}

// A landing path ends up in a Location header after "https://<tool host>",
// so anything but a plain absolute path could send the browser elsewhere or
// split the header. Every such path fails the route closed.
func TestPrecheckTool_LandingPath(t *testing.T) {
	cases := []struct {
		path string
		ok   bool
	}{
		{path: gateway.ToolKernelLoginPath, ok: true},
		{path: "/", ok: true},
		{path: "/a/b/", ok: true},
		{path: "/a//b", ok: true},
		{path: "/a.b/..c/c../.x/~u/-_!$&'()*+,;=:@", ok: true},

		{path: "relative"},
		{path: "//evil.example.com/"},
		{path: "//"},
		{path: "/\\evil.example.com"},
		{path: "\\\\evil.example.com"},
		{path: "/login?next=https://evil.example.com"},
		{path: "/login#x"},
		{path: "/a/../b"},
		{path: "/.."},
		{path: "/a/./b"},
		{path: "/."},
		{path: "/%2e%2e/x"},
		{path: "/a%2Fb"},
		{path: "/a b"},
		{path: "/a\r\nset-cookie: x=y"},
		{path: "/a\tb"},
		{path: "/ä"},
		{path: "/a\"b"},
		{path: "/a<b>"},
		{path: "https://evil.example.com/"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			_, err := PrecheckTool(toolRequest(func(r *Request) { r.ToolLandingPath = tc.path }))
			if tc.ok {
				wantReason(t, err, "")
				return
			}
			wantReason(t, err, ReasonToolLandingPathBad)
			if d := ToolDeny(err); d.Status != 403 || d.Reason != ReasonToolAccessDenied || d.Cause != ReasonToolLandingPathBad {
				t.Errorf("ToolDeny = status %d reason %q cause %q, want the generic 403 with the landing path cause", d.Status, d.Reason, d.Cause)
			}
		})
	}
}

func TestPrecheckTool_CarriesTheLandingURL(t *testing.T) {
	if want := "https://" + gateway.ToolIdentityHostPrefix + toolSID + ".dp.example.com" + gateway.ToolKernelLoginPath; toolLandingURL != want {
		t.Fatalf("test landing URL %q is not the one the route renderer sends, %q", toolLandingURL, want)
	}
	route, err := PrecheckTool(toolRequest(func(r *Request) { r.ToolLandingURL = toolLandingURL }))
	if err != nil {
		t.Fatalf("PrecheckTool: %v", err)
	}
	if want := (ToolRoute{SessionID: toolSID, OwnerSub: toolOwner, LandingURL: toolLandingURL}); route != want {
		t.Fatalf("route = %+v, want %+v", route, want)
	}
}

// A landing URL ends up as a Location header with a fresh sign-in code
// appended, so it must name exactly a page on the route's own session's
// identity host under the request's domain. Anything else fails the route
// closed, with the generic 403.
func TestPrecheckTool_LandingURL(t *testing.T) {
	cases := []struct {
		name string
		host string // the request's Host, toolHost when empty
		url  string
		ok   bool
	}{
		{name: "the session's identity host login", url: toolLandingURL, ok: true},
		{name: "another path on the identity host", url: "https://" + toolIdentityHost + "/a/b", ok: true},
		{name: "the identity host's root", url: "https://" + toolIdentityHost + "/", ok: true},
		{name: "upper-case request host", host: "T-S1.DP.EXAMPLE.COM", url: toolLandingURL, ok: true},

		{name: "http", url: "http://" + toolIdentityHost + toolLanding},
		{name: "upper-case scheme", url: "HTTPS://" + toolIdentityHost + toolLanding},
		{name: "scheme-relative", url: "//" + toolIdentityHost + toolLanding},
		{name: "a path alone", url: toolLanding},
		{name: "another session's identity host", url: "https://k-s2.dp.example.com" + toolLanding},
		{name: "a sid that only starts the same", url: "https://k-s12.dp.example.com" + toolLanding},
		{name: "the tool host itself", url: "https://" + toolHost + toolLanding},
		{name: "another domain", url: "https://k-s1.evil.example.com" + toolLanding},
		{name: "the domain as a prefix of another", url: "https://k-s1.dp.example.com.evil.example" + toolLanding},
		{name: "a parent of the domain", url: "https://k-s1.example.com" + toolLanding},
		{name: "upper-case identity host", url: "https://K-S1.dp.example.com" + toolLanding},
		{name: "a port", url: "https://" + toolIdentityHost + ":443" + toolLanding},
		{name: "user info", url: "https://u@" + toolIdentityHost + toolLanding},
		{name: "user info naming the identity host", url: "https://" + toolIdentityHost + "@evil.example.com" + toolLanding},
		{name: "a query", url: toolLandingURL + "?next=https://evil.example.com"},
		{name: "an empty query", url: toolLandingURL + "?"},
		{name: "a fragment", url: toolLandingURL + "#x"},
		{name: "no path", url: "https://" + toolIdentityHost},
		{name: "a protocol-relative path", url: "https://" + toolIdentityHost + "//evil.example.com/"},
		{name: "a dot segment", url: "https://" + toolIdentityHost + "/a/../b"},
		{name: "percent-encoding", url: "https://" + toolIdentityHost + "/%2e%2e/x"},
		{name: "a header split", url: toolLandingURL + "\r\nset-cookie: x=y"},
		{name: "a backslash", url: "https://" + toolIdentityHost + "\\evil.example.com/"},
		{name: "a request host with a port", host: toolHost + ":443", url: toolLandingURL},
		{name: "a request host with an empty domain", host: "t-s1.", url: "https://k-s1." + toolLanding},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PrecheckTool(toolRequest(func(r *Request) {
				r.ToolLandingURL = tc.url
				if tc.host != "" {
					r.Host = tc.host
				}
			}))
			if tc.ok {
				wantReason(t, err, "")
				return
			}
			wantReason(t, err, ReasonToolLandingURLBad)
			if d := ToolDeny(err); d.Status != 403 || d.Reason != ReasonToolAccessDenied || d.Cause != ReasonToolLandingURLBad {
				t.Errorf("ToolDeny = status %d reason %q cause %q, want the generic 403 with the landing URL cause", d.Status, d.Reason, d.Cause)
			}
		})
	}
}

// A route carries at most one landing: the path for the host it serves, or
// the URL of another. Both at once is a route the renderer never writes.
func TestPrecheckTool_BothLandingKeysFailClosed(t *testing.T) {
	_, err := PrecheckTool(toolRequest(func(r *Request) {
		r.ToolLandingPath, r.ToolLandingURL = toolLanding, toolLandingURL
	}))
	wantReason(t, err, ReasonToolLandingURLBad)
	if d := ToolDeny(err); d.Status != 403 || d.Reason != ReasonToolAccessDenied {
		t.Errorf("ToolDeny = %+v, want the generic 403", d)
	}
}

// On a route with a landing URL a redeemed code goes to that URL, chained,
// whatever path and query it arrived with. The checks on the code and its
// request are the same as without one.
func TestParseToolSignIn_LandingURL(t *testing.T) {
	route := ToolRoute{SessionID: toolSID, OwnerSub: toolOwner, LandingURL: toolLandingURL}
	cases := []struct {
		name   string
		path   string
		method string
		found  bool
		want   Reason
	}{
		{name: "no code", path: "/nb?file=a.py"},
		{name: "code at the root", path: "/?__allodium_code=" + toolCode, found: true},
		{name: "original path and query dropped", path: "/nb/x?a=1&__allodium_code=" + toolCode + "&b=2", found: true},
		{name: "protocol-relative path dropped", path: "//evil.example.com/?__allodium_code=" + toolCode, found: true},
		{name: "malformed code", path: "/?__allodium_code=abc", found: true, want: ReasonToolCodeMalformed},
		{name: "POST", path: "/?__allodium_code=" + toolCode, method: "POST", found: true, want: ReasonToolCodeMethod},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := toolRequest(func(r *Request) {
				r.Path, r.ToolLandingURL = tc.path, toolLandingURL
				if tc.method != "" {
					r.Method = tc.method
				}
			})
			s, found, err := ParseToolSignIn(req, route)
			wantReason(t, err, tc.want)
			if found != tc.found {
				t.Fatalf("found = %v, want %v", found, tc.found)
			}
			if want := (ToolSignIn{Code: toolCode, Location: toolLandingURL, Chain: true}); tc.want == "" && tc.found && s != want {
				t.Fatalf("sign-in = %+v, want %+v", s, want)
			}
		})
	}
}

// Only a landing URL chains: a landing path or none leaves the sign-in on
// the request's own host, where the cookie being set is enough.
func TestParseToolSignIn_ChainsOnlyToALandingURL(t *testing.T) {
	for name, route := range map[string]ToolRoute{
		"no landing":   {SessionID: toolSID, OwnerSub: toolOwner},
		"landing path": {SessionID: toolSID, OwnerSub: toolOwner, LandingPath: toolLanding},
	} {
		s, found, err := ParseToolSignIn(toolRequest(func(r *Request) { r.Path = "/?__allodium_code=" + toolCode }), route)
		if err != nil || !found || s.Chain {
			t.Errorf("%s: sign-in = %+v, found %v, err %v; want found and not chained", name, s, found, err)
		}
	}
}

func TestChainToolSignIn(t *testing.T) {
	next := strings.Repeat("n", 42) + "_"
	s := ToolSignIn{Code: toolCode, Location: toolLandingURL, Chain: true}
	got := ChainToolSignIn(s, next)
	if want := (ToolSignIn{Code: toolCode, Location: toolLandingURL + "?__allodium_code=" + next, Chain: true}); got != want {
		t.Fatalf("chained sign-in = %+v, want %+v", got, want)
	}
	if s.Location != toolLandingURL {
		t.Fatalf("ChainToolSignIn changed its argument: %+v", s)
	}
}

func TestParseToolSignIn(t *testing.T) {
	cases := []struct {
		name     string
		req      func(r *Request)
		found    bool
		location string
		want     Reason
	}{
		{name: "no query"},
		{name: "query without code", req: func(r *Request) { r.Path = "/nb?file=a.py" }},
		{name: "code-like key", req: func(r *Request) { r.Path = "/?codes=" + toolCode }},
		{name: "the tool's own code is not a sign-in", req: func(r *Request) { r.Path = "/oauth/callback?code=" + toolCode + "&state=s" }},
		{name: "the tool's own code on a POST is not a sign-in", req: func(r *Request) { r.Method, r.Path = "POST", "/?code=x" }},
		{name: "code alone", req: func(r *Request) { r.Path = "/?__allodium_code=" + toolCode }, found: true, location: "https://" + toolHost + "/"},
		{name: "the tool's own code is kept", req: func(r *Request) { r.Path = "/cb?code=abc&__allodium_code=" + toolCode + "&state=s" },
			found: true, location: "https://" + toolHost + "/cb?code=abc&state=s"},
		{name: "other params kept in order", req: func(r *Request) { r.Path = "/nb/x?a=1&__allodium_code=" + toolCode + "&b=2&a=3" },
			found: true, location: "https://" + toolHost + "/nb/x?a=1&b=2&a=3"},
		{name: "protocol-relative path stays on the host", req: func(r *Request) { r.Path = "//evil.example.com/?__allodium_code=" + toolCode },
			found: true, location: "https://" + toolHost + "//evil.example.com/"},

		{name: "two codes", req: func(r *Request) { r.Path = "/?__allodium_code=" + toolCode + "&__allodium_code=" + toolCode }, found: true, want: ReasonToolCodeMalformed},
		{name: "short code", req: func(r *Request) { r.Path = "/?__allodium_code=abc" }, found: true, want: ReasonToolCodeMalformed},
		{name: "empty code", req: func(r *Request) { r.Path = "/?__allodium_code" }, found: true, want: ReasonToolCodeMalformed},
		{name: "padded code", req: func(r *Request) { r.Path = "/?__allodium_code=" + toolCode[:42] + "=" }, found: true, want: ReasonToolCodeMalformed},
		{name: "path not absolute", req: func(r *Request) { r.Path = "?__allodium_code=" + toolCode }, found: true, want: ReasonToolCodeMalformed},
		{name: "POST", req: func(r *Request) { r.Method, r.Path = "POST", "/?__allodium_code="+toolCode }, found: true, want: ReasonToolCodeMethod},
		{name: "HEAD", req: func(r *Request) { r.Method, r.Path = "HEAD", "/?__allodium_code="+toolCode }, found: true, want: ReasonToolCodeMethod},
		{name: "websocket", req: func(r *Request) { r.Upgrade, r.Path = "websocket", "/?__allodium_code="+toolCode }, found: true, want: ReasonToolCodeMethod},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, found, err := ParseToolSignIn(toolRequest(tc.req), ToolRoute{SessionID: toolSID, OwnerSub: toolOwner})
			wantReason(t, err, tc.want)
			if found != tc.found {
				t.Fatalf("found = %v, want %v", found, tc.found)
			}
			if tc.want == "" && tc.found && (s.Code != toolCode || s.Location != tc.location) {
				t.Fatalf("sign-in = %+v, want code and location %q", s, tc.location)
			}
		})
	}
}

// A code in the legacy parameter is checked by the same rules as one in the
// namespaced parameter, and its redirect drops the legacy parameter alone.
// The namespaced parameter is never its business: the caller looks for that
// one first.
func TestParseLegacyToolSignIn(t *testing.T) {
	cases := []struct {
		name     string
		req      func(r *Request)
		found    bool
		location string
		want     Reason
	}{
		{name: "no query"},
		{name: "namespaced code only", req: func(r *Request) { r.Path = "/?__allodium_code=" + toolCode }},
		{name: "code alone", req: func(r *Request) { r.Path = "/?code=" + toolCode }, found: true, location: "https://" + toolHost + "/"},
		{name: "other params kept in order", req: func(r *Request) { r.Path = "/nb/x?a=1&code=" + toolCode + "&b=2" },
			found: true, location: "https://" + toolHost + "/nb/x?a=1&b=2"},

		{name: "two codes", req: func(r *Request) { r.Path = "/?code=" + toolCode + "&code=" + toolCode }, found: true, want: ReasonToolCodeMalformed},
		{name: "short code", req: func(r *Request) { r.Path = "/?code=abc" }, found: true, want: ReasonToolCodeMalformed},
		{name: "POST", req: func(r *Request) { r.Method, r.Path = "POST", "/?code="+toolCode }, found: true, want: ReasonToolCodeMethod},
		{name: "websocket", req: func(r *Request) { r.Upgrade, r.Path = "websocket", "/?code="+toolCode }, found: true, want: ReasonToolCodeMethod},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, found, err := ParseLegacyToolSignIn(toolRequest(tc.req), ToolRoute{SessionID: toolSID, OwnerSub: toolOwner})
			wantReason(t, err, tc.want)
			if found != tc.found {
				t.Fatalf("found = %v, want %v", found, tc.found)
			}
			if tc.want == "" && tc.found && (s.Code != toolCode || s.Location != tc.location) {
				t.Fatalf("sign-in = %+v, want code and location %q", s, tc.location)
			}
		})
	}
}

// A legacy code on a route with a landing URL chains like any other, and
// the chained code travels in the namespaced parameter.
func TestParseLegacyToolSignIn_Chains(t *testing.T) {
	route := ToolRoute{SessionID: toolSID, OwnerSub: toolOwner, LandingURL: toolLandingURL}
	s, found, err := ParseLegacyToolSignIn(toolRequest(func(r *Request) { r.Path = "/?code=" + toolCode }), route)
	if err != nil || !found {
		t.Fatalf("found %v, err %v; want found", found, err)
	}
	if want := (ToolSignIn{Code: toolCode, Location: toolLandingURL, Chain: true}); s != want {
		t.Fatalf("sign-in = %+v, want %+v", s, want)
	}
	next := strings.Repeat("n", 42) + "_"
	if got := ChainToolSignIn(s, next).Location; got != toolLandingURL+"?__allodium_code="+next {
		t.Fatalf("chained location = %q", got)
	}
}

// On a route with a landing path a redeemed code goes to that path on the
// tool host, whatever path and query it arrived with. The checks on the code
// and its request are the same as without one.
func TestParseToolSignIn_LandingPath(t *testing.T) {
	route := ToolRoute{SessionID: toolSID, OwnerSub: toolOwner, LandingPath: toolLanding}
	landing := "https://" + toolHost + toolLanding
	cases := []struct {
		name     string
		path     string
		method   string
		found    bool
		location string
		want     Reason
	}{
		{name: "no code", path: "/nb?file=a.py"},
		{name: "code at the root", path: "/?__allodium_code=" + toolCode, found: true, location: landing},
		{name: "original path and query dropped", path: "/nb/x?a=1&__allodium_code=" + toolCode + "&b=2", found: true, location: landing},
		{name: "protocol-relative path dropped", path: "//evil.example.com/?__allodium_code=" + toolCode, found: true, location: landing},
		{name: "malformed code", path: "/?__allodium_code=abc", found: true, want: ReasonToolCodeMalformed},
		{name: "POST", path: "/?__allodium_code=" + toolCode, method: "POST", found: true, want: ReasonToolCodeMethod},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := toolRequest(func(r *Request) {
				r.Path, r.ToolLandingPath = tc.path, toolLanding
				if tc.method != "" {
					r.Method = tc.method
				}
			})
			s, found, err := ParseToolSignIn(req, route)
			wantReason(t, err, tc.want)
			if found != tc.found {
				t.Fatalf("found = %v, want %v", found, tc.found)
			}
			if tc.want == "" && tc.found && (s.Code != toolCode || s.Location != tc.location) {
				t.Fatalf("sign-in = %+v, want code and location %q", s, tc.location)
			}
		})
	}
}

func TestParseToolCookie(t *testing.T) {
	ours := ToolCookieName + "=" + toolCookie
	cases := []struct {
		name   string
		header string
		rest   string
		want   Reason
	}{
		{name: "ours alone", header: ours},
		{name: "ours among others", header: "a=1; " + ours + "; b=2", rest: "a=1; b=2"},
		{name: "no spaces", header: "a=1;" + ours + ";b=2", rest: "a=1; b=2"},
		{name: "joined repeated headers", header: "a=1, " + ours, rest: "a=1"},
		{name: "same name in another case is not ours", header: "__host-allodium-tool=x; " + ours, rest: "__host-allodium-tool=x"},
		{name: "empty segments dropped", header: ";; " + ours + " ;", rest: ""},
		{name: "ours first", header: ours + "; a=1", rest: "a=1"},
		{name: "ours last", header: "a=1; " + ours, rest: "a=1"},
		{name: "spaces around every cookie", header: "  a=1 ;  " + ours + "  ; b=2  ", rest: "a=1; b=2"},
		{name: "separator-only segments dropped", header: ours + "; , ;,", rest: ""},

		// The pod's own cookies reach it as sent, a ',' in a value included.
		{name: "pod cookie with a comma before ours", header: "prefs=a,b; " + ours + "; theme=dark", rest: "prefs=a,b; theme=dark"},
		{name: "pod cookie with a comma after ours", header: ours + "; prefs=a,b", rest: "prefs=a,b"},
		{name: "pod cookie with a comma and a space", header: "list=1, 2; " + ours, rest: "list=1, 2"},
		{name: "pod cookie with a comma next to joined ours", header: "prefs=a,b; " + ours + ", theme=dark", rest: "prefs=a,b; theme=dark"},

		// Envoy joins repeated headers with ',': ours goes, both sides stay.
		{name: "joined without a space", header: "a=1," + ours, rest: "a=1"},
		{name: "joined with ours first", header: ours + ", b=2; c=3", rest: "b=2; c=3"},
		{name: "joined with ours in the middle", header: "a=1, " + ours + ", b=2", rest: "a=1, b=2"},
		{name: "joined to a pod cookie with a comma after ours", header: ours + ",prefs=a,b", rest: "prefs=a,b"},
		{name: "joined to a pod cookie with a comma before ours", header: "prefs=a,b, " + ours, rest: "prefs=a,b"},
		{name: "joined with empty pieces", header: "a=1,, " + ours + " ,; b=2", rest: "a=1; b=2"},
		{name: "joined after an empty cookie header", header: "a=1;,b=2; " + ours, rest: "a=1; b=2"},
		{name: "pod value ending in a comma", header: "a=1,; " + ours, rest: "a=1,"},

		{name: "missing header", header: "", want: ReasonToolCookieMissing},
		{name: "only others", header: "a=1; b=2", want: ReasonToolCookieMissing},
		{name: "ours as a prefix of another name", header: ToolCookieName + "x=" + toolCookie, want: ReasonToolCookieMissing},
		{name: "duplicate", header: ours + "; " + ours, want: ReasonToolCookieDuplicate},
		{name: "duplicate with different values", header: ours + "; " + ToolCookieName + "=" + toolCode, want: ReasonToolCookieDuplicate},
		{name: "duplicate across joined headers", header: ours + "," + ours, want: ReasonToolCookieDuplicate},
		{name: "empty value", header: ToolCookieName + "=", want: ReasonToolCookieMalformed},
		{name: "no value", header: ToolCookieName, want: ReasonToolCookieMalformed},
		{name: "quoted value", header: ToolCookieName + `="` + toolCookie + `"`, want: ReasonToolCookieMalformed},
		{name: "long value", header: ours + "A", want: ReasonToolCookieMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, rest, err := ParseToolCookie(tc.header)
			wantReason(t, err, tc.want)
			if tc.want == "" && (id != toolCookie || rest != tc.rest) {
				t.Fatalf("id, rest = %q, %q; want %q, %q", id, rest, toolCookie, tc.rest)
			}
			if strings.Contains(rest, ToolCookieName) || strings.Contains(rest, toolCookie) {
				t.Fatalf("rest %q carries the session cookie", rest)
			}
		})
	}
}

// FuzzParseToolCookie holds the property the pod's isolation rests on:
// whatever the header, the cookies forwarded to the pod hold no session
// cookie, so parsing them again finds none.
func FuzzParseToolCookie(f *testing.F) {
	ours := ToolCookieName + "=" + toolCookie
	for _, seed := range []string{
		"",
		ours,
		"prefs=a,b; " + ours + "; theme=dark",
		"a=1, " + ours,
		ours + ", b=2; c=3",
		ours + ",prefs=a,b",
		" " + ToolCookieName + " =" + toolCookie + " ,;",
		"a=1,, " + ours + " ,; b=2",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		_, rest, err := ParseToolCookie(header)
		if err != nil {
			return
		}
		if _, _, err := ParseToolCookie(rest); ReasonOf(err) != ReasonToolCookieMissing {
			t.Fatalf("ParseToolCookie(%q) forwards %q, which still holds a session cookie (%v)", header, rest, err)
		}
	})
}

func TestToolSetCookie(t *testing.T) {
	got := ToolSetCookie(toolCookie)
	want := "__Host-allodium-tool=" + toolCookie + "; Path=/; Secure; HttpOnly; SameSite=Lax"
	if got != want {
		t.Fatalf("Set-Cookie = %q, want %q", got, want)
	}
	if strings.Contains(strings.ToLower(got), "domain=") {
		t.Fatal("a __Host- cookie must carry no Domain")
	}
}

func TestCheckToolGrant(t *testing.T) {
	route := ToolRoute{SessionID: toolSID, OwnerSub: toolOwner}
	cases := []struct {
		name  string
		grant ToolGrant
		want  Reason
	}{
		{name: "this session, this owner", grant: ToolGrant{SessionID: toolSID, Subject: toolOwner}},
		{name: "code for another session", grant: ToolGrant{SessionID: "s2", Subject: toolOwner}, want: ReasonToolCodeSession},
		{name: "code for another user", grant: ToolGrant{SessionID: toolSID, Subject: "user-7"}, want: ReasonToolCodeOwner},
		{name: "empty grant", grant: ToolGrant{}, want: ReasonToolCodeSession},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantReason(t, CheckToolGrant(tc.grant, route), tc.want)
		})
	}
}

func TestNewToolSession(t *testing.T) {
	s := NewToolSession(ToolGrant{SessionID: toolSID, Subject: toolOwner}, testNow)
	want := ToolSession{SessionID: toolSID, Subject: toolOwner, CreatedAt: testNow, LastUsedAt: testNow, ExpiresAt: testNow.Add(12 * time.Hour)}
	if s != want {
		t.Fatalf("session = %+v, want %+v", s, want)
	}
}

func TestCheckToolSession(t *testing.T) {
	route := ToolRoute{SessionID: toolSID, OwnerSub: toolOwner}
	fresh := NewToolSession(ToolGrant{SessionID: toolSID, Subject: toolOwner}, testNow)
	at := func(created, lastUse time.Duration) ToolSession {
		s := NewToolSession(ToolGrant{SessionID: toolSID, Subject: toolOwner}, testNow.Add(-created))
		s.LastUsedAt = testNow.Add(-lastUse)
		return s
	}
	cases := []struct {
		name    string
		session ToolSession
		life    ToolSessionLife
		want    Reason
	}{
		{name: "just created", session: fresh, life: ToolSessionLife{Idle: time.Hour, Left: 12 * time.Hour}},
		{name: "used a minute ago", session: at(3*time.Hour, time.Minute), life: ToolSessionLife{Idle: time.Hour, Left: 9 * time.Hour}},
		{name: "idle just under an hour", session: at(time.Hour, time.Hour-time.Second), life: ToolSessionLife{Idle: time.Hour, Left: 11 * time.Hour}},
		{name: "absolute expiry cuts the idle lifetime short", session: at(11*time.Hour+50*time.Minute, time.Minute), life: ToolSessionLife{Idle: 10 * time.Minute, Left: 10 * time.Minute}},
		{name: "ExpiresAt earlier than the maximum age ends it sooner", session: func() ToolSession {
			s := at(time.Hour, 0)
			s.ExpiresAt = testNow.Add(2 * time.Hour)
			return s
		}(), life: ToolSessionLife{Idle: time.Hour, Left: 2 * time.Hour}},
		{name: "ExpiresAt later than the maximum age is ignored", session: func() ToolSession {
			s := at(time.Hour, 0)
			s.ExpiresAt = testNow.Add(48 * time.Hour)
			return s
		}(), life: ToolSessionLife{Idle: time.Hour, Left: 11 * time.Hour}},

		{name: "another user's session", session: ToolSession{SessionID: toolSID, Subject: "user-7", CreatedAt: testNow, LastUsedAt: testNow, ExpiresAt: testNow.Add(time.Hour)}, want: ReasonToolOwnerMismatch},
		{name: "another tool session's session", session: ToolSession{SessionID: "s2", Subject: toolOwner, CreatedAt: testNow, LastUsedAt: testNow, ExpiresAt: testNow.Add(time.Hour)}, want: ReasonToolSessionMismatch},
		{name: "idle an hour", session: at(2*time.Hour, time.Hour), want: ReasonToolSessionIdle},
		{name: "past the absolute age", session: at(12*time.Hour, 0), want: ReasonToolSessionExpired},
		{name: "ExpiresAt beyond the maximum age", session: func() ToolSession {
			s := at(12*time.Hour, 0)
			s.ExpiresAt = testNow.Add(time.Hour)
			return s
		}(), want: ReasonToolSessionExpired},
		{name: "ExpiresAt earlier than the maximum age", session: func() ToolSession {
			s := at(time.Hour, 0)
			s.ExpiresAt = testNow
			return s
		}(), want: ReasonToolSessionExpired},
		{name: "zero times", session: ToolSession{SessionID: toolSID, Subject: toolOwner}, want: ReasonToolSessionExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			life, err := CheckToolSession(tc.session, route, testNow)
			wantReason(t, err, tc.want)
			if life != tc.life {
				t.Fatalf("life = %+v, want %+v", life, tc.life)
			}
		})
	}
}

func TestToolSessionNeedsTouch(t *testing.T) {
	cases := []struct {
		name     string
		lastUsed time.Time
		want     bool
	}{
		{name: "just used", lastUsed: testNow},
		{name: "just under the interval", lastUsed: testNow.Add(-ToolSessionTouchInterval + time.Nanosecond)},
		{name: "at the interval", lastUsed: testNow.Add(-ToolSessionTouchInterval), want: true},
		{name: "over the interval", lastUsed: testNow.Add(-ToolSessionTouchInterval - time.Second), want: true},
		{name: "never used", lastUsed: time.Time{}, want: true},
		{name: "used later than now", lastUsed: testNow.Add(time.Second), want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewToolSession(ToolGrant{SessionID: toolSID, Subject: toolOwner}, testNow.Add(-time.Hour))
			s.LastUsedAt = tc.lastUsed
			if got := s.NeedsTouch(testNow); got != tc.want {
				t.Fatalf("NeedsTouch = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestToolAllow(t *testing.T) {
	credentials := []string{"authorization", "dpop", "x-trino-extra-credential", "x-trino-user", "x-trino-original-user"}

	d := ToolAllow(toolOwner, "a=1; b=2", time.Hour)
	if !d.Allow || d.Status != 0 || d.Reason != "" || d.Subject != toolOwner || d.ResponseHeaders != nil {
		t.Fatalf("decision = %+v", d)
	}
	if want := map[string]string{"cookie": "a=1; b=2", "grpc-timeout": "3600000m"}; !reflect.DeepEqual(d.SetHeaders, want) {
		t.Fatalf("SetHeaders = %v, want %v", d.SetHeaders, want)
	}
	if !slices.Equal(d.RemoveHeaders, credentials) {
		t.Fatalf("RemoveHeaders = %v, want %v", d.RemoveHeaders, credentials)
	}

	d = ToolAllow(toolOwner, "", time.Hour)
	if want := map[string]string{"grpc-timeout": "3600000m"}; !reflect.DeepEqual(d.SetHeaders, want) {
		t.Fatalf("SetHeaders = %v, want %v", d.SetHeaders, want)
	}
	if want := append(slices.Clone(credentials), "cookie"); !slices.Equal(d.RemoveHeaders, want) {
		t.Fatalf("RemoveHeaders = %v, want %v", d.RemoveHeaders, want)
	}

	// Each decision owns its slice: appending to one must not reach another.
	d.RemoveHeaders[0] = "mutated"
	if ToolAllow(toolOwner, "", time.Hour).RemoveHeaders[0] != "authorization" {
		t.Fatal("ToolAllow shares its header list between decisions")
	}
}

// Envoy ends every stream a tool request opens after the deadline the
// verifier names: whole milliseconds, never 0 for a live session, since 0
// ends the stream at once, and never more than 8 digits, which Envoy would
// fail to parse and replace with the route's 12 hours.
func TestToolAllowStreamDeadline(t *testing.T) {
	cases := []struct {
		name string
		left time.Duration
		want string
	}{
		{name: "fresh session", left: ToolSessionMaxAge, want: "43200000m"},
		{name: "near its end", left: 90 * time.Second, want: "90000m"},
		{name: "rounds a part millisecond up", left: 90*time.Second + time.Microsecond, want: "90001m"},
		{name: "under a millisecond left", left: time.Nanosecond, want: "1m"},
		{name: "CreatedAt ahead of this replica's clock", left: ToolSessionMaxAge + time.Minute, want: "43200000m"},
		{name: "nothing left", left: 0, want: "0m"},
		{name: "past its end", left: -time.Second, want: "0m"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, cookies := range []string{"", "a=1"} {
				d := ToolAllow(toolOwner, cookies, tc.left)
				if got := d.SetHeaders[ToolStreamDeadlineHeader]; got != tc.want {
					t.Errorf("cookies %q: %s = %q, want %q", cookies, ToolStreamDeadlineHeader, got, tc.want)
				}
				if slices.Contains(d.RemoveHeaders, ToolStreamDeadlineHeader) {
					t.Errorf("cookies %q: %s is both set and removed: %v", cookies, ToolStreamDeadlineHeader, d.RemoveHeaders)
				}
			}
		})
	}
}

// The deadline the verifier names for a session is the time to its
// absolute end, not the idle lifetime the store keeps it for.
func TestToolAllowStreamDeadlineFromCheckToolSession(t *testing.T) {
	route := ToolRoute{SessionID: toolSID, OwnerSub: toolOwner}
	cases := []struct {
		name    string
		created time.Time
		expires time.Time
		want    string
	}{
		{name: "fresh session", created: testNow, expires: testNow.Add(ToolSessionMaxAge), want: "43200000m"},
		{name: "90s before the maximum age", created: testNow.Add(90*time.Second - ToolSessionMaxAge), expires: testNow.Add(90 * time.Second), want: "90000m"},
		{name: "ExpiresAt earlier than the maximum age", created: testNow, expires: testNow.Add(5 * time.Minute), want: "300000m"},
		{name: "CreatedAt ahead of this replica's clock", created: testNow.Add(time.Minute), expires: testNow.Add(time.Minute + ToolSessionMaxAge), want: "43200000m"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := ToolSession{SessionID: toolSID, Subject: toolOwner, CreatedAt: tc.created, LastUsedAt: testNow, ExpiresAt: tc.expires}
			life, err := CheckToolSession(s, route, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if got := ToolAllow(toolOwner, "", life.Left).SetHeaders[ToolStreamDeadlineHeader]; got != tc.want {
				t.Fatalf("%s = %q, want %q", ToolStreamDeadlineHeader, got, tc.want)
			}
		})
	}
}

func TestToolRedirect(t *testing.T) {
	d := ToolRedirect(toolOwner, ToolSignIn{Code: toolCode, Location: "https://" + toolHost + "/nb"}, toolCookie)
	if d.Allow || d.Status != 302 || d.Reason != ReasonToolSignedIn || d.Subject != toolOwner {
		t.Fatalf("decision = %+v", d)
	}
	want := map[string]string{
		"location":      "https://" + toolHost + "/nb",
		"set-cookie":    ToolSetCookie(toolCookie),
		"cache-control": "no-store",
	}
	if !reflect.DeepEqual(d.ResponseHeaders, want) {
		t.Fatalf("ResponseHeaders = %v, want %v", d.ResponseHeaders, want)
	}
	if d.SetHeaders != nil || d.RemoveHeaders != nil {
		t.Fatalf("a redirect forwards nothing: %+v", d)
	}
	for _, v := range d.ResponseHeaders {
		if strings.Contains(v, toolCode) {
			t.Fatal("the redirect must not carry the code")
		}
	}
}

// TestToolDenyIsIdentical holds every refusal to one response: whatever the
// cause, only Cause, which never leaves the log, differs.
func TestToolDenyIsIdentical(t *testing.T) {
	causes := []Reason{
		ReasonToolNotRouted, ReasonToolOwnerMissing, ReasonToolSessionIDBad, ReasonToolHostMismatch,
		ReasonToolOriginMismatch, ReasonToolDisabled, ReasonToolCodeMalformed, ReasonToolCodeMethod,
		ReasonToolCodeUnknown, ReasonToolCodeSession, ReasonToolCodeOwner, ReasonToolCookieMissing,
		ReasonToolCookieDuplicate, ReasonToolCookieMalformed, ReasonToolSessionUnknown,
		ReasonToolSessionMismatch, ReasonToolOwnerMismatch, ReasonToolSessionExpired, ReasonToolSessionIdle,
		ReasonToolLandingPathBad, ReasonToolLandingURLBad,
	}
	want := Decision{Status: 403, Reason: ReasonToolAccessDenied, ResponseHeaders: map[string]string{"cache-control": "no-store"}}
	for _, cause := range causes {
		d := ToolDeny(NewError(cause, "detail"))
		if d.Cause != cause {
			t.Errorf("%s: Cause = %s", cause, d.Cause)
		}
		d.Cause = ""
		if !reflect.DeepEqual(d, want) {
			t.Errorf("%s: decision = %+v, want %+v", cause, d, want)
		}
	}

	d := ToolDeny(errors.New("no reason"))
	if d.Status != 403 || d.Reason != ReasonToolAccessDenied {
		t.Fatalf("an error without a reason must still be the 403: %+v", d)
	}
}

func TestToolDenyStoreUnavailable(t *testing.T) {
	d := ToolDeny(NewError(ReasonToolStoreUnavailable, "down"))
	if d.Status != 503 || d.Reason != ReasonToolStoreUnavailable || d.Cause != ReasonToolStoreUnavailable || d.WWWAuthenticate != "" {
		t.Fatalf("decision = %+v", d)
	}
}

func TestToolReasonStatus(t *testing.T) {
	for r, want := range map[Reason]int{
		ReasonToolAccessDenied:     403,
		ReasonToolStoreUnavailable: 503,
		ReasonToolSignedIn:         302,
	} {
		if got := r.Status(); got != want {
			t.Errorf("%s.Status() = %d, want %d", r, got, want)
		}
	}
}
