package domain

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"time"
)

// A tool session is one user's notebook UI pod, served at its own exact host
// t-<id>.<domain>. Its virtual host and cluster are both named
// gatewayToolHostPrefix+id, which cannot collide with a warehouse's
// (gatewayHostPrefix), the catalog's, the default's, the unrouted cluster or
// the bootstrap's static clusters: none of those starts with "t-".
const (
	gatewayToolHostPrefix = "t-"
	// maxGatewayToolSessionIDLen keeps both gatewayToolHostPrefix+id and
	// ToolIdentityHostPrefix+id within the 63-octet limit of a single DNS
	// label.
	maxGatewayToolSessionIDLen = 63 - max(len(gatewayToolHostPrefix), len(ToolIdentityHostPrefix))
	// gatewayToolRouteTimeout turns the request timeout off: a tool's UI holds
	// one websocket open for the whole session.
	gatewayToolRouteTimeout        = "0s"
	gatewayToolUpgradeType         = "websocket"
	gatewayExtAuthzPerRouteTypeURL = "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute"
)

// The limits on a stream to a tool. The verifier checks the session cookie
// only when a stream opens, so these are what end a websocket the session no
// longer covers. The verifier's session lifetimes are set to match them.
const (
	// GatewayToolIdleTimeout ends a stream, websocket included, that has been
	// silent for an hour, the session's idle expiry.
	GatewayToolIdleTimeout = time.Hour
	// GatewayToolMaxStreamDuration is the session's maximum age, and the
	// most any stream on the tool route may last, however busy it is. On
	// each request it allows, the verifier names the session's remaining
	// lifetime in GatewayToolStreamDeadlineHeader, and Envoy ends the
	// stream, websocket included, when that runs out: so a stream ends with
	// the session that let it in. Envoy caps the header's value at this
	// age, and a request without the header gets this age.
	GatewayToolMaxStreamDuration = 12 * time.Hour
	// GatewayToolStreamDeadlineHeader is the request header the verifier
	// names a stream's deadline in. Envoy reads it as one on the tool route
	// only, and every ext_authz-checked route of a tool session strips it
	// before the request goes upstream, so neither the tool pod nor the
	// identity container receives it.
	GatewayToolStreamDeadlineHeader = "grpc-timeout"
)

// Every tool session's hosts refuse to be framed by any origin but the ones
// named here. Each sibling tool host serves another user's code, and the
// session cookie travels on a same-site iframe: without these headers a
// sibling could frame a victim's host and clickjack it. The identity host
// may not be framed at all. The tool host may be framed by itself, since a
// tool's UI may frame its own pages, and by the workspace origin, the one
// the gateway already trusts for CORS, which shows the tool inside its own
// page. That origin is the configured one, exact, never a pattern, so no
// sibling tool host can match it. Envoy adds the headers on the virtual
// host, so they cover every route on it and the responses Envoy makes
// itself, its ext_authz redirects and refusals among them.
//
// X-Frame-Options stays SAMEORIGIN on the tool host although the workspace
// frames it: a browser that knows frame-ancestors ignores X-Frame-Options
// when both are sent, and one that doesn't still gets the stricter rule.
//
// The Content-Security-Policy is appended to any the upstream sends: a
// browser enforces every policy it receives, so the upstream can tighten
// ours but never weaken it, and none of the upstream's is dropped.
// X-Frame-Options, the fallback for browsers without frame-ancestors, is
// overwritten instead: a response with two values of it is invalid, and a
// browser may ignore it altogether.
const (
	gatewayCSPHeader                  = "Content-Security-Policy"
	gatewayFrameOptionsHeader         = "X-Frame-Options"
	gatewayToolFrameAncestors         = "frame-ancestors 'self' "
	gatewayToolFrameOptions           = "SAMEORIGIN"
	gatewayToolIdentityFrameAncestors = "frame-ancestors 'none'"
	gatewayToolIdentityFrameOptions   = "DENY"
	gatewayHeaderAppend               = "APPEND_IF_EXISTS_OR_ADD"
	gatewayHeaderOverwrite            = "OVERWRITE_IF_EXISTS_OR_ADD"
)

// A tool session whose Service has a port named ToolIdentityPortName also
// gets an identity host, k-<id>.<domain>, routed to that port, the pod's
// identity container. Its virtual host and cluster are both named
// ToolIdentityHostPrefix+id, which no other virtual host or cluster can be:
// none of the others starts with "k-".
const (
	// gatewayToolIdentityTimeout bounds one request to the identity
	// container, which answers each with a redirect or a short status and
	// holds no stream open.
	gatewayToolIdentityTimeout = "30s"
	// gatewayToolCallbackResponseCode is a 302, so the browser follows the
	// bounce with a GET, as it followed the IdP's own redirect.
	gatewayToolCallbackResponseCode = "FOUND"
)

// The context extensions a tool route hands the verifier with every check.
// They are a contract with the verifier, which allows a request only when its
// verified caller is the owner named here of the session named here.
const (
	GatewayToolSessionIDKey = "tool_session_id"
	GatewayToolOwnerSubKey  = "tool_owner_sub"
	// GatewayToolLandingURLKey names the absolute URL on the session's
	// identity host that a sign-in code redeemed on the tool host is chained
	// to: the verifier sends the browser there with a new single-use code,
	// in place of the URL the code arrived on, so that every sign-in from
	// the workspace also signs the kernel in. Only the tool route of a
	// session with a kernel identity carries it.
	GatewayToolLandingURLKey = "tool_landing_url"
	// GatewayToolLandingPathKey names the path on the identity host that a
	// sign-in code redeemed there sends the browser to, in place of the URL
	// the code arrived on. Only the identity host's catch-all route carries
	// it.
	GatewayToolLandingPathKey = "tool_landing_path"
	// GatewayToolCookieOnlyKey, set to "true", tells the verifier that the
	// route admits a request by its session cookie alone and never looks
	// for a sign-in code on it, under either name. The identity host's
	// kernel callback route carries it: the IdP's authorization code
	// arrives there in a "code" query parameter, a name the verifier also
	// accepts a sign-in code under, since the workspace's sign-in URL may
	// carry one there, and it must always reach the container rather than
	// be looked up or spent as one. Sign-in codes otherwise travel as
	// "__allodium_code".
	GatewayToolCookieOnlyKey = "tool_cookie_only"
	// GatewayToolKernelStatusKey, set to "true", tells the verifier that the
	// route is the identity host's kernel status: it admits a request by
	// the owner's verified DPoP-bound token alone, never by a cookie or a
	// sign-in code, and forwards no credential. Only that one route carries
	// it.
	GatewayToolKernelStatusKey = "tool_kernel_status"
)

// ToolUpstream is one tool session the gateway routes to: the session ID that
// names its public hostname, the subject of the user who owns it, and the
// in-cluster address of its UI. IdentityPort is the Service port of the
// pod's identity container, or 0 when the session has no kernel identity.
type ToolUpstream struct {
	SessionID    string
	OwnerSub     string
	Host         string
	Port         int
	IdentityPort int
}

// routeFilters is keyed by the HTTP filter name the gateway's listener
// registers its ext_authz filter under.
type routeFilters struct {
	ExtAuthz extAuthzPerRoute `json:"envoy.filters.http.ext_authz"`
}

func (*routeFilters) isRouteFilterConfig() {}

// extAuthzPerRoute keeps the listener's ext_authz check on and adds context
// extensions to it. It has no way to disable the check.
type extAuthzPerRoute struct {
	Type          string        `json:"@type"`
	CheckSettings checkSettings `json:"check_settings"`
}

// callbackRouteFilters is keyed like routeFilters, and used only on the
// callback host's redirect routes.
type callbackRouteFilters struct {
	ExtAuthz extAuthzDisabled `json:"envoy.filters.http.ext_authz"`
}

func (*callbackRouteFilters) isRouteFilterConfig() {}

// extAuthzDisabled switches the ext_authz check off for one route. Only the
// callback host's redirect routes carry it, and they need it: the browser
// arrives there from the IdP without a tool cookie, since the cookie is
// bound to the identity host. Disabling the check there is safe because a
// redirect never reaches an upstream, the authorization code it carries is
// useless without the PKCE verifier and DPoP key held in the session's pod,
// and the identity host it bounces the browser to checks the owner's cookie
// before the code reaches the pod.
type extAuthzDisabled struct {
	Type     string `json:"@type"`
	Disabled bool   `json:"disabled"`
}

type checkSettings struct {
	ContextExtensions map[string]string `json:"context_extensions"`
}

type upgradeConfig struct {
	UpgradeType string `json:"upgrade_type"`
}

// ValidGatewayToolSessionID reports whether id can name a tool session's
// gateway hostnames: an RFC 1123 label short enough that "t-"+id and
// "k-"+id are each still one label.
func ValidGatewayToolSessionID(id string) bool {
	return len(id) <= maxGatewayToolSessionIDLen && gatewayWarehouseIDPattern.MatchString(id)
}

// routable reports whether t can be rendered: a session ID that fits a
// hostname label, an owner the verifier can check the caller against, and an
// endpoint Envoy accepts, for the identity container too when there is one.
func (t ToolUpstream) routable() bool {
	return ValidGatewayToolSessionID(t.SessionID) && t.OwnerSub != "" && validGatewayUpstream(t.Host, t.Port) &&
		(!t.hasIdentity() || validGatewayUpstream(t.Host, t.IdentityPort))
}

// hasIdentity reports whether t runs an identity container the gateway
// routes to. Any non-zero port counts, so an invalid one makes the session
// unroutable rather than silently dropping its kernel identity.
func (t ToolUpstream) hasIdentity() bool {
	return t.IdentityPort != 0
}

// selectGatewayTools sorts tools by session ID and splits them into those to
// route and the IDs of those to skip, each ID once. A session ID that appears
// more than once is skipped in every copy: its owners may differ, and routing
// any one of them would be a guess, while Envoy rejects a whole
// RouteConfiguration that repeats a domain.
func selectGatewayTools(tools []ToolUpstream) (valid []ToolUpstream, skipped []string) {
	for _, run := range toolSessionRuns(tools) {
		if len(run) == 1 && run[0].routable() {
			valid = append(valid, run[0])
			continue
		}
		skipped = append(skipped, run[0].SessionID)
	}
	return valid, skipped
}

// toolSessionRuns is a sorted copy of tools grouped into runs that share a
// session ID, leaving the caller's slice in its order.
func toolSessionRuns(tools []ToolUpstream) [][]ToolUpstream {
	sorted := slices.Clone(tools)
	slices.SortStableFunc(sorted, func(a, b ToolUpstream) int { return cmp.Compare(a.SessionID, b.SessionID) })

	var runs [][]ToolUpstream
	for i, t := range sorted {
		if i > 0 && sorted[i-1].SessionID == t.SessionID {
			runs[len(runs)-1] = append(runs[len(runs)-1], t)
			continue
		}
		runs = append(runs, []ToolUpstream{t})
	}
	return runs
}

// appendGatewayTools adds one virtual host and one cluster per tool session,
// each followed by the identity host and its cluster for a session with a
// kernel identity, and then the callback host when any session has one.
func appendGatewayTools(vhs []virtualHost, clusters []cluster, domain, workspaceOrigin string, tools []ToolUpstream) ([]virtualHost, []cluster) {
	var callbacks []route
	for _, t := range tools {
		vhs = append(vhs, gatewayToolVirtualHost(domain, workspaceOrigin, t))
		clusters = append(clusters, gatewayCluster(gatewayToolHostPrefix+t.SessionID, t.Host, t.Port))
		if t.hasIdentity() {
			vhs = append(vhs, gatewayToolIdentityVirtualHost(domain, t))
			clusters = append(clusters, gatewayCluster(ToolIdentityHostPrefix+t.SessionID, t.Host, t.IdentityPort))
			callbacks = append(callbacks, gatewayToolCallbackRoute(domain, t.SessionID))
		}
	}
	if len(callbacks) > 0 {
		vhs = append(vhs, gatewayToolCallbackVirtualHost(domain, callbacks))
	}
	return vhs, clusters
}

// gatewayToolVirtualHost answers exactly t-<id>.<domain>, never a wildcard,
// and carries no CORS policy: a tool's UI is same-origin with itself, and
// with no policy Envoy's CORS filter adds no Access-Control-Allow-* header,
// so a browser lets no other origin read a response. Only the workspace
// origin may frame it besides itself.
//
// Its one route matches prefix "/" because path_separated_prefix cannot be
// "/" (Envoy requires it to end in a character other than "/"), and on a
// host that serves one session alone "/" is the whole host. Nothing on it
// reaches the identity container, which has a host of its own.
func gatewayToolVirtualHost(domain, workspaceOrigin string, t ToolUpstream) virtualHost {
	name := gatewayToolHostPrefix + t.SessionID
	var landing map[string]string
	if t.hasIdentity() {
		landing = map[string]string{GatewayToolLandingURLKey: gatewayToolLandingURL(domain, t.SessionID)}
	}
	toTool := route{
		Match: routeMatch{Prefix: "/"},
		Action: &routeAction{
			Cluster:        name,
			Timeout:        gatewayToolRouteTimeout,
			IdleTimeout:    gatewayDuration(GatewayToolIdleTimeout),
			UpgradeConfigs: []upgradeConfig{{UpgradeType: gatewayToolUpgradeType}},
			MaxStreamDuration: &maxStreamDuration{
				MaxStreamDuration:    gatewayDuration(GatewayToolMaxStreamDuration),
				GrpcTimeoutHeaderMax: gatewayDuration(GatewayToolMaxStreamDuration),
			},
		},
		RequestHeadersToRemove: gatewayToolRequestHeadersToRemove(),
		TypedPerFilterConfig:   gatewayToolRouteFilters(t, landing),
	}
	return virtualHost{
		Name:                 name,
		Domains:              []string{name + "." + domain},
		Routes:               []route{toTool},
		ResponseHeadersToAdd: gatewayFrameHeaders(gatewayToolFrameAncestors+workspaceOrigin, gatewayToolFrameOptions),
	}
}

// gatewayFrameHeaders is the pair of headers that limits who may frame a
// host's responses.
func gatewayFrameHeaders(frameAncestors, frameOptions string) []headerValueOption {
	return []headerValueOption{
		{Header: headerValue{Key: gatewayCSPHeader, Value: frameAncestors}, AppendAction: gatewayHeaderAppend},
		{Header: headerValue{Key: gatewayFrameOptionsHeader, Value: frameOptions}, AppendAction: gatewayHeaderOverwrite},
	}
}

// gatewayDuration renders d in whole seconds, the JSON form of a protobuf
// Duration that Envoy reads.
func gatewayDuration(d time.Duration) string {
	return strconv.FormatInt(int64(d/time.Second), 10) + "s"
}

// gatewayToolLandingURL is the kernel's login on the session's identity
// host, which a sign-in code redeemed on the tool host is chained to.
func gatewayToolLandingURL(domain, sessionID string) string {
	return "https://" + ToolIdentityHostPrefix + sessionID + "." + domain + ToolKernelLoginPath
}

// gatewayToolIdentityVirtualHost answers exactly k-<id>.<domain> and routes
// all of it to the session's identity container. Like the tool host it
// carries no CORS policy, and both its routes keep the same ext_authz check,
// so only a request with the owner's cookie for this host reaches the
// container. No origin may frame it, not even its own: it only redirects
// and answers short statuses. The container sends the same frame headers on
// its own responses.
//
// Neither route caps how long a stream lasts: each has a request timeout,
// and neither upgrades to a websocket. Both strip the stream deadline the
// verifier sets, which only the tool route reads.
//
// The kernel callback comes first and is cookie-only, so the IdP's "code"
// passes through to the container. Every other path may redeem a sign-in
// code, the one chained from the tool host among them, and lands it on the
// kernel's login on this same host.
func gatewayToolIdentityVirtualHost(domain string, t ToolUpstream) virtualHost {
	name := ToolIdentityHostPrefix + t.SessionID
	callback := route{
		Match:                  routeMatch{Path: ToolKernelCallbackPath},
		Action:                 &routeAction{Cluster: name, Timeout: gatewayToolIdentityTimeout},
		RequestHeadersToRemove: gatewayToolRequestHeadersToRemove(),
		TypedPerFilterConfig:   gatewayToolRouteFilters(t, map[string]string{GatewayToolCookieOnlyKey: "true"}),
	}
	rest := route{
		Match:                  routeMatch{Prefix: "/"},
		Action:                 &routeAction{Cluster: name, Timeout: gatewayToolIdentityTimeout},
		RequestHeadersToRemove: gatewayToolRequestHeadersToRemove(),
		TypedPerFilterConfig:   gatewayToolRouteFilters(t, map[string]string{GatewayToolLandingPathKey: ToolKernelLoginPath}),
	}
	return virtualHost{
		Name:                 name,
		Domains:              []string{name + "." + domain},
		Routes:               []route{callback, rest},
		ResponseHeadersToAdd: gatewayFrameHeaders(gatewayToolIdentityFrameAncestors, gatewayToolIdentityFrameOptions),
	}
}

// gatewayToolRequestHeadersToRemove is what every ext_authz-checked route of
// a tool session strips before forwarding: the stream deadline the verifier
// set for Envoy, which is no business of the upstream's. The router removes
// it as it forwards, after Envoy has set the stream's deadline from it.
// Each route gets its own slice.
func gatewayToolRequestHeadersToRemove() []string {
	return []string{GatewayToolStreamDeadlineHeader}
}

// gatewayToolRouteFilters names the session and its owner to the verifier,
// plus the extra extensions that tell it what the route does with a sign-in
// code.
func gatewayToolRouteFilters(t ToolUpstream, extra map[string]string) *routeFilters {
	ext := map[string]string{
		GatewayToolSessionIDKey: t.SessionID,
		GatewayToolOwnerSubKey:  t.OwnerSub,
	}
	maps.Copy(ext, extra)
	return &routeFilters{ExtAuthz: extAuthzPerRoute{
		Type:          gatewayExtAuthzPerRouteTypeURL,
		CheckSettings: checkSettings{ContextExtensions: ext},
	}}
}

// gatewayToolCallbackVirtualHost answers exactly
// ToolKernelCallbackHostLabel.<domain>, the one redirect URI host the IdP
// accepts for a workspace's kernels, and bounces each live session's
// callback to that session's own identity host. A path that names no live
// session with a kernel identity matches no route, so Envoy answers 404: it
// reaches no upstream and redirects nowhere. It carries no CORS policy,
// since nothing on it is read cross-origin, and no frame headers, since it
// serves nothing to frame.
func gatewayToolCallbackVirtualHost(domain string, routes []route) virtualHost {
	return virtualHost{
		Name:    ToolKernelCallbackHostLabel,
		Domains: []string{ToolKernelCallbackHostLabel + "." + domain},
		Routes:  routes,
	}
}

// gatewayToolCallbackRoute redirects exactly /<id> to ToolKernelCallbackPath
// on the session's identity host, never on its tool host, whose origin the
// notebook's script shares. The new path carries no query, so Envoy keeps
// the request's, which holds the IdP's code and state.
func gatewayToolCallbackRoute(domain, sessionID string) route {
	return route{
		Match: routeMatch{Path: "/" + sessionID},
		Redirect: &redirectAction{
			HTTPSRedirect: true,
			HostRedirect:  ToolIdentityHostPrefix + sessionID + "." + domain,
			PathRedirect:  ToolKernelCallbackPath,
			ResponseCode:  gatewayToolCallbackResponseCode,
		},
		TypedPerFilterConfig: &callbackRouteFilters{ExtAuthz: extAuthzDisabled{
			Type:     gatewayExtAuthzPerRouteTypeURL,
			Disabled: true,
		}},
	}
}
