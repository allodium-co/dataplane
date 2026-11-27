package domain

import (
	"cmp"
	"slices"
)

// A tool session is one user's notebook UI pod, served at its own exact host
// t-<id>.<domain>. Its virtual host and cluster are both named
// gatewayToolHostPrefix+id, which cannot collide with a warehouse's
// (gatewayHostPrefix), the catalog's, the default's, the unrouted cluster or
// the bootstrap's static clusters: none of those starts with "t-".
const (
	gatewayToolHostPrefix = "t-"
	// maxGatewayToolSessionIDLen keeps gatewayToolHostPrefix+id within the
	// 63-octet limit of a single DNS label.
	maxGatewayToolSessionIDLen = 63 - len(gatewayToolHostPrefix)
	// gatewayToolRouteTimeout turns the request timeout off: a tool's UI holds
	// one websocket open for the whole session.
	gatewayToolRouteTimeout = "0s"
	// gatewayToolIdleTimeout ends a stream, websocket included, that has been
	// silent for an hour.
	gatewayToolIdleTimeout         = "3600s"
	gatewayToolUpgradeType         = "websocket"
	gatewayExtAuthzPerRouteTypeURL = "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute"
)

// A tool session whose Service has a port named ToolIdentityPortName also
// routes ToolKernelPathPrefix on its tool host to that port, the pod's
// identity container. That cluster is named gatewayToolHostPrefix+id plus
// gatewayToolIdentitySuffix, which no other cluster can be: a session ID has
// no dot.
const (
	gatewayToolIdentitySuffix = ".identity"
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
	// GatewayToolLandingPathKey names the path on the tool host that a
	// redeemed sign-in code sends the browser to, in place of the URL the
	// code arrived on. Only a session with a kernel identity carries it, so
	// that every sign-in from the workspace also signs the kernel in.
	GatewayToolLandingPathKey = "tool_landing_path"
	// GatewayToolCookieOnlyKey, set to "true", tells the verifier that the
	// route admits a request by its session cookie alone and never redeems
	// a sign-in code on it. The identity container's route carries it: the
	// IdP's authorization code reaches the kernel callback in a "code"
	// query parameter, the same name a sign-in code travels under, and must
	// pass through to the container rather than be spent as one.
	GatewayToolCookieOnlyKey = "tool_cookie_only"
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
// bound to the tool host. Disabling the check there is safe because a
// redirect never reaches an upstream, the authorization code it carries is
// useless without the PKCE verifier and DPoP key held in the session's pod,
// and the tool host it bounces the browser to checks the owner's cookie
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
// gateway hostname: an RFC 1123 label short enough that "t-"+id is still one
// label.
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
// a second cluster per session with a kernel identity, and then the callback
// host when any session has one.
func appendGatewayTools(vhs []virtualHost, clusters []cluster, domain string, tools []ToolUpstream) ([]virtualHost, []cluster) {
	var callbacks []route
	for _, t := range tools {
		vhs = append(vhs, gatewayToolVirtualHost(domain, t))
		clusters = append(clusters, gatewayCluster(gatewayToolHostPrefix+t.SessionID, t.Host, t.Port))
		if t.hasIdentity() {
			clusters = append(clusters, gatewayCluster(gatewayToolIdentityCluster(t.SessionID), t.Host, t.IdentityPort))
			callbacks = append(callbacks, gatewayToolCallbackRoute(domain, t.SessionID))
		}
	}
	if len(callbacks) > 0 {
		vhs = append(vhs, gatewayToolCallbackVirtualHost(domain, callbacks))
	}
	return vhs, clusters
}

func gatewayToolIdentityCluster(sessionID string) string {
	return gatewayToolHostPrefix + sessionID + gatewayToolIdentitySuffix
}

// gatewayToolVirtualHost answers exactly t-<id>.<domain>, never a wildcard,
// and carries no CORS policy: a tool's UI is same-origin with itself, and
// with no policy Envoy's CORS filter adds no Access-Control-Allow-* header,
// so a browser lets no other origin read a response.
//
// The route to the tool matches prefix "/" because path_separated_prefix
// cannot be "/" (Envoy requires it to end in a character other than "/"),
// and on a host that serves one session alone "/" is the whole host. A
// session with a kernel identity routes ToolKernelPathPrefix to its identity
// container ahead of it. Both routes carry the same ext_authz check, so only
// a request with the owner's cookie reaches either container.
func gatewayToolVirtualHost(domain string, t ToolUpstream) virtualHost {
	name := gatewayToolHostPrefix + t.SessionID
	filters := gatewayToolRouteFilters(t, false)
	toTool := route{
		Match: routeMatch{Prefix: "/"},
		Action: &routeAction{
			Cluster:        name,
			Timeout:        gatewayToolRouteTimeout,
			IdleTimeout:    gatewayToolIdleTimeout,
			UpgradeConfigs: []upgradeConfig{{UpgradeType: gatewayToolUpgradeType}},
		},
		TypedPerFilterConfig: filters,
	}
	routes := []route{toTool}
	if t.hasIdentity() {
		toIdentity := route{
			Match:                routeMatch{Prefix: ToolKernelPathPrefix},
			Action:               &routeAction{Cluster: gatewayToolIdentityCluster(t.SessionID), Timeout: gatewayToolIdentityTimeout},
			TypedPerFilterConfig: gatewayToolRouteFilters(t, true),
		}
		routes = []route{toIdentity, toTool}
	}
	return virtualHost{Name: name, Domains: []string{name + "." + domain}, Routes: routes}
}

// gatewayToolRouteFilters names the session and its owner to the verifier
// and, for a session with a kernel identity, the path a redeemed sign-in
// code lands on. cookieOnly marks a route on which no sign-in code is
// redeemed.
func gatewayToolRouteFilters(t ToolUpstream, cookieOnly bool) *routeFilters {
	ext := map[string]string{
		GatewayToolSessionIDKey: t.SessionID,
		GatewayToolOwnerSubKey:  t.OwnerSub,
	}
	if t.hasIdentity() {
		ext[GatewayToolLandingPathKey] = ToolKernelLoginPath
	}
	if cookieOnly {
		ext[GatewayToolCookieOnlyKey] = "true"
	}
	return &routeFilters{ExtAuthz: extAuthzPerRoute{
		Type:          gatewayExtAuthzPerRouteTypeURL,
		CheckSettings: checkSettings{ContextExtensions: ext},
	}}
}

// gatewayToolCallbackVirtualHost answers exactly
// ToolKernelCallbackHostLabel.<domain>, the one redirect URI host the IdP
// accepts for a workspace's kernels, and bounces each live session's
// callback to that session's own tool host. A path that names no live
// session with a kernel identity matches no route, so Envoy answers 404: it
// reaches no upstream and redirects nowhere. It carries no CORS policy,
// since nothing on it is read cross-origin.
func gatewayToolCallbackVirtualHost(domain string, routes []route) virtualHost {
	return virtualHost{
		Name:    ToolKernelCallbackHostLabel,
		Domains: []string{ToolKernelCallbackHostLabel + "." + domain},
		Routes:  routes,
	}
}

// gatewayToolCallbackRoute redirects exactly /<id> to the session's
// ToolKernelCallbackPath on its tool host. The new path carries no query, so
// Envoy keeps the request's, which holds the IdP's code and state.
func gatewayToolCallbackRoute(domain, sessionID string) route {
	return route{
		Match: routeMatch{Path: "/" + sessionID},
		Redirect: &redirectAction{
			HTTPSRedirect: true,
			HostRedirect:  gatewayToolHostPrefix + sessionID + "." + domain,
			PathRedirect:  ToolKernelCallbackPath,
			ResponseCode:  gatewayToolCallbackResponseCode,
		},
		TypedPerFilterConfig: &callbackRouteFilters{ExtAuthz: extAuthzDisabled{
			Type:     gatewayExtAuthzPerRouteTypeURL,
			Disabled: true,
		}},
	}
}
