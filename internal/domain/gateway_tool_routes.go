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

// The context extensions a tool route hands the verifier with every check.
// They are a contract with the verifier, which allows a request only when its
// verified caller is the owner named here of the session named here.
const (
	GatewayToolSessionIDKey = "tool_session_id"
	GatewayToolOwnerSubKey  = "tool_owner_sub"
)

// ToolUpstream is one tool session the gateway routes to: the session ID that
// names its public hostname, the subject of the user who owns it, and the
// in-cluster address of its UI.
type ToolUpstream struct {
	SessionID string
	OwnerSub  string
	Host      string
	Port      int
}

// routeFilters is keyed by the HTTP filter name the gateway's listener
// registers its ext_authz filter under.
type routeFilters struct {
	ExtAuthz extAuthzPerRoute `json:"envoy.filters.http.ext_authz"`
}

// extAuthzPerRoute keeps the listener's ext_authz check on and adds context
// extensions to it. It has no way to disable the check.
type extAuthzPerRoute struct {
	Type          string        `json:"@type"`
	CheckSettings checkSettings `json:"check_settings"`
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
// endpoint Envoy accepts.
func (t ToolUpstream) routable() bool {
	return ValidGatewayToolSessionID(t.SessionID) && t.OwnerSub != "" && validGatewayUpstream(t.Host, t.Port)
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

// appendGatewayTools adds one virtual host and one cluster per tool session.
func appendGatewayTools(vhs []virtualHost, clusters []cluster, domain string, tools []ToolUpstream) ([]virtualHost, []cluster) {
	for _, t := range tools {
		vhs = append(vhs, gatewayToolVirtualHost(domain, t))
		clusters = append(clusters, gatewayCluster(gatewayToolHostPrefix+t.SessionID, t.Host, t.Port))
	}
	return vhs, clusters
}

// gatewayToolVirtualHost answers exactly t-<id>.<domain>, never a wildcard,
// and carries no CORS policy: a tool's UI is same-origin with itself, and
// with no policy Envoy's CORS filter adds no Access-Control-Allow-* header,
// so a browser lets no other origin read a response.
//
// The route matches prefix "/" because path_separated_prefix cannot be "/"
// (Envoy requires it to end in a character other than "/"), and on a host
// that serves one session alone "/" is the whole host.
func gatewayToolVirtualHost(domain string, t ToolUpstream) virtualHost {
	name := gatewayToolHostPrefix + t.SessionID
	return virtualHost{
		Name:    name,
		Domains: []string{name + "." + domain},
		Routes: []route{{
			Match: routeMatch{Prefix: "/"},
			Action: &routeAction{
				Cluster:        name,
				Timeout:        gatewayToolRouteTimeout,
				IdleTimeout:    gatewayToolIdleTimeout,
				UpgradeConfigs: []upgradeConfig{{UpgradeType: gatewayToolUpgradeType}},
			},
			TypedPerFilterConfig: &routeFilters{ExtAuthz: extAuthzPerRoute{
				Type: gatewayExtAuthzPerRouteTypeURL,
				CheckSettings: checkSettings{ContextExtensions: map[string]string{
					GatewayToolSessionIDKey: t.SessionID,
					GatewayToolOwnerSubKey:  t.OwnerSub,
				}},
			}},
		}},
	}
}
