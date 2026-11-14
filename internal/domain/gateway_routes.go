package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
)

// The browser gateway is an Envoy that reads its routes and clusters from two
// filesystem-xDS files the agent keeps in a ConfigMap. The gateway chart
// mounts those files and depends on every name below, so they are a contract
// with it, not tuning knobs.
const (
	gatewayRouteConfigName = "warehouses"
	gatewayRouteTypeURL    = "type.googleapis.com/envoy.config.route.v3.RouteConfiguration"
	gatewayClusterTypeURL  = "type.googleapis.com/envoy.config.cluster.v3.Cluster"
	// gatewayRouteTimeout bounds one browser request to a coordinator. Trino's
	// client protocol polls nextUri, so no single request needs to stay open
	// for the whole life of a query.
	gatewayRouteTimeout = "60s"
	// gatewayConnectTimeout is how long Envoy waits for a TCP connection to a
	// coordinator before it answers 503.
	gatewayConnectTimeout = "5s"
	// gatewayHostPrefix names both the virtual host and the cluster, and is the
	// leftmost label of the warehouse's public hostname.
	gatewayHostPrefix = "wh-"
	// maxGatewayWarehouseIDLen keeps gatewayHostPrefix+id within the 63-octet
	// limit of a single DNS label.
	maxGatewayWarehouseIDLen = 63 - len(gatewayHostPrefix)
	// maxGatewayDomainLen leaves room for the "wh-<id>." label in front of the
	// domain within the 253-octet limit of a whole DNS name.
	maxGatewayDomainLen = 253 - 64
)

// The gateway's CORS policy. Envoy's CORS filter reads the policy from the
// route configuration, so it is rendered onto every warehouse virtual host.
const (
	gatewayCORSTypeURL = "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy"
	// gatewayCORSAllowMethods is what Trino's client protocol uses: POST to
	// submit a statement, GET to follow nextUri, DELETE to cancel, and OPTIONS
	// for the preflight itself.
	gatewayCORSAllowMethods = "GET, POST, DELETE, OPTIONS"
	// gatewayCORSAllowHeaders are the request headers a browser may send: the
	// bearer token and its DPoP proof, the JSON content type, and every Trino
	// client request header spelled out, since CORS has no prefix wildcard.
	// x-trino-user and x-trino-original-user are deliberately absent: the
	// gateway strips them so identity only ever comes from the verified
	// token, and advertising them would invite clients to send them.
	gatewayCORSAllowHeaders = "authorization, dpop, content-type, " +
		"x-trino-source, x-trino-catalog, x-trino-schema, x-trino-path, " +
		"x-trino-time-zone, x-trino-language, x-trino-trace-token, x-trino-session, " +
		"x-trino-role, x-trino-prepared-statement, x-trino-transaction-id, " +
		"x-trino-client-info, x-trino-client-tags, x-trino-client-capabilities, " +
		"x-trino-resource-estimate, x-trino-extra-credential, x-trino-query-data-encoding"
	// gatewayCORSExposeHeaders are the response headers a browser script may
	// read. www-authenticate carries the DPoP error (such as a nonce or an
	// expired token) the client needs to refresh and retry; the x-trino-set-*,
	// clear-*, prepare and transaction headers are how Trino tells the client
	// to update its session state between requests.
	gatewayCORSExposeHeaders = "www-authenticate, " +
		"x-trino-set-catalog, x-trino-set-schema, x-trino-set-path, " +
		"x-trino-set-session, x-trino-clear-session, x-trino-set-role, " +
		"x-trino-added-prepare, x-trino-deallocated-prepare, " +
		"x-trino-started-transaction-id, x-trino-clear-transaction-id, " +
		"x-trino-set-authorization-user, x-trino-reset-authorization-user"
	// gatewayCORSMaxAge lets a browser cache a preflight for ten minutes, so a
	// query's nextUri polling does not pay for a preflight on every request.
	gatewayCORSMaxAge = "600"
)

// gatewayWarehouseIDPattern is an RFC 1123 label: an ID that matches it can sit
// in a hostname without escaping, so no ID can smuggle a dot, a wildcard or a
// second domain into a virtual host.
var gatewayWarehouseIDPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// gatewayDomainPattern is two or more dot-separated RFC 1123 labels, with no
// port, wildcard or trailing dot: the gateway strips the port from the Host
// header before matching, and a wildcard here would let one virtual host
// answer for names it does not own. At least two labels, the same rule the
// compute chart applies to gateway.domain, because the wildcard certificate
// for *.<domain> cannot cover a single-label domain.
var gatewayDomainPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// The workspace origin is the one origin the gateway accepts cross-origin
// requests from, matched exactly. https is required; plain http only for
// localhost and *.localhost, which browsers treat as loopback secure contexts,
// so the exception serves local development and never a real deployment.
// These match the compute umbrella's render-time check of the same value.
var (
	gatewayHTTPSOriginPattern = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)
	gatewayLocalOriginPattern = regexp.MustCompile(`^http://([a-z0-9]([a-z0-9.-]*[a-z0-9])?\.)?localhost(:[0-9]{1,5})?$`)
)

// WarehouseUpstream is one warehouse the gateway routes to: the warehouse ID
// that names its public hostname, and the in-cluster address of its Trino
// coordinator.
type WarehouseUpstream struct {
	ID   string
	Host string
	Port int
}

// discoveryResponse is the envelope Envoy expects in a filesystem-xDS file.
type discoveryResponse[T any] struct {
	VersionInfo string `json:"version_info"`
	Resources   []T    `json:"resources"`
}

type routeConfiguration struct {
	Type         string        `json:"@type"`
	Name         string        `json:"name"`
	VirtualHosts []virtualHost `json:"virtual_hosts"`
}

type virtualHost struct {
	Name                 string                `json:"name"`
	Domains              []string              `json:"domains"`
	Routes               []route               `json:"routes"`
	TypedPerFilterConfig typedPerFilterConfigs `json:"typed_per_filter_config"`
}

// typedPerFilterConfigs is keyed by the HTTP filter name the gateway's
// listener registers its CORS filter under.
type typedPerFilterConfigs struct {
	CORS corsPolicy `json:"envoy.filters.http.cors"`
}

type corsPolicy struct {
	Type                   string        `json:"@type"`
	AllowOriginStringMatch []stringMatch `json:"allow_origin_string_match"`
	AllowMethods           string        `json:"allow_methods"`
	AllowHeaders           string        `json:"allow_headers"`
	ExposeHeaders          string        `json:"expose_headers"`
	AllowCredentials       bool          `json:"allow_credentials"`
	MaxAge                 string        `json:"max_age"`
}

type stringMatch struct {
	Exact string `json:"exact"`
}

type route struct {
	Match  routeMatch  `json:"match"`
	Action routeAction `json:"route"`
}

type routeMatch struct {
	Prefix string `json:"prefix"`
}

type routeAction struct {
	Cluster string `json:"cluster"`
	Timeout string `json:"timeout"`
}

type cluster struct {
	Type            string         `json:"@type"`
	Name            string         `json:"name"`
	DiscoveryType   string         `json:"type"`
	ConnectTimeout  string         `json:"connect_timeout"`
	DNSLookupFamily string         `json:"dns_lookup_family"`
	LoadAssignment  loadAssignment `json:"load_assignment"`
}

type loadAssignment struct {
	ClusterName string             `json:"cluster_name"`
	Endpoints   []localityEndpoint `json:"endpoints"`
}

type localityEndpoint struct {
	LBEndpoints []lbEndpoint `json:"lb_endpoints"`
}

type lbEndpoint struct {
	Endpoint endpoint `json:"endpoint"`
}

type endpoint struct {
	Address address `json:"address"`
}

type address struct {
	SocketAddress socketAddress `json:"socket_address"`
}

type socketAddress struct {
	Address   string `json:"address"`
	PortValue int    `json:"port_value"`
}

// ValidGatewayWorkspaceOrigin reports whether origin can be the gateway's one
// allowed CORS origin: https://host[:port] in lower case with no path, or
// http:// for localhost and *.localhost only.
func ValidGatewayWorkspaceOrigin(origin string) bool {
	return gatewayHTTPSOriginPattern.MatchString(origin) || gatewayLocalOriginPattern.MatchString(origin)
}

// ValidGatewayWarehouseID reports whether id can name a warehouse's gateway
// hostname: an RFC 1123 label short enough that "wh-"+id is still one label.
func ValidGatewayWarehouseID(id string) bool {
	return len(id) <= maxGatewayWarehouseIDLen && gatewayWarehouseIDPattern.MatchString(id)
}

// RenderGatewayRoutes renders the gateway's route (rds) and cluster (cds)
// files for ups, one virtual host and one cluster per warehouse. Both are
// Envoy DiscoveryResponses as JSON, which Envoy also accepts in a .yaml file.
//
// There is deliberately no default virtual host: a Host that names no known
// warehouse gets Envoy's 404 rather than some warehouse's coordinator. Every
// virtual host carries the same CORS policy, which admits workspaceOrigin and
// no other origin.
//
// Upstreams whose ID cannot be a hostname label are left out and returned in
// skipped, so one bad ID never takes down every other warehouse's route. The
// output is sorted by ID and its version is a hash of its content, so the same
// set of warehouses always renders byte-identical files and an unchanged set
// never makes Envoy reload.
func RenderGatewayRoutes(domain, workspaceOrigin string, ups []WarehouseUpstream) (rds, cds []byte, skipped []string, err error) {
	if err := validateGatewayInputs(domain, workspaceOrigin); err != nil {
		return nil, nil, nil, err
	}
	valid, skipped := selectGatewayUpstreams(ups)
	cors := gatewayCORSPolicy(workspaceOrigin)

	routes := routeConfiguration{
		Type:         gatewayRouteTypeURL,
		Name:         gatewayRouteConfigName,
		VirtualHosts: make([]virtualHost, 0, len(valid)),
	}
	clusters := make([]cluster, 0, len(valid))
	for _, u := range valid {
		routes.VirtualHosts = append(routes.VirtualHosts, gatewayVirtualHost(domain, u.ID, cors))
		clusters = append(clusters, gatewayCluster(u))
	}

	if rds, err = encodeDiscoveryResponse([]routeConfiguration{routes}); err != nil {
		return nil, nil, nil, err
	}
	if cds, err = encodeDiscoveryResponse(clusters); err != nil {
		return nil, nil, nil, err
	}
	return rds, cds, skipped, nil
}

// validateGatewayInputs rejects a domain or origin that would put an
// unservable hostname or an unintended CORS origin into Envoy's config.
func validateGatewayInputs(domain, workspaceOrigin string) error {
	if len(domain) > maxGatewayDomainLen || !gatewayDomainPattern.MatchString(domain) {
		return fmt.Errorf("gateway domain %q is not a lowercase DNS name of at most %d characters", domain, maxGatewayDomainLen)
	}
	if !ValidGatewayWorkspaceOrigin(workspaceOrigin) {
		return fmt.Errorf("gateway workspace origin %q is not https://host[:port] (http:// only for localhost)", workspaceOrigin)
	}
	return nil
}

// selectGatewayUpstreams sorts ups by ID, drops invalid IDs into skipped, and
// keeps only the first upstream per ID: Envoy rejects a whole RouteConfiguration
// that repeats a domain, so one duplicate would otherwise break every route.
func selectGatewayUpstreams(ups []WarehouseUpstream) (valid []WarehouseUpstream, skipped []string) {
	sorted := append([]WarehouseUpstream(nil), ups...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	valid = make([]WarehouseUpstream, 0, len(sorted))
	for _, u := range sorted {
		if !ValidGatewayWarehouseID(u.ID) {
			skipped = append(skipped, u.ID)
			continue
		}
		if len(valid) > 0 && valid[len(valid)-1].ID == u.ID {
			continue
		}
		valid = append(valid, u)
	}
	return valid, skipped
}

func gatewayVirtualHost(domain, id string, cors corsPolicy) virtualHost {
	name := gatewayHostPrefix + id
	return virtualHost{
		Name:    name,
		Domains: []string{name + "." + domain},
		Routes: []route{{
			Match:  routeMatch{Prefix: "/"},
			Action: routeAction{Cluster: name, Timeout: gatewayRouteTimeout},
		}},
		TypedPerFilterConfig: typedPerFilterConfigs{CORS: cors},
	}
}

// gatewayCORSPolicy admits the workspace origin only. Credentials stay off:
// the browser sends its token in the Authorization header, never a cookie, so
// there is nothing ambient for a cross-origin request to carry along.
func gatewayCORSPolicy(workspaceOrigin string) corsPolicy {
	return corsPolicy{
		Type:                   gatewayCORSTypeURL,
		AllowOriginStringMatch: []stringMatch{{Exact: workspaceOrigin}},
		AllowMethods:           gatewayCORSAllowMethods,
		AllowHeaders:           gatewayCORSAllowHeaders,
		ExposeHeaders:          gatewayCORSExposeHeaders,
		AllowCredentials:       false,
		MaxAge:                 gatewayCORSMaxAge,
	}
}

// gatewayCluster resolves the coordinator Service by DNS. STRICT_DNS follows
// the ClusterIP if the Service is recreated. V4_ONLY because Envoy's default
// tries an AAAA lookup first, which on an IPv4 cluster only adds a failed
// query to every resolution.
func gatewayCluster(u WarehouseUpstream) cluster {
	name := gatewayHostPrefix + u.ID
	return cluster{
		Type:            gatewayClusterTypeURL,
		Name:            name,
		DiscoveryType:   "STRICT_DNS",
		ConnectTimeout:  gatewayConnectTimeout,
		DNSLookupFamily: "V4_ONLY",
		LoadAssignment: loadAssignment{
			ClusterName: name,
			Endpoints: []localityEndpoint{{
				LBEndpoints: []lbEndpoint{{
					Endpoint: endpoint{Address: address{SocketAddress: socketAddress{Address: u.Host, PortValue: u.Port}}},
				}},
			}},
		},
	}
}

// encodeDiscoveryResponse wraps resources in a DiscoveryResponse whose
// version_info is a hash of the resources, so the version changes exactly
// when the content does. Struct fields marshal in declaration order, which is
// what makes the bytes stable.
func encodeDiscoveryResponse[T any](resources []T) ([]byte, error) {
	content, err := json.Marshal(resources)
	if err != nil {
		return nil, fmt.Errorf("encode gateway resources: %w", err)
	}
	sum := sha256.Sum256(content)
	out, err := json.MarshalIndent(discoveryResponse[T]{
		VersionInfo: hex.EncodeToString(sum[:]),
		Resources:   resources,
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode gateway discovery response: %w", err)
	}
	return out, nil
}
