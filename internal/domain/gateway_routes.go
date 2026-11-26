package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
)

// The browser gateway is an Envoy that gets its routes and clusters from the
// agent over xDS. The gateway chart depends on every name below, so they are
// a contract with it, not tuning knobs.
const (
	gatewayRouteConfigName = "warehouses"
	gatewayDefaultName     = "default"
	gatewayUnroutedName    = "unrouted"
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
	// domain within the 253-octet limit of a whole DNS name. The shorter
	// "catalog." label fits whenever that one does.
	maxGatewayDomainLen = 253 - 64
	// maxGatewayUpstreamHostLen is the 253-octet limit of a whole DNS name.
	maxGatewayUpstreamHostLen = 253
)

// The catalog virtual host routes catalog.<domain> to Polaris, so the
// workspace UI reads the catalog with the user's own token through the same
// verified entry point as the warehouses. Its name is both the virtual host's
// and the cluster's, and cannot collide with a warehouse's, which always
// starts with gatewayHostPrefix.
//
// The blocked paths below are matched against the path as Envoy routes it:
// the listener has already resolved dot segments and decoded percent-encoded
// unreserved characters (normalize_path), merged repeated slashes
// (merge_slashes) and rejected any request with an encoded slash
// (path_with_escaped_slashes_action), and a safe_regex must match the whole
// path without its query string. The credential regexes allow a trailing
// slash because JAX-RS, which Polaris routes with, matches a resource path
// with or without one. They block every method: JAX-RS answers HEAD from a
// GET resource, and a browser needs no method on these paths.
const (
	gatewayCatalogName = "catalog"
	// gatewayCatalogOAuthPrefix is Polaris's internal token endpoint (client
	// credentials and token exchange). The browser already holds its tenant
	// token, and exchanging it there could mint a Polaris-internal token that
	// is not bound to the browser's DPoP key, so the gateway never forwards
	// to it.
	gatewayCatalogOAuthPrefix = "/api/catalog/v1/oauth/"
	// gatewayCatalogMatrixParamRegex matches any path holding a ';'. Polaris's
	// JAX-RS stack strips ;matrix parameters from a path segment before
	// matching it, so /api/catalog/v1;x/oauth/tokens would reach the token
	// endpoint past the prefix block above. No Iceberg REST or management
	// client sends a raw ';' (names are percent-encoded), so nothing
	// legitimate is lost.
	gatewayCatalogMatrixParamRegex = ".*;.*"
	// gatewayCatalogStorageAccessRegex matches the table endpoints under
	// /v1/{prefix}/namespaces/{namespace}/tables/{table}/ that can hand the
	// caller object-storage access: credentials (loadCredentials), sign
	// (request signing), and plan, plan/{plan-id} and tasks (server-side scan
	// planning, whose results may carry storage credentials). A browser must
	// never hold storage access, the same reason the access delegation header
	// is stripped, and no browser catalog client plans scans. Iceberg's REST
	// spec has none of these for views, which have no data files of their own.
	gatewayCatalogStorageAccessRegex = `^/api/catalog/v1/[^/]+/namespaces/[^/]+/tables/[^/]+/(credentials|sign|plan(/[^/]+)?|tasks)/?$`
	// gatewayCatalogPrincipalRotateRegex matches the management API's rotate
	// and reset of a principal's credentials. Both answer with a new client
	// secret, a credential not bound to the browser's DPoP key, and would let
	// a browser admin take over the engines' principals or the identity
	// sync's own.
	gatewayCatalogPrincipalRotateRegex = `^/api/management/v1/principals/[^/]+/(rotate|reset)/?$`
	// gatewayCatalogListPath is the gateway's own catalog list, answered by
	// the verifier rather than Polaris, which lets only service_admin list
	// catalogs. Matched exactly, and for GET and the CORS preflight only, so
	// every other method or path under /api/allodium/ gets Envoy's 404.
	gatewayCatalogListPath = "/api/allodium/v1/catalogs"
	// gatewayCatalogListMethods must match the whole :method value. OPTIONS
	// is there for the CORS filter, which answers a preflight only on a
	// request that matches a route.
	gatewayCatalogListMethods = "^(GET|OPTIONS)$"
	// gatewayCatalogGroupsPath lists and creates the principal roles that
	// stand for IdP groups, answered by the verifier because Polaris lets
	// only service_admin list or create principal roles. Matched exactly,
	// like the catalog list.
	gatewayCatalogGroupsPath = "/api/allodium/v1/groups"
	// gatewayCatalogGroupsMethods must match the whole :method value.
	gatewayCatalogGroupsMethods = "^(GET|POST|OPTIONS)$"
	// gatewayCatalogListCluster is the verifier's listener for the catalog
	// list and the groups, a static cluster in the gateway chart's Envoy
	// bootstrap, not one the agent renders.
	gatewayCatalogListCluster = "authz-catalogs"
	// gatewayCatalogAPIPrefix is the Iceberg REST catalog API.
	gatewayCatalogAPIPrefix = "/api/catalog/"
	// gatewayCatalogManagementPrefix is Polaris's management API (catalogs,
	// principals, roles, grants).
	gatewayCatalogManagementPrefix = "/api/management/v1/"
	// gatewayCatalogAccessDelegationHeader asks Polaris to vend short-lived
	// object-storage credentials with a table load. A browser must never
	// receive storage credentials, so every forwarded request loses it.
	gatewayCatalogAccessDelegationHeader = "x-iceberg-access-delegation"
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
	// x-trino-user, x-trino-original-user and x-trino-extra-credential are
	// deliberately absent: the gateway strips the first two and overwrites the
	// third with the verified token, so identity only ever comes from the
	// token, and advertising them would invite clients to send them.
	gatewayCORSAllowHeaders = "authorization, dpop, content-type, " +
		"x-trino-source, x-trino-catalog, x-trino-schema, x-trino-path, " +
		"x-trino-time-zone, x-trino-language, x-trino-trace-token, x-trino-session, " +
		"x-trino-role, x-trino-prepared-statement, x-trino-transaction-id, " +
		"x-trino-client-info, x-trino-client-tags, x-trino-client-capabilities, " +
		"x-trino-resource-estimate, x-trino-query-data-encoding"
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

// The catalog virtual host's CORS policy: the same single workspace origin,
// with the methods and headers of Polaris's REST APIs instead of Trino's.
const (
	// gatewayCatalogCORSAllowMethods covers the Iceberg REST and management
	// APIs: reads, creates and commits, updates, drops, and the preflight.
	gatewayCatalogCORSAllowMethods = "GET, HEAD, POST, PUT, DELETE, OPTIONS"
	// gatewayCatalogCORSAllowHeaders are the bearer token, its DPoP proof,
	// the JSON content type, and if-none-match, which carries the etag back
	// on a conditional table load. x-iceberg-access-delegation is
	// deliberately absent: the gateway strips it, and advertising it would
	// invite a browser to ask for storage credentials.
	gatewayCatalogCORSAllowHeaders = "authorization, dpop, content-type, if-none-match"
	// gatewayCatalogCORSExposeHeaders: www-authenticate carries the DPoP
	// error the client needs to refresh and retry, and etag lets the UI make
	// conditional table loads.
	gatewayCatalogCORSExposeHeaders = "www-authenticate, etag"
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

// gatewayUpstreamHostPattern is one or more dot-separated RFC 1123 labels,
// which also admits a dotted IPv4 address.
var gatewayUpstreamHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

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

// CatalogUpstream is the in-cluster address of the Polaris catalog the
// gateway routes catalog.<domain> to.
type CatalogUpstream struct {
	Host string
	Port int
}

// Valid reports whether u can be a cluster endpoint: a lowercase DNS name or
// IPv4 address and a TCP port. Envoy rejects a whole cluster update over one
// bad endpoint, so an invalid one must never reach it.
func (u CatalogUpstream) Valid() bool {
	return u.Port > 0 && u.Port <= 65535 &&
		len(u.Host) <= maxGatewayUpstreamHostLen && gatewayUpstreamHostPattern.MatchString(u.Host)
}

// discoveryResponse is an Envoy DiscoveryResponse as JSON.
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

// route carries either a route action or a direct response, never both.
type route struct {
	Match                  routeMatch      `json:"match"`
	Action                 *routeAction    `json:"route,omitempty"`
	DirectResponse         *directResponse `json:"direct_response,omitempty"`
	RequestHeadersToRemove []string        `json:"request_headers_to_remove,omitempty"`
	// SPIKE fields.
	Redirect             map[string]any `json:"redirect,omitempty"`
	ResponseHeadersToAdd []any          `json:"response_headers_to_add,omitempty"`
	TypedPerFilterConfig map[string]any `json:"typed_per_filter_config,omitempty"`
}

// routeMatch carries exactly one of a prefix, an exact path or a regex.
type routeMatch struct {
	Prefix    string          `json:"prefix,omitempty"`
	Path      string          `json:"path,omitempty"`
	SafeRegex *regexMatcher   `json:"safe_regex,omitempty"`
	Headers   []headerMatcher `json:"headers,omitempty"`
	// SPIKE fields.
	QueryParameters     []any  `json:"query_parameters,omitempty"`
	PathSeparatedPrefix string `json:"path_separated_prefix,omitempty"`
}

type regexMatcher struct {
	Regex string `json:"regex"`
}

type headerMatcher struct {
	Name        string           `json:"name"`
	StringMatch regexStringMatch `json:"string_match"`
}

type regexStringMatch struct {
	SafeRegex regexMatcher `json:"safe_regex"`
}

type directResponse struct {
	Status int `json:"status"`
}

type routeAction struct {
	Cluster string `json:"cluster"`
	Timeout string `json:"timeout"`
	// SPIKE fields.
	IdleTimeout    string `json:"idle_timeout,omitempty"`
	UpgradeConfigs []any  `json:"upgrade_configs,omitempty"`
}

type cluster struct {
	Type            string         `json:"@type"`
	Name            string         `json:"name"`
	DiscoveryType   string         `json:"type"`
	ConnectTimeout  string         `json:"connect_timeout"`
	DNSLookupFamily string         `json:"dns_lookup_family,omitempty"`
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

// RenderGatewayRoutes renders the gateway's routes (rds) and clusters (cds)
// for ups, one virtual host and one cluster per warehouse, plus one of each
// for the catalog when catalog is non-nil. Both are Envoy DiscoveryResponses
// as JSON.
//
// The last virtual host is a default that never reaches an upstream: it
// routes to a cluster with no endpoints, so a Host that names no known
// warehouse gets Envoy's 503. Every virtual host carries a CORS policy that
// admits workspaceOrigin and no other origin, so a browser can read that 503
// too.
//
// Upstreams whose ID cannot be a hostname label are left out and returned in
// skipped, so one bad ID never takes down every other warehouse's route. A
// catalog that is not Valid is an error. The warehouses are sorted by ID and
// the catalog comes after them, and the version is a hash of the content, so
// the same input always renders byte-identical output and an unchanged one
// never makes Envoy reload.
func RenderGatewayRoutes(domain, workspaceOrigin string, ups []WarehouseUpstream, catalog *CatalogUpstream) (rds, cds []byte, skipped []string, err error) {
	if err := validateGatewayInputs(domain, workspaceOrigin, catalog); err != nil {
		return nil, nil, nil, err
	}
	valid, skipped := selectGatewayUpstreams(ups)
	cors := gatewayCORSPolicy(workspaceOrigin)

	routes := routeConfiguration{
		Type:         gatewayRouteTypeURL,
		Name:         gatewayRouteConfigName,
		VirtualHosts: make([]virtualHost, 0, len(valid)+2),
	}
	clusters := make([]cluster, 0, len(valid)+2)
	for _, u := range valid {
		routes.VirtualHosts = append(routes.VirtualHosts, gatewayVirtualHost(domain, u.ID, cors))
		clusters = append(clusters, gatewayCluster(gatewayHostPrefix+u.ID, u.Host, u.Port))
	}
	if catalog != nil {
		routes.VirtualHosts = append(routes.VirtualHosts, gatewayCatalogVirtualHost(domain, workspaceOrigin))
		clusters = append(clusters, gatewayCluster(gatewayCatalogName, catalog.Host, catalog.Port))
	}
	routes.VirtualHosts = append(routes.VirtualHosts, gatewayDefaultVirtualHost(cors))
	clusters = append(clusters, gatewayUnroutedCluster())

	if rds, err = encodeDiscoveryResponse([]routeConfiguration{routes}); err != nil {
		return nil, nil, nil, err
	}
	if cds, err = encodeDiscoveryResponse(clusters); err != nil {
		return nil, nil, nil, err
	}
	return rds, cds, skipped, nil
}

// validateGatewayInputs rejects a domain, origin or catalog that would put an
// unservable hostname, an unintended CORS origin or an endpoint Envoy refuses
// into Envoy's config.
func validateGatewayInputs(domain, workspaceOrigin string, catalog *CatalogUpstream) error {
	if len(domain) > maxGatewayDomainLen || !gatewayDomainPattern.MatchString(domain) {
		return fmt.Errorf("gateway domain %q is not a lowercase DNS name of at most %d characters", domain, maxGatewayDomainLen)
	}
	if !ValidGatewayWorkspaceOrigin(workspaceOrigin) {
		return fmt.Errorf("gateway workspace origin %q is not https://host[:port] (http:// only for localhost)", workspaceOrigin)
	}
	if catalog != nil && !catalog.Valid() {
		return fmt.Errorf("gateway catalog upstream %q port %d is not a lowercase host and a TCP port", catalog.Host, catalog.Port)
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
			Action: &routeAction{Cluster: name, Timeout: gatewayRouteTimeout},
		}},
		TypedPerFilterConfig: typedPerFilterConfigs{CORS: cors},
	}
}

func gatewayDefaultVirtualHost(cors corsPolicy) virtualHost {
	return virtualHost{
		Name:                 gatewayDefaultName,
		Domains:              []string{"*"},
		Routes:               []route{{Match: routeMatch{Prefix: "/"}, Action: &routeAction{Cluster: gatewayUnroutedName, Timeout: gatewayRouteTimeout}}},
		TypedPerFilterConfig: typedPerFilterConfigs{CORS: cors},
	}
}

func gatewayUnroutedCluster() cluster {
	return cluster{
		Type:           gatewayClusterTypeURL,
		Name:           gatewayUnroutedName,
		DiscoveryType:  "STATIC",
		ConnectTimeout: gatewayConnectTimeout,
		LoadAssignment: loadAssignment{ClusterName: gatewayUnroutedName, Endpoints: []localityEndpoint{}},
	}
}

// gatewayCatalogVirtualHost routes Polaris's catalog and management APIs,
// and the catalog list and the groups to the verifier, and nothing else. The token
// endpoint, any path with a matrix parameter, and the endpoints that hand
// out storage or principal credentials get a 404 from Envoy before the
// forwarding routes are tried, and every other path gets Envoy's 404 for
// matching no route, so Polaris's health and metrics endpoints are never
// reachable from a browser.
func gatewayCatalogVirtualHost(domain, workspaceOrigin string) virtualHost {
	notFound := &directResponse{Status: 404}
	return virtualHost{
		Name:    gatewayCatalogName,
		Domains: []string{gatewayCatalogName + "." + domain},
		Routes: []route{
			{Match: routeMatch{Prefix: gatewayCatalogOAuthPrefix}, DirectResponse: notFound},
			{Match: routeMatch{SafeRegex: &regexMatcher{Regex: gatewayCatalogMatrixParamRegex}}, DirectResponse: notFound},
			{Match: routeMatch{SafeRegex: &regexMatcher{Regex: gatewayCatalogStorageAccessRegex}}, DirectResponse: notFound},
			{Match: routeMatch{SafeRegex: &regexMatcher{Regex: gatewayCatalogPrincipalRotateRegex}}, DirectResponse: notFound},
			gatewayVerifierRoute(gatewayCatalogListPath, gatewayCatalogListMethods),
			gatewayVerifierRoute(gatewayCatalogGroupsPath, gatewayCatalogGroupsMethods),
			gatewayCatalogForward(gatewayCatalogAPIPrefix),
			gatewayCatalogForward(gatewayCatalogManagementPrefix),
		},
		TypedPerFilterConfig: typedPerFilterConfigs{CORS: gatewayCatalogCORSPolicy(workspaceOrigin)},
	}
}

func gatewayVerifierRoute(path, methods string) route {
	return route{
		Match: routeMatch{
			Path:    path,
			Headers: []headerMatcher{{Name: ":method", StringMatch: regexStringMatch{SafeRegex: regexMatcher{Regex: methods}}}},
		},
		Action: &routeAction{Cluster: gatewayCatalogListCluster, Timeout: gatewayRouteTimeout},
	}
}

func gatewayCatalogForward(prefix string) route {
	return route{
		Match:                  routeMatch{Prefix: prefix},
		Action:                 &routeAction{Cluster: gatewayCatalogName, Timeout: gatewayRouteTimeout},
		RequestHeadersToRemove: []string{gatewayCatalogAccessDelegationHeader},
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

// gatewayCatalogCORSPolicy admits the workspace origin only, with credentials
// off for the same reason as gatewayCORSPolicy.
func gatewayCatalogCORSPolicy(workspaceOrigin string) corsPolicy {
	return corsPolicy{
		Type:                   gatewayCORSTypeURL,
		AllowOriginStringMatch: []stringMatch{{Exact: workspaceOrigin}},
		AllowMethods:           gatewayCatalogCORSAllowMethods,
		AllowHeaders:           gatewayCatalogCORSAllowHeaders,
		ExposeHeaders:          gatewayCatalogCORSExposeHeaders,
		AllowCredentials:       false,
		MaxAge:                 gatewayCORSMaxAge,
	}
}

// gatewayCluster resolves an upstream Service by DNS. STRICT_DNS follows the
// ClusterIP if the Service is recreated. V4_ONLY because Envoy's default
// tries an AAAA lookup first, which on an IPv4 cluster only adds a failed
// query to every resolution.
func gatewayCluster(name, host string, port int) cluster {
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
					Endpoint: endpoint{Address: address{SocketAddress: socketAddress{Address: host, PortValue: port}}},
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

// ---------------------------------------------------------------------------
// SPIKE (throwaway): one tool UI behind the gateway at tools.<domain>.
//
// Corners cut on purpose, recorded in the spike findings:
//   - ext_authz is disabled on these routes: no token, no DPoP, no user check.
//   - in its place a single static cookie value gates the forward route. It
//     names no user and is set by visiting <prefix>_spike_login?k=<value>.
//   - one tool, one upstream, configured by environment variables on the agent.
// ---------------------------------------------------------------------------

// SpikeTool is the one tool upstream the spike routes to.
type SpikeTool struct {
	Prefix string // e.g. /tools/marimo-spike (leading slash, no trailing slash)
	Host   string
	Port   int
	Cookie string // the static cookie value that gates the forward route
}

const spikeToolCookieName = "allodium_spike_tool"

// RenderGatewayRoutesWithTool is RenderGatewayRoutes plus the spike's tool
// virtual host, inserted before the catch-all default.
func RenderGatewayRoutesWithTool(domain, workspaceOrigin string, ups []WarehouseUpstream, catalog *CatalogUpstream, tool *SpikeTool) (rds, cds []byte, skipped []string, err error) {
	rds, cds, skipped, err = RenderGatewayRoutes(domain, workspaceOrigin, ups, catalog)
	if err != nil || tool == nil {
		return rds, cds, skipped, err
	}
	var rd discoveryResponse[routeConfiguration]
	var cd discoveryResponse[cluster]
	if err := json.Unmarshal(rds, &rd); err != nil {
		return nil, nil, nil, err
	}
	if err := json.Unmarshal(cds, &cd); err != nil {
		return nil, nil, nil, err
	}
	vhs := rd.Resources[0].VirtualHosts
	last := vhs[len(vhs)-1]
	vhs = append(vhs[:len(vhs)-1], spikeToolVirtualHost(domain, tool, gatewayCORSPolicy(workspaceOrigin)), last)
	rd.Resources[0].VirtualHosts = vhs
	cd.Resources = append(cd.Resources, gatewayCluster("spike-tool", tool.Host, tool.Port))
	if rds, err = encodeDiscoveryResponse(rd.Resources); err != nil {
		return nil, nil, nil, err
	}
	if cds, err = encodeDiscoveryResponse(cd.Resources); err != nil {
		return nil, nil, nil, err
	}
	return rds, cds, skipped, nil
}

func spikeToolVirtualHost(domain string, tool *SpikeTool, cors corsPolicy) virtualHost {
	noAuthz := map[string]any{
		"envoy.filters.http.ext_authz": map[string]any{
			"@type":    "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
			"disabled": true,
		},
	}
	cookieRe := `(^|.*;\s*)` + spikeToolCookieName + `=` + regexp.QuoteMeta(tool.Cookie) + `(;.*)?`
	return virtualHost{
		Name:    "spike-tools",
		Domains: []string{"tools." + domain},
		Routes: []route{
			{
				// "Login": sets the static cookie and redirects into the tool.
				Match: routeMatch{
					Path:            tool.Prefix + "/_spike_login",
					QueryParameters: []any{map[string]any{"name": "k", "string_match": map[string]any{"exact": tool.Cookie}}},
				},
				Redirect: map[string]any{"path_redirect": tool.Prefix + "/", "strip_query": true, "scheme_redirect": "https", "response_code": "FOUND"},
				ResponseHeadersToAdd: []any{map[string]any{
					"header": map[string]any{
						"key":   "set-cookie",
						"value": spikeToolCookieName + "=" + tool.Cookie + "; Path=" + tool.Prefix + "; HttpOnly; Secure; SameSite=Strict",
					},
					"append_action": "APPEND_IF_EXISTS_OR_ADD",
				}},
				TypedPerFilterConfig: noAuthz,
			},
			{
				// Forward, only with the cookie. Websocket upgrade on, no
				// overall request timeout (the websocket lives for the whole
				// session), an idle timeout instead.
				Match: routeMatch{
					PathSeparatedPrefix: tool.Prefix,
					Headers:             []headerMatcher{{Name: "cookie", StringMatch: regexStringMatch{SafeRegex: regexMatcher{Regex: cookieRe}}}},
				},
				Action: &routeAction{
					Cluster:        "spike-tool",
					Timeout:        "0s",
					IdleTimeout:    "3600s",
					UpgradeConfigs: []any{map[string]any{"upgrade_type": "websocket"}},
				},
				TypedPerFilterConfig: noAuthz,
			},
			{
				Match:                routeMatch{Prefix: "/"},
				DirectResponse:       &directResponse{Status: 401},
				TypedPerFilterConfig: noAuthz,
			},
		},
		TypedPerFilterConfig: typedPerFilterConfigs{CORS: cors},
	}
}
