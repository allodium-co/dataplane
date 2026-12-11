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
	// for the whole life of a query. It also bounds a rules import, whose
	// own deadline in the verifier (ruleapp.DefaultImportTimeout, 50s) must
	// stay below it.
	gatewayRouteTimeout = "60s"
	// gatewayConnectTimeout is how long Envoy waits for a TCP connection to a
	// coordinator before it answers 503.
	gatewayConnectTimeout = "5s"
	// gatewayHostPrefix names both the virtual host and the cluster, and is the
	// leftmost label of the warehouse's public hostname.
	gatewayHostPrefix = "wh-"
	// gatewayStatementPath and gatewayInfoPath are the parts of Trino's HTTP
	// API that its clients use, see gatewayVirtualHost.
	gatewayStatementPath = "/v1/statement"
	gatewayInfoPath      = "/v1/info"
	// maxGatewayWarehouseIDLen keeps gatewayHostPrefix+id within the 63-octet
	// limit of a single DNS label.
	maxGatewayWarehouseIDLen = 63 - len(gatewayHostPrefix)
	// maxGatewayDomainLen leaves room for the "wh-<id>." label in front of the
	// domain within the 253-octet limit of a whole DNS name. The shorter
	// "catalog." and "query-log." labels fit whenever that one does, and so
	// do a tool session's "t-<id>." and "k-<id>.", which are held to the same
	// 63-octet label.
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
	// GatewayToolSignInPath issues the single-use code that opens one of the
	// caller's tool hosts, answered by the verifier, which holds the tool
	// sessions and serves the code on this exact path. It sits on the catalog
	// host because the workspace already calls that host with its DPoP-bound
	// token, and the code is issued only after ext_authz has verified it.
	// Matched exactly, like the catalog list.
	GatewayToolSignInPath = "/api/allodium/v1/tool-sign-in-codes"
	// gatewayToolSignInMethods must match the whole :method value.
	gatewayToolSignInMethods = "^(POST|OPTIONS)$"
	// GatewayRulesPath lists, creates, updates and deletes a catalog's row
	// filters and column masks, answered by the verifier, which keeps them
	// in the data plane's Postgres and asks Polaris, with the caller's own
	// token, whether the caller may manage access on the catalog. Matched
	// exactly, like the catalog list: every identifier travels in the query
	// string, never in the path. The rules paths are exported so the
	// verifier's tests can hold its handler to the same paths.
	GatewayRulesPath = "/api/allodium/v1/rules"
	// gatewayRulesMethods must match the whole :method value.
	gatewayRulesMethods = "^(GET|POST|PUT|DELETE|OPTIONS)$"
	// GatewayRulesExportPath downloads a catalog's whole rule set as one
	// document, GatewayRulesHistoryPath reads its change history, and
	// GatewayRulesStatusPath says whether rules may be written on the data
	// plane at all. All three are reads.
	GatewayRulesExportPath  = GatewayRulesPath + "/export"
	GatewayRulesHistoryPath = GatewayRulesPath + "/history"
	GatewayRulesStatusPath  = GatewayRulesPath + "/status"
	// gatewayRulesReadMethods must match the whole :method value.
	gatewayRulesReadMethods = "^(GET|OPTIONS)$"
	// GatewayRulesImportPath replaces a catalog's whole rule set with an
	// uploaded document. The verifier dry-runs each imported rule on a
	// warehouse within a deadline it keeps below gatewayRouteTimeout, so an
	// import that runs long fails there, with nothing stored, rather than
	// being cut off by Envoy while it may still store: raising neither
	// without the other keeps that order. The body is not buffered for
	// ext_authz (the route carries no per-filter config), so the verifier's
	// own handler, not Envoy, caps its size.
	GatewayRulesImportPath = GatewayRulesPath + "/import"
	// gatewayRulesImportMethods must match the whole :method value.
	gatewayRulesImportMethods = "^(POST|OPTIONS)$"
	// gatewayCatalogListCluster is the verifier's listener for the catalog
	// list, the groups, the tool sign-in codes and the access rules, a
	// static cluster in the
	// gateway chart's Envoy bootstrap, not one the agent renders.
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
	// gatewayCatalogGenericTableAccessDelegationHeader is the generic-tables
	// API's own header asking Polaris for storage access. Polaris 1.9.1
	// accepts it and ignores it, but a later release may honour it, so every
	// forwarded request loses it too, rather than relying on an upgrade
	// being caught here.
	gatewayCatalogGenericTableAccessDelegationHeader = "polaris-generic-table-access-delegation"
)

// The method-override headers some HTTP frameworks honour to treat a request
// as another method than its :method. The verifier allows a catalog write by
// its method and path, so every request forwarded to Polaris loses them: no
// upstream may be talked into running an allowed POST as a DELETE or PUT.
const (
	gatewayHTTPMethodOverrideHeader = "x-http-method-override"
	gatewayHTTPMethodHeader         = "x-http-method"
	gatewayMethodOverrideHeader     = "x-method-override"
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
	// x-trino-user, x-trino-original-user, x-trino-extra-credential and
	// x-trino-trace-token are deliberately absent: the gateway strips the
	// first two, overwrites the third with the verified token and the fourth
	// with its subject, so identity only ever comes from the token, and
	// advertising them would invite clients to send them.
	gatewayCORSAllowHeaders = "authorization, dpop, content-type, " +
		"x-trino-source, x-trino-catalog, x-trino-schema, x-trino-path, " +
		"x-trino-time-zone, x-trino-language, x-trino-session, " +
		"x-trino-role, x-trino-prepared-statement, x-trino-transaction-id, " +
		"x-trino-client-info, x-trino-client-tags, x-trino-client-capabilities, " +
		"x-trino-resource-estimate, x-trino-query-data-encoding"
	// gatewayCORSExposeHeaders are the response headers a browser script may
	// read. www-authenticate carries the DPoP error (such as a nonce or an
	// expired token) the client needs to refresh and retry; retry-after is
	// how long to wait out a denial that ends by itself, such as a subject
	// over its proof quota or a warming replay store; the x-trino-set-*,
	// clear-*, prepare and transaction headers are how Trino tells the client
	// to update its session state between requests.
	gatewayCORSExposeHeaders = "www-authenticate, retry-after, " +
		"x-trino-set-catalog, x-trino-set-schema, x-trino-set-path, " +
		"x-trino-set-session, x-trino-clear-session, x-trino-set-role, " +
		"x-trino-added-prepare, x-trino-deallocated-prepare, " +
		"x-trino-started-transaction-id, x-trino-clear-transaction-id, " +
		"x-trino-set-authorization-user, x-trino-reset-authorization-user"
	// gatewayCORSMaxAge lets a browser cache a preflight for ten minutes, so a
	// query's nextUri polling does not pay for a preflight on every request.
	gatewayCORSMaxAge = "600"
)

// The query-log virtual host routes query-log.<domain> to the query-log
// reader, so the workspace UI reads the query history with the user's own
// token through the same verified entry point as the warehouses and the
// catalog; ext_authz checks every request on it like any other. Its name is
// both the virtual host's and the cluster's. It cannot collide with a
// warehouse's, a tool session's or an identity host's, which start with
// "wh-", "t-" and "k-", nor with the fixed names of the catalog, the kernel
// callback host, the default or the unrouted cluster.
const (
	gatewayQueryLogName = "query-log"
	// gatewayQueryLogAPIPath is the reader's one read API. Matched exactly,
	// and for GET and the CORS preflight only, so every other path or method
	// on the host, the reader's health endpoint among them, gets Envoy's 404
	// for matching no route.
	gatewayQueryLogAPIPath = "/api/query-log/v1/queries"
	// gatewayQueryLogMethods must match the whole :method value. OPTIONS is
	// there for the CORS filter, which answers a preflight only on a request
	// that matches a route.
	gatewayQueryLogMethods = "^(GET|OPTIONS)$"
	// gatewayQueryLogCORSAllowMethods is the read and its preflight, the only
	// methods the host routes.
	gatewayQueryLogCORSAllowMethods = "GET, OPTIONS"
	// gatewayQueryLogCORSAllowHeaders are the bearer token and its DPoP
	// proof. A GET carries no body, so no content type.
	gatewayQueryLogCORSAllowHeaders = "authorization, dpop"
	// gatewayQueryLogCORSExposeHeaders: www-authenticate carries the DPoP
	// error the client needs to refresh and retry, and retry-after how long
	// to wait out a quota or warming denial.
	gatewayQueryLogCORSExposeHeaders = "www-authenticate, retry-after"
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
	// error the client needs to refresh and retry, retry-after how long to
	// wait out a quota or warming denial, etag lets the UI make
	// conditional table loads, and content-disposition carries the file
	// name of a rules export, which a browser script cannot read otherwise.
	gatewayCatalogCORSExposeHeaders = "www-authenticate, retry-after, etag, content-disposition"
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

// ServiceUpstream is the in-cluster address of one of the data plane's own
// services that the gateway routes a fixed hostname under its domain to.
type ServiceUpstream struct {
	Host string
	Port int
}

// CatalogUpstream is the Polaris catalog the gateway routes catalog.<domain>
// to.
type CatalogUpstream = ServiceUpstream

// QueryLogUpstream is the query-log reader the gateway routes
// query-log.<domain> to.
type QueryLogUpstream = ServiceUpstream

// Valid reports whether u can be a cluster endpoint: a lowercase DNS name or
// IPv4 address and a TCP port. Envoy rejects a whole cluster update over one
// bad endpoint, so an invalid one must never reach it.
func (u ServiceUpstream) Valid() bool {
	return validGatewayUpstream(u.Host, u.Port)
}

// GatewayServices are the data plane's own services the gateway routes a
// fixed hostname to. Each one that is nil is left out of the render, virtual
// host and cluster alike.
type GatewayServices struct {
	// Catalog is Polaris, routed as catalog.<domain>.
	Catalog *CatalogUpstream
	// QueryLog is the query-log reader, routed as query-log.<domain>.
	QueryLog *QueryLogUpstream
}

// validGatewayUpstream is the endpoint check every rendered cluster passes: a
// lowercase DNS name or IPv4 address of at most 253 octets and a TCP port.
func validGatewayUpstream(host string, port int) bool {
	return port > 0 && port <= 65535 &&
		len(host) <= maxGatewayUpstreamHostLen && gatewayUpstreamHostPattern.MatchString(host)
}

// GatewayRoutes is one render of the gateway's routes and clusters: RDS and
// CDS are Envoy DiscoveryResponses as JSON, and the skipped lists name the
// warehouses and tool sessions left out because they cannot be routed.
type GatewayRoutes struct {
	RDS, CDS          []byte
	SkippedWarehouses []string
	SkippedTools      []string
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
	Name                 string                 `json:"name"`
	Domains              []string               `json:"domains"`
	Routes               []route                `json:"routes"`
	ResponseHeadersToAdd []headerValueOption    `json:"response_headers_to_add,omitempty"`
	TypedPerFilterConfig *typedPerFilterConfigs `json:"typed_per_filter_config,omitempty"`
}

// headerValueOption is one header Envoy adds to every response on a virtual
// host, whether it came from an upstream or from Envoy itself, and what it
// does when the response already carries a header of that name.
type headerValueOption struct {
	Header       headerValue `json:"header"`
	AppendAction string      `json:"append_action"`
}

type headerValue struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// typedPerFilterConfigs is keyed by the HTTP filter name the gateway's
// listener registers its CORS filter under. A virtual host without one has
// no CORS policy, so the CORS filter admits no cross-origin read of it but
// on a route that carries a policy of its own.
type typedPerFilterConfigs struct {
	CORS corsPolicy `json:"envoy.filters.http.cors"`
}

type corsPolicy struct {
	Type                   string        `json:"@type"`
	AllowOriginStringMatch []stringMatch `json:"allow_origin_string_match"`
	AllowMethods           string        `json:"allow_methods"`
	AllowHeaders           string        `json:"allow_headers"`
	ExposeHeaders          string        `json:"expose_headers,omitempty"`
	AllowCredentials       bool          `json:"allow_credentials"`
	MaxAge                 string        `json:"max_age"`
}

type stringMatch struct {
	Exact string `json:"exact"`
}

// route carries exactly one of a route action, a direct response or a
// redirect.
type route struct {
	Match                  routeMatch        `json:"match"`
	Action                 *routeAction      `json:"route,omitempty"`
	DirectResponse         *directResponse   `json:"direct_response,omitempty"`
	Redirect               *redirectAction   `json:"redirect,omitempty"`
	RequestHeadersToRemove []string          `json:"request_headers_to_remove,omitempty"`
	TypedPerFilterConfig   routeFilterConfig `json:"typed_per_filter_config,omitempty"`
}

// routeFilterConfig is a route's typed_per_filter_config: *routeFilters on
// a route to an upstream, *kernelStatusRouteFilters on the identity host's
// kernel status route, *callbackRouteFilters on a kernel callback redirect.
// It is closed to those three, so no other route can be given a config that
// switches ext_authz off.
type routeFilterConfig interface {
	isRouteFilterConfig()
}

// routeMatch carries exactly one of a prefix, an exact path or a regex.
type routeMatch struct {
	Prefix    string          `json:"prefix,omitempty"`
	Path      string          `json:"path,omitempty"`
	SafeRegex *regexMatcher   `json:"safe_regex,omitempty"`
	Headers   []headerMatcher `json:"headers,omitempty"`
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

// redirectAction has Envoy answer with a redirect itself, so the request
// never reaches an upstream.
type redirectAction struct {
	HTTPSRedirect bool   `json:"https_redirect"`
	HostRedirect  string `json:"host_redirect"`
	PathRedirect  string `json:"path_redirect"`
	ResponseCode  string `json:"response_code"`
}

type routeAction struct {
	Cluster           string             `json:"cluster"`
	Timeout           string             `json:"timeout"`
	IdleTimeout       string             `json:"idle_timeout,omitempty"`
	UpgradeConfigs    []upgradeConfig    `json:"upgrade_configs,omitempty"`
	MaxStreamDuration *maxStreamDuration `json:"max_stream_duration,omitempty"`
}

// maxStreamDuration ends a stream on the route once it has been open this
// long, however busy it is. With GrpcTimeoutHeaderMax set, a request's
// grpc-timeout header, capped at that value, takes the place of
// MaxStreamDuration for the request's stream, whatever its content type.
type maxStreamDuration struct {
	MaxStreamDuration    string `json:"max_stream_duration"`
	GrpcTimeoutHeaderMax string `json:"grpc_timeout_header_max,omitempty"`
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

type GatewayDomains struct {
	Dataplane string
	Tools     string
}

func ValidGatewayDomain(name string) bool {
	return len(name) <= maxGatewayDomainLen && gatewayDomainPattern.MatchString(name)
}

// ValidGatewayWarehouseID reports whether id can name a warehouse's gateway
// hostname: an RFC 1123 label short enough that "wh-"+id is still one label.
func ValidGatewayWarehouseID(id string) bool {
	return len(id) <= maxGatewayWarehouseIDLen && gatewayWarehouseIDPattern.MatchString(id)
}

// RenderGatewayRoutes renders the gateway's routes (RDS) and clusters (CDS)
// for ups, one virtual host and one cluster per warehouse, plus one of each
// for the catalog and for the query-log reader when services names them, and
// one of each per tool session.
// A tool session with a kernel identity adds a virtual host and a cluster
// for its identity container, and when any session has one, the kernel
// callback host follows the tool sessions. Both are Envoy
// DiscoveryResponses as JSON.
//
// The last virtual host is a default that never reaches an upstream: it
// routes to a cluster with no endpoints, so a Host that names no known
// warehouse gets Envoy's 503. Every virtual host but a tool session's, its
// identity host's and the callback host's carries a CORS policy that admits
// workspaceOrigin and no other origin, so a browser can read that 503 too.
// Those have none: a tool's UI and its identity container are each
// same-origin with themselves, and the callback host only redirects. The
// one exception is the identity host's kernel status route, which carries a
// policy of its own admitting workspaceOrigin alone, so the workspace can
// read whether the kernel is signed in and nothing else from that host.
//
// Upstreams whose ID cannot be a hostname label are left out and returned in
// SkippedWarehouses, so one bad ID never takes down every other warehouse's
// route; tool sessions that cannot be routed are left out the same way and
// returned in SkippedTools. A catalog or query-log upstream that is not Valid
// is an error. The warehouses are sorted by ID, the catalog comes after them,
// then the query-log reader, then the tool sessions, sorted by ID, each
// followed by its identity host, then the callback host with its routes in
// the same order, and the version is a hash of the content, so the same input
// always renders byte-identical output and an unchanged one never makes Envoy
// reload. Without a query-log upstream the render is exactly what it is for a
// gateway that has no query-log reader.
func RenderGatewayRoutes(domains GatewayDomains, workspaceOrigin string, ups []WarehouseUpstream, services GatewayServices, tools []ToolUpstream) (GatewayRoutes, error) {
	if err := validateGatewayInputs(domains, workspaceOrigin, services); err != nil {
		return GatewayRoutes{}, err
	}
	domain := domains.Dataplane
	valid, skipped := selectGatewayUpstreams(ups)
	liveTools, skippedTools := selectGatewayTools(tools)
	cors := gatewayCORSPolicy(workspaceOrigin)

	routes := routeConfiguration{
		Type:         gatewayRouteTypeURL,
		Name:         gatewayRouteConfigName,
		VirtualHosts: make([]virtualHost, 0, len(valid)+len(liveTools)+3),
	}
	clusters := make([]cluster, 0, len(valid)+len(liveTools)+3)
	for _, u := range valid {
		routes.VirtualHosts = append(routes.VirtualHosts, gatewayVirtualHost(domain, u.ID, cors))
		clusters = append(clusters, gatewayCluster(gatewayHostPrefix+u.ID, u.Host, u.Port))
	}
	routes.VirtualHosts, clusters = appendGatewayServices(routes.VirtualHosts, clusters, domain, workspaceOrigin, services)
	routes.VirtualHosts, clusters = appendGatewayTools(routes.VirtualHosts, clusters, domains.Tools, workspaceOrigin, liveTools)
	routes.VirtualHosts = append(routes.VirtualHosts, gatewayDefaultVirtualHost(cors))
	clusters = append(clusters, gatewayUnroutedCluster())

	out := GatewayRoutes{SkippedWarehouses: skipped, SkippedTools: skippedTools}
	var err error
	if out.RDS, err = encodeDiscoveryResponse([]routeConfiguration{routes}); err != nil {
		return GatewayRoutes{}, err
	}
	if out.CDS, err = encodeDiscoveryResponse(clusters); err != nil {
		return GatewayRoutes{}, err
	}
	return out, nil
}

// appendGatewayServices appends the catalog's virtual host and cluster, then
// the query-log reader's, for each that services names.
func appendGatewayServices(vhs []virtualHost, clusters []cluster, domain, workspaceOrigin string, services GatewayServices) ([]virtualHost, []cluster) {
	if c := services.Catalog; c != nil {
		vhs = append(vhs, gatewayCatalogVirtualHost(domain, workspaceOrigin))
		clusters = append(clusters, gatewayCluster(gatewayCatalogName, c.Host, c.Port))
	}
	if q := services.QueryLog; q != nil {
		vhs = append(vhs, gatewayQueryLogVirtualHost(domain, workspaceOrigin))
		clusters = append(clusters, gatewayCluster(gatewayQueryLogName, q.Host, q.Port))
	}
	return vhs, clusters
}

// validateGatewayInputs rejects a domain, origin or service upstream that
// would put an unservable hostname, an unintended CORS origin or an endpoint
// Envoy refuses into Envoy's config.
func validateGatewayInputs(domains GatewayDomains, workspaceOrigin string, services GatewayServices) error {
	if !ValidGatewayDomain(domains.Dataplane) {
		return fmt.Errorf("gateway domain %q is not a lowercase DNS name of at most %d characters", domains.Dataplane, maxGatewayDomainLen)
	}
	if !ValidGatewayDomain(domains.Tools) {
		return fmt.Errorf("tools domain %q is not a lowercase DNS name of at most %d characters", domains.Tools, maxGatewayDomainLen)
	}
	if !ValidGatewayWorkspaceOrigin(workspaceOrigin) {
		return fmt.Errorf("gateway workspace origin %q is not https://host[:port] (http:// only for localhost)", workspaceOrigin)
	}
	return validateGatewayServices(services)
}

// validateGatewayServices rejects a catalog or query-log upstream Envoy would
// refuse as a cluster endpoint.
func validateGatewayServices(services GatewayServices) error {
	if c := services.Catalog; c != nil && !c.Valid() {
		return fmt.Errorf("gateway catalog upstream %q port %d is not a lowercase host and a TCP port", c.Host, c.Port)
	}
	if q := services.QueryLog; q != nil && !q.Valid() {
		return fmt.Errorf("gateway query-log upstream %q port %d is not a lowercase host and a TCP port", q.Host, q.Port)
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

// gatewayVirtualHost routes a warehouse's client protocol and nothing else:
// a statement's submission, the nextUri paths its client follows and cancels
// under /v1/statement/, and the server info clients read. Every other path
// gets Envoy's 404 for matching no route. Trino serves much more on the same
// port to any signed-in user: its query API and web UI show each query's
// plan and operator statistics, and a plan carries the filter and mask SQL a
// query ran under, the query-local mask's salt for that very query, and
// counts of the rows a filter later removed. A path holding a ';' gets a 404
// before the forwards: Envoy's normalisation doesn't read "..;" as a dot
// segment, and a server that strips path parameters before resolving dots
// would take /v1/statement/..;/query past the statement prefix. Trino's
// clients never send one.
func gatewayVirtualHost(domain, id string, cors corsPolicy) virtualHost {
	name := gatewayHostPrefix + id
	forward := func(m routeMatch) route {
		return route{Match: m, Action: &routeAction{Cluster: name, Timeout: gatewayRouteTimeout}}
	}
	return virtualHost{
		Name:    name,
		Domains: []string{name + "." + domain},
		Routes: []route{
			{Match: routeMatch{SafeRegex: &regexMatcher{Regex: gatewayCatalogMatrixParamRegex}}, DirectResponse: &directResponse{Status: 404}},
			forward(routeMatch{Path: gatewayStatementPath}),
			forward(routeMatch{Prefix: gatewayStatementPath + "/"}),
			forward(routeMatch{Path: gatewayInfoPath}),
		},
		TypedPerFilterConfig: &typedPerFilterConfigs{CORS: cors},
	}
}

func gatewayDefaultVirtualHost(cors corsPolicy) virtualHost {
	return virtualHost{
		Name:                 gatewayDefaultName,
		Domains:              []string{"*"},
		Routes:               []route{{Match: routeMatch{Prefix: "/"}, Action: &routeAction{Cluster: gatewayUnroutedName, Timeout: gatewayRouteTimeout}}},
		TypedPerFilterConfig: &typedPerFilterConfigs{CORS: cors},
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
// and the catalog list, the groups, the tool sign-in codes and the access
// rules to the verifier, and nothing else. The token endpoint, any path with a matrix
// parameter, and the endpoints that hand out storage or principal
// credentials get a 404 from Envoy before the forwarding routes are tried,
// and every other path gets Envoy's 404 for matching no route, so Polaris's
// health and metrics endpoints are never reachable from a browser.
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
			gatewayVerifierRoute(GatewayToolSignInPath, gatewayToolSignInMethods),
			gatewayVerifierRoute(GatewayRulesPath, gatewayRulesMethods),
			gatewayVerifierRoute(GatewayRulesExportPath, gatewayRulesReadMethods),
			gatewayVerifierRoute(GatewayRulesImportPath, gatewayRulesImportMethods),
			gatewayVerifierRoute(GatewayRulesHistoryPath, gatewayRulesReadMethods),
			gatewayVerifierRoute(GatewayRulesStatusPath, gatewayRulesReadMethods),
			gatewayCatalogForward(gatewayCatalogAPIPrefix),
			gatewayCatalogForward(gatewayCatalogManagementPrefix),
		},
		TypedPerFilterConfig: &typedPerFilterConfigs{CORS: gatewayCatalogCORSPolicy(workspaceOrigin)},
	}
}

func gatewayVerifierRoute(path, methods string) route {
	return gatewayExactRoute(path, methods, gatewayCatalogListCluster)
}

// gatewayExactRoute forwards exactly path, for the methods its regex matches
// in full, to cluster. It carries no per-filter config, so ext_authz checks
// every request it forwards.
func gatewayExactRoute(path, methods, cluster string) route {
	return route{
		Match: routeMatch{
			Path:    path,
			Headers: []headerMatcher{{Name: ":method", StringMatch: regexStringMatch{SafeRegex: regexMatcher{Regex: methods}}}},
		},
		Action: &routeAction{Cluster: cluster, Timeout: gatewayRouteTimeout},
	}
}

// gatewayQueryLogVirtualHost routes the query-log reader's one read API and
// nothing else: any other path or method matches no route and gets Envoy's
// 404, so the reader's health endpoint is never reachable from a browser.
func gatewayQueryLogVirtualHost(domain, workspaceOrigin string) virtualHost {
	return virtualHost{
		Name:                 gatewayQueryLogName,
		Domains:              []string{gatewayQueryLogName + "." + domain},
		Routes:               []route{gatewayExactRoute(gatewayQueryLogAPIPath, gatewayQueryLogMethods, gatewayQueryLogName)},
		TypedPerFilterConfig: &typedPerFilterConfigs{CORS: gatewayQueryLogCORSPolicy(workspaceOrigin)},
	}
}

// bufferSettings is ext_authz's BufferSettings: how much of a request body
// Envoy holds back and hands the verifier with the check. AllowPartialMessage
// has no omitempty, so the rendered config says false in so many words.
type bufferSettings struct {
	MaxRequestBytes     int  `json:"max_request_bytes"`
	AllowPartialMessage bool `json:"allow_partial_message"`
	PackAsBytes         bool `json:"pack_as_bytes"`
}

// gatewayCatalogForward forwards prefix to Polaris with the user's own token.
// Polaris checks the locations a write sets but not the files a commit's
// snapshots list, so a user who may write one table could otherwise point
// it at another table's files. The verifier closes that by allowing only the
// writes the workspace UI makes, and it decides on the body, so this route
// marks its checks with GatewayCatalogGuardKey and has Envoy hand the
// verifier the whole body.
//
// AllowPartialMessage is false on purpose: a body over
// GatewayCatalogMaxBodyBytes gets Envoy's own 413 and is neither checked nor
// forwarded, so the verifier never allows a write on the strength of its
// first part. PackAsBytes asks for the body as raw bytes rather than a UTF-8
// string. Should Envoy send it as a string instead, the bytes of a valid
// UTF-8 body are the same and the verifier reads that, and a body that is not
// valid UTF-8 is refused either way: the verifier refuses it, or Envoy's
// check request fails and Envoy, failing closed, answers 503.
//
// The route carries the ext_authz key alone. Envoy looks per-filter config
// up per filter name, so the CORS filter still finds the virtual host's
// policy.
func gatewayCatalogForward(prefix string) route {
	return route{
		Match:  routeMatch{Prefix: prefix},
		Action: &routeAction{Cluster: gatewayCatalogName, Timeout: gatewayRouteTimeout},
		RequestHeadersToRemove: []string{
			gatewayCatalogAccessDelegationHeader,
			gatewayCatalogGenericTableAccessDelegationHeader,
			gatewayHTTPMethodOverrideHeader,
			gatewayHTTPMethodHeader,
			gatewayMethodOverrideHeader,
		},
		TypedPerFilterConfig: &routeFilters{ExtAuthz: extAuthzPerRoute{
			Type: gatewayExtAuthzPerRouteTypeURL,
			CheckSettings: checkSettings{
				ContextExtensions: map[string]string{GatewayCatalogGuardKey: "true"},
				WithRequestBody: &bufferSettings{
					MaxRequestBytes:     GatewayCatalogMaxBodyBytes,
					AllowPartialMessage: false,
					PackAsBytes:         true,
				},
			},
		}},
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

// gatewayQueryLogCORSPolicy admits the workspace origin only, to the read
// and its preflight, with credentials off for the same reason as
// gatewayCORSPolicy.
func gatewayQueryLogCORSPolicy(workspaceOrigin string) corsPolicy {
	return corsPolicy{
		Type:                   gatewayCORSTypeURL,
		AllowOriginStringMatch: []stringMatch{{Exact: workspaceOrigin}},
		AllowMethods:           gatewayQueryLogCORSAllowMethods,
		AllowHeaders:           gatewayQueryLogCORSAllowHeaders,
		ExposeHeaders:          gatewayQueryLogCORSExposeHeaders,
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
