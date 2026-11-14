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

// gatewayWarehouseIDPattern is an RFC 1123 label: an ID that matches it can sit
// in a hostname without escaping, so no ID can smuggle a dot, a wildcard or a
// second domain into a virtual host.
var gatewayWarehouseIDPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// gatewayDomainPattern is one or more dot-separated RFC 1123 labels, with no
// port, wildcard or trailing dot: the gateway strips the port from the Host
// header before matching, and a wildcard here would let one virtual host
// answer for names it does not own.
var gatewayDomainPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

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
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	Routes  []route  `json:"routes"`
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
// warehouse gets Envoy's 404 rather than some warehouse's coordinator.
//
// Upstreams whose ID cannot be a hostname label are left out and returned in
// skipped, so one bad ID never takes down every other warehouse's route. The
// output is sorted by ID and its version is a hash of its content, so the same
// set of warehouses always renders byte-identical files and an unchanged set
// never makes Envoy reload.
func RenderGatewayRoutes(domain string, ups []WarehouseUpstream) (rds, cds []byte, skipped []string, err error) {
	if len(domain) > maxGatewayDomainLen || !gatewayDomainPattern.MatchString(domain) {
		return nil, nil, nil, fmt.Errorf("gateway domain %q is not a lowercase DNS name of at most %d characters", domain, maxGatewayDomainLen)
	}
	valid, skipped := selectGatewayUpstreams(ups)

	routes := routeConfiguration{
		Type:         gatewayRouteTypeURL,
		Name:         gatewayRouteConfigName,
		VirtualHosts: make([]virtualHost, 0, len(valid)),
	}
	clusters := make([]cluster, 0, len(valid))
	for _, u := range valid {
		routes.VirtualHosts = append(routes.VirtualHosts, gatewayVirtualHost(domain, u.ID))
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

func gatewayVirtualHost(domain, id string) virtualHost {
	name := gatewayHostPrefix + id
	return virtualHost{
		Name:    name,
		Domains: []string{name + "." + domain},
		Routes: []route{{
			Match:  routeMatch{Prefix: "/"},
			Action: routeAction{Cluster: name, Timeout: gatewayRouteTimeout},
		}},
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
