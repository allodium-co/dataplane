package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/allodium-co/dataplane/internal/domain"
)

// GatewayRoutes is the xDS server the gateway's Envoys get their routes and
// clusters from. *gatewayxds.Server satisfies it.
type GatewayRoutes interface {
	Publish(ctx context.Context, rds, cds []byte, warehouseIDs []string) error
	Routed(nodeIDs []string, warehouseID string) bool
}

var errNoGatewayXDS = errors.New("the gateway is on but no xDS server is configured")

// SyncWarehouseRoutes renders the gateway's routes from the warehouse and
// tool session Services that exist, plus the catalog route to Polaris and
// the query-log route to its reader, and publishes them to the gateway's xDS
// server. Every created warehouse and session gets a route whether or not
// its pod is ready yet: Envoy answers 503 for an unready one, which tells a
// browser more than a 404.
//
// It is a no-op when no gateway domain is configured. With a domain but no
// valid workspace origin it publishes nothing and returns the render error,
// so the routes Envoy already has stay in place until the config is fixed. An
// unusable catalog or query-log URL only drops that one route, and a failed
// tool session listing only the tool routes, each with a warning: the
// warehouse routes depend on none of them.
func (e *Executor) SyncWarehouseRoutes(ctx context.Context) error {
	if e.cfg.GatewayDomain == "" {
		return nil
	}
	if e.gateway == nil {
		return errNoGatewayXDS
	}
	ups, err := e.warehouseUpstreams(ctx)
	if err != nil {
		return err
	}
	routes, err := domain.RenderGatewayRoutes(e.cfg.gatewayDomains(), e.cfg.GatewayWorkspaceOrigin, ups, e.gatewayServices(), e.gatewayToolUpstreams(ctx))
	if err != nil {
		return fmt.Errorf("render gateway routes: %w", err)
	}
	logSkippedGatewayRoutes(routes)
	if err := e.gateway.Publish(ctx, routes.RDS, routes.CDS, routedWarehouseIDs(ups)); err != nil {
		return fmt.Errorf("publish gateway routes: %w", err)
	}
	return nil
}

// logSkippedGatewayRoutes warns about each warehouse and tool session the
// render left out; the rest of the routes are published regardless.
func logSkippedGatewayRoutes(routes domain.GatewayRoutes) {
	for _, id := range routes.SkippedWarehouses {
		slog.Warn("gateway routes: skipping warehouse whose ID cannot be a hostname label", "warehouse_id", id)
	}
	for _, id := range routes.SkippedTools {
		slog.Warn("gateway routes: skipping tool session", "session_id", id)
	}
}

func routedWarehouseIDs(ups []domain.WarehouseUpstream) []string {
	ids := make([]string, 0, len(ups))
	for _, u := range ups {
		if domain.ValidGatewayWarehouseID(u.ID) {
			ids = append(ids, u.ID)
		}
	}
	return ids
}

// WarehouseRouted reports whether every Ready gateway pod has applied routes
// and clusters that contain the warehouse. With no gateway domain there is
// nothing to wait for, so it is always true.
func (e *Executor) WarehouseRouted(ctx context.Context, warehouseID string) (bool, error) {
	if e.cfg.GatewayDomain == "" {
		return true, nil
	}
	if e.gateway == nil {
		return false, errNoGatewayXDS
	}
	pods, err := e.readyGatewayPods(ctx)
	if err != nil {
		return false, err
	}
	return e.gateway.Routed(pods, warehouseID), nil
}

// readyGatewayPods lists the names of the gateway pods that are Ready and not
// terminating, which are the Envoys' xDS node IDs.
func (e *Executor) readyGatewayPods(ctx context.Context) ([]string, error) {
	pods, err := e.listGatewayPods(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(pods))
	for _, p := range pods {
		if p.serving() {
			names = append(names, p.Metadata.Name)
		}
	}
	return names, nil
}

// listGatewayPods lists every gateway pod, ready or not.
func (e *Executor) listGatewayPods(ctx context.Context) ([]pod, error) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods?%s",
		e.cfg.Namespace, url.Values{"labelSelector": {e.cfg.GatewayPodSelector}}.Encode())
	body, status, err := e.k8s.Get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list gateway pods: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list gateway pods: HTTP %d", status)
	}
	var list podList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode gateway pods: %w", err)
	}
	return list.Items, nil
}

type podList struct {
	Items []pod `json:"items"`
}

type pod struct {
	Metadata struct {
		Name              string            `json:"name"`
		Labels            map[string]string `json:"labels"`
		DeletionTimestamp *string           `json:"deletionTimestamp"`
		CreationTimestamp string            `json:"creationTimestamp"`
	} `json:"metadata"`
	Spec struct {
		Containers []struct {
			Ports []struct {
				Name          string `json:"name"`
				ContainerPort int    `json:"containerPort"`
			} `json:"ports"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Reason     string `json:"reason"`
		PodIP      string `json:"podIP"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

// serving reports whether the pod is Ready and not terminating.
func (p pod) serving() bool {
	return p.Metadata.DeletionTimestamp == nil && p.ready()
}

func (p pod) ready() bool {
	for _, c := range p.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True"
		}
	}
	return false
}

// warehouseUpstreams lists the warehouse coordinator Services and maps each to
// the in-cluster address the gateway proxies to.
func (e *Executor) warehouseUpstreams(ctx context.Context) ([]domain.WarehouseUpstream, error) {
	path := fmt.Sprintf(
		"/api/v1/namespaces/%s/services?labelSelector=app=%s,managed-by=%s",
		e.cfg.Namespace, appLabel, managedBy,
	)
	body, status, err := e.k8s.Get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("list warehouse services: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list warehouse services: HTTP %d", status)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode warehouse services: %w", err)
	}
	ups := make([]domain.WarehouseUpstream, 0, len(list.Items))
	for _, item := range list.Items {
		if id := item.Metadata.Labels["warehouse-id"]; id != "" {
			ups = append(ups, e.warehouseUpstream(id))
		}
	}
	return ups, nil
}

func (e *Executor) warehouseUpstream(id string) domain.WarehouseUpstream {
	return domain.WarehouseUpstream{
		ID:   id,
		Host: fmt.Sprintf("%s.%s.svc.cluster.local", whShortName(id), e.cfg.Namespace),
		Port: trinoPort,
	}
}

// gatewayToolUpstreams is the tool sessions to route, or none (with a
// warning) when they cannot be listed.
func (e *Executor) gatewayToolUpstreams(ctx context.Context) []domain.ToolUpstream {
	tools, err := e.toolUpstreams(ctx)
	if err != nil {
		slog.Warn("gateway routes: no tool session routes", "err", err)
		return nil
	}
	return tools
}

// toolUpstreams lists the tool session Services and maps each to the
// session it serves, its owner, and its in-cluster address. A Service the
// renderer cannot route, such as one without an owner or a port, is passed
// on for the renderer to skip with a warning.
func (e *Executor) toolUpstreams(ctx context.Context) ([]domain.ToolUpstream, error) {
	body, status, err := e.k8s.Get(ctx, e.namespacePath("services")+"?labelSelector="+domain.ToolSessionSelector)
	if err != nil {
		return nil, fmt.Errorf("list tool session services: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list tool session services: HTTP %d", status)
	}
	var list struct {
		Items []toolService `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode tool session services: %w", err)
	}
	tools := make([]domain.ToolUpstream, 0, len(list.Items))
	for _, svc := range list.Items {
		if id := svc.Metadata.Labels[domain.ToolSessionLabelID]; id != "" {
			tools = append(tools, domain.ToolUpstream{
				SessionID:    id,
				OwnerSub:     svc.Metadata.Annotations[domain.ToolSessionOwnerAnnotation],
				Host:         fmt.Sprintf("%s.%s.svc.cluster.local", domain.ToolSessionName(id), e.cfg.Namespace),
				Port:         svc.toolPort(),
				IdentityPort: svc.identityPort(),
			})
		}
	}
	return tools, nil
}

type toolService struct {
	Metadata struct {
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		Ports []struct {
			Name string `json:"name"`
			Port int    `json:"port"`
		} `json:"ports"`
	} `json:"spec"`
}

// toolPort is the Service's first port not named for the identity
// container, or 0 when it has none, so the tool's own routes never reach
// the identity container whatever order the ports are listed in.
func (s toolService) toolPort() int {
	for _, p := range s.Spec.Ports {
		if p.Name != domain.ToolIdentityPortName {
			return p.Port
		}
	}
	return 0
}

// identityPort is the port named for the session's identity container, or
// 0 when the session has no kernel identity.
func (s toolService) identityPort() int {
	for _, p := range s.Spec.Ports {
		if p.Name == domain.ToolIdentityPortName {
			return p.Port
		}
	}
	return 0
}

// gatewayServices is the data plane's own services the gateway routes a
// fixed hostname to, each left out when its URL gives no usable address.
func (e *Executor) gatewayServices() domain.GatewayServices {
	return domain.GatewayServices{
		Catalog:  e.gatewayCatalogUpstream(),
		QueryLog: e.gatewayQueryLogUpstream(),
	}
}

// gatewayCatalogUpstream is the Polaris address the catalog route forwards
// to, taken from the same Iceberg REST URL the warehouses use, or nil (with
// a warning) when that URL gives no usable address.
func (e *Executor) gatewayCatalogUpstream() *domain.CatalogUpstream {
	up, err := parseServiceUpstream(e.cfg.IcebergRestURL, e.cfg.Namespace)
	if err != nil {
		slog.Warn("gateway routes: no catalog route", "iceberg_rest_url", e.cfg.IcebergRestURL, "error", err)
		return nil
	}
	return up
}

// gatewayQueryLogUpstream is the query-log reader's address, or nil when no
// reader URL is configured, which leaves the query log out of the gateway,
// and nil with a warning when the URL gives no usable address.
func (e *Executor) gatewayQueryLogUpstream() *domain.QueryLogUpstream {
	if e.cfg.GatewayQueryLogURL == "" {
		return nil
	}
	up, err := parseServiceUpstream(e.cfg.GatewayQueryLogURL, e.cfg.Namespace)
	if err != nil {
		slog.Warn("gateway routes: no query-log route", "gateway_query_log_url", e.cfg.GatewayQueryLogURL, "error", err)
		return nil
	}
	return up
}

// parseServiceUpstream takes the host and port from the URL of one of the
// data plane's services, such as http://polaris:8181/api/catalog; the path
// is ignored, since the gateway routes each service's API paths itself. A
// port left out defaults by scheme. A host without a dot is a Service name
// in namespace and is qualified to its cluster FQDN, as the warehouse
// coordinators are, so Envoy's resolution does not depend on the pod's DNS
// search domains.
func parseServiceUpstream(rawURL, namespace string) (*domain.ServiceUpstream, error) {
	if rawURL == "" {
		return nil, errors.New("the URL is not set")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse the URL: %w", err)
	}
	port, err := servicePort(u)
	if err != nil {
		return nil, err
	}
	host := strings.ToLower(u.Hostname())
	if host != "" && !strings.Contains(host, ".") {
		host = fmt.Sprintf("%s.%s.svc.cluster.local", host, namespace)
	}
	up := domain.ServiceUpstream{Host: host, Port: port}
	if !up.Valid() {
		return nil, fmt.Errorf("the URL has no usable host and port (got %q, %d)", host, port)
	}
	return &up, nil
}

// servicePort is the URL's explicit port, or the scheme's default.
func servicePort(u *url.URL) (int, error) {
	if p := u.Port(); p != "" {
		return strconv.Atoi(p)
	}
	switch u.Scheme {
	case "http":
		return 80, nil
	case "https":
		return 443, nil
	}
	return 0, fmt.Errorf("the URL scheme %q has no default port", u.Scheme)
}
