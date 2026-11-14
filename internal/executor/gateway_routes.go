package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/allodium-co/dataplane/internal/domain"
)

// The gateway chart mounts this ConfigMap and points Envoy's filesystem xDS at
// its two keys, so the name, labels and keys are a contract with that chart.
const (
	gatewayRoutesConfigMap = "gateway-routes"
	gatewayRoutesComponent = "gateway-routes"
	gatewayRoutesRDSKey    = "rds.yaml"
	gatewayRoutesCDSKey    = "cds.yaml"
)

// SyncWarehouseRoutes renders the gateway's routes from the warehouse Services
// that exist and writes them to the gateway-routes ConfigMap. Every created
// warehouse gets a route whether or not its coordinator is ready yet: Envoy
// answers 503 for an unready one, which tells a browser more than a 404.
//
// It is a no-op when no gateway domain is configured. With a domain but no
// valid workspace origin it writes nothing and returns the render error, so
// the routes Envoy already has stay in place until the config is fixed.
func (e *Executor) SyncWarehouseRoutes(ctx context.Context) error {
	if e.cfg.GatewayDomain == "" {
		return nil
	}
	ups, err := e.warehouseUpstreams(ctx)
	if err != nil {
		return err
	}
	rds, cds, skipped, err := domain.RenderGatewayRoutes(e.cfg.GatewayDomain, e.cfg.GatewayWorkspaceOrigin, ups)
	if err != nil {
		return fmt.Errorf("render gateway routes: %w", err)
	}
	for _, id := range skipped {
		slog.Warn("gateway routes: skipping warehouse whose ID cannot be a hostname label", "warehouse_id", id)
	}
	return e.writeGatewayRoutes(ctx, map[string]string{
		gatewayRoutesRDSKey: string(rds),
		gatewayRoutesCDSKey: string(cds),
	})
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

// writeGatewayRoutes creates the ConfigMap, or merge-patches its data when it
// differs, and writes nothing when it already matches so Envoy never reloads
// for an unchanged set. It never deletes the ConfigMap: Envoy is watching the
// mounted files, and even a brief gap would drop every route.
func (e *Executor) writeGatewayRoutes(ctx context.Context, data map[string]string) error {
	path := fmt.Sprintf("/api/v1/namespaces/%s/configmaps/%s", e.cfg.Namespace, gatewayRoutesConfigMap)
	body, status, err := e.k8s.Get(ctx, path)
	if err != nil {
		return fmt.Errorf("get configmap %s: %w", gatewayRoutesConfigMap, err)
	}
	if status == http.StatusNotFound {
		return e.createGatewayRoutes(ctx, data)
	}
	if status != http.StatusOK {
		return fmt.Errorf("get configmap %s: HTTP %d", gatewayRoutesConfigMap, status)
	}
	var current struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &current); err != nil {
		return fmt.Errorf("decode configmap %s: %w", gatewayRoutesConfigMap, err)
	}
	if !gatewayRoutesDiffer(current.Data, data) {
		return nil
	}
	return e.patchGatewayRoutes(ctx, path, data)
}

// patchGatewayRoutes merge-patches the agent's keys and labels in place, so
// Envoy sees one atomic update of the mounted files.
func (e *Executor) patchGatewayRoutes(ctx context.Context, path string, data map[string]string) error {
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"labels": gatewayRoutesLabels()},
		"data":     data,
	})
	if err != nil {
		return err
	}
	if err := e.k8s.Patch(ctx, path, patch); err != nil {
		return fmt.Errorf("patch configmap %s: %w", gatewayRoutesConfigMap, err)
	}
	return nil
}

func (e *Executor) createGatewayRoutes(ctx context.Context, data map[string]string) error {
	collection := fmt.Sprintf("/api/v1/namespaces/%s/configmaps", e.cfg.Namespace)
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      gatewayRoutesConfigMap,
			"namespace": e.cfg.Namespace,
			"labels":    gatewayRoutesLabels(),
		},
		"data": data,
	})
	if err != nil {
		return err
	}
	status, err := e.k8s.Post(ctx, collection, body)
	if err != nil {
		return fmt.Errorf("create configmap %s: %w", gatewayRoutesConfigMap, err)
	}
	if status >= 400 {
		return fmt.Errorf("create configmap %s: HTTP %d", gatewayRoutesConfigMap, status)
	}
	return nil
}

// gatewayRoutesDiffer compares only the keys the agent owns, so a key someone
// else added to the ConfigMap does not trigger a patch on every reconcile.
func gatewayRoutesDiffer(current, desired map[string]string) bool {
	for k, v := range desired {
		if current[k] != v {
			return true
		}
	}
	return false
}

func gatewayRoutesLabels() map[string]string {
	return map[string]string{
		"managed-by":                  managedBy,
		"app.kubernetes.io/component": gatewayRoutesComponent,
	}
}
