// Package gatewayxds serves the browser gateway's routes and clusters to its
// Envoys over ADS (state of the world, API v3) and tracks which versions each
// Envoy has applied.
package gatewayxds

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	// decode resolves every typed_per_filter_config Any by its type URL, so
	// each per-filter config type the renderer emits must be registered here,
	// or every publish fails, warehouse routes included.
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/cors/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	serverv3 "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// snapshotKey is the one snapshot every gateway Envoy is served.
const snapshotKey = "gateway"

type sharedSnapshot struct{}

func (sharedSnapshot) ID(*corev3.Node) string { return snapshotKey }

// Server is the gateway's ADS server.
type Server struct {
	cache   cachev3.SnapshotCache
	tracker *tracker

	mu         sync.Mutex
	rdsVersion string
	cdsVersion string
}

// New returns a Server with no snapshot yet; Envoys that connect before the
// first Publish wait for it.
func New(log *slog.Logger) *Server {
	return &Server{
		cache:   cachev3.NewSnapshotCache(true, sharedSnapshot{}, nil),
		tracker: newTracker(log),
	}
}

// Publish serves a render from domain.RenderGatewayRoutes: rds and cds are its
// DiscoveryResponse documents and warehouseIDs the warehouses they route. A
// render whose versions match the current ones is a no-op.
func (s *Server) Publish(ctx context.Context, rds, cds []byte, warehouseIDs []string) error {
	rdsVersion, routes, err := decode(rds, func() *routev3.RouteConfiguration { return &routev3.RouteConfiguration{} })
	if err != nil {
		return fmt.Errorf("decode gateway routes: %w", err)
	}
	cdsVersion, clusters, err := decode(cds, func() *clusterv3.Cluster { return &clusterv3.Cluster{} })
	if err != nil {
		return fmt.Errorf("decode gateway clusters: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if rdsVersion == s.rdsVersion && cdsVersion == s.cdsVersion {
		return nil
	}
	snap := &cachev3.Snapshot{}
	snap.Resources[types.Route] = cachev3.NewResources(rdsVersion, routes)
	snap.Resources[types.Cluster] = cachev3.NewResources(cdsVersion, clusters)
	s.tracker.publish(rdsVersion, cdsVersion, warehouseIDs)
	if err := s.cache.SetSnapshot(ctx, snapshotKey, snap); err != nil {
		return fmt.Errorf("set gateway snapshot: %w", err)
	}
	s.rdsVersion, s.cdsVersion = rdsVersion, cdsVersion
	return nil
}

// Routed reports whether nodeIDs is non-empty and every node in it has
// applied a route version and a cluster version that both contain
// warehouseID.
func (s *Server) Routed(nodeIDs []string, warehouseID string) bool {
	return s.tracker.routed(nodeIDs, warehouseID)
}

func (s *Server) OnRoutingChange(fn func()) {
	s.tracker.setOnChange(fn)
}

// Serve answers ADS streams on lis until ctx is done, then stops gracefully.
func (s *Server) Serve(ctx context.Context, lis net.Listener) error {
	g := grpc.NewServer(
		grpc.ForceServerCodec(protoCodec{}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 20 * time.Second, PermitWithoutStream: true}),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 5 * time.Second}),
	)
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(g, serverv3.NewServer(ctx, s.cache, s.tracker.callbacks()))
	stop := context.AfterFunc(ctx, g.GracefulStop)
	defer stop()
	return g.Serve(lis)
}

// protoCodec is binary protobuf, what Envoy speaks.
type protoCodec struct{}

func (protoCodec) Marshal(v any) ([]byte, error) {
	m, ok := v.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("gateway xds: cannot marshal %T", v)
	}
	return proto.Marshal(m)
}

func (protoCodec) Unmarshal(data []byte, v any) error {
	m, ok := v.(proto.Message)
	if !ok {
		return fmt.Errorf("gateway xds: cannot unmarshal into %T", v)
	}
	return proto.Unmarshal(data, m)
}

func (protoCodec) Name() string { return "proto" }

type validatedMessage interface {
	proto.Message
	Validate() error
}

func decode[T validatedMessage](doc []byte, newMessage func() T) (string, []types.Resource, error) {
	var resp discoveryv3.DiscoveryResponse
	if err := protojson.Unmarshal(doc, &resp); err != nil {
		return "", nil, err
	}
	if resp.GetVersionInfo() == "" {
		return "", nil, errors.New("no version_info")
	}
	out := make([]types.Resource, 0, len(resp.GetResources()))
	for _, a := range resp.GetResources() {
		m := newMessage()
		if err := a.UnmarshalTo(m); err != nil {
			return "", nil, fmt.Errorf("resource %s: %w", a.GetTypeUrl(), err)
		}
		if err := m.Validate(); err != nil {
			return "", nil, err
		}
		out = append(out, m)
	}
	return resp.GetVersionInfo(), out, nil
}
