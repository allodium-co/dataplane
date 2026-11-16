package gatewayxds

import (
	"log/slog"
	"sync"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	serverv3 "github.com/envoyproxy/go-control-plane/pkg/server/v3"
)

// tracker records the versions each Envoy has ACKed and which warehouses
// each version routes.
type tracker struct {
	log *slog.Logger

	mu       sync.Mutex
	streams  map[int64]string
	nodes    map[string]*nodeAcks
	contents map[versionKey]map[string]struct{}
	current  map[string]string
	onChange func()
}

// nodeAcks holds the ACKs of a node's newest stream: an Envoy that reconnects
// starts a new stream before the old one is closed.
type nodeAcks struct {
	stream int64
	acked  map[string]string
}

type versionKey struct {
	typeURL string
	version string
}

func newTracker(log *slog.Logger) *tracker {
	return &tracker{
		log:      log,
		streams:  map[int64]string{},
		nodes:    map[string]*nodeAcks{},
		contents: map[versionKey]map[string]struct{}{},
		current:  map[string]string{},
	}
}

func (t *tracker) callbacks() serverv3.CallbackFuncs {
	return serverv3.CallbackFuncs{
		StreamRequestFunc: t.onStreamRequest,
		StreamClosedFunc:  t.onStreamClosed,
	}
}

func (t *tracker) setOnChange(fn func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.onChange = fn
}

func (t *tracker) onStreamRequest(streamID int64, req *discoveryv3.DiscoveryRequest) error {
	if notify := t.record(streamID, req); notify != nil {
		notify()
	}
	return nil
}

func (t *tracker) record(streamID int64, req *discoveryv3.DiscoveryRequest) func() {
	t.mu.Lock()
	defer t.mu.Unlock()
	acks := t.acksFor(streamID, req)
	version := req.GetVersionInfo()
	if acks == nil || version == "" || acks.acked[req.GetTypeUrl()] == version {
		return nil
	}
	acks.acked[req.GetTypeUrl()] = version
	t.gc()
	return t.onChange
}

func (t *tracker) acksFor(streamID int64, req *discoveryv3.DiscoveryRequest) *nodeAcks {
	node := t.bind(streamID, req.GetNode().GetId())
	if node == "" {
		return nil
	}
	if detail := req.GetErrorDetail(); detail != nil {
		t.log.Warn("gateway xds: Envoy rejected an update",
			"node_id", node, "type_url", req.GetTypeUrl(), "error", detail.GetMessage())
		return nil
	}
	acks, ok := t.nodes[node]
	if !ok || acks.stream != streamID {
		return nil
	}
	return acks
}

// bind returns the node ID of streamID, remembering it from the stream's
// first request that names one.
func (t *tracker) bind(streamID int64, nodeID string) string {
	if id, ok := t.streams[streamID]; ok {
		return id
	}
	if nodeID == "" {
		return ""
	}
	t.streams[streamID] = nodeID
	if acks, ok := t.nodes[nodeID]; !ok || acks.stream < streamID {
		t.nodes[nodeID] = &nodeAcks{stream: streamID, acked: map[string]string{}}
	}
	return nodeID
}

func (t *tracker) onStreamClosed(streamID int64, _ *corev3.Node) {
	if notify := t.forget(streamID); notify != nil {
		notify()
	}
}

func (t *tracker) forget(streamID int64) func() {
	t.mu.Lock()
	defer t.mu.Unlock()
	node, ok := t.streams[streamID]
	if !ok {
		return nil
	}
	delete(t.streams, streamID)
	acks, ok := t.nodes[node]
	if !ok || acks.stream != streamID {
		return nil
	}
	delete(t.nodes, node)
	t.gc()
	return t.onChange
}

func (t *tracker) publish(rdsVersion, cdsVersion string, warehouseIDs []string) {
	set := make(map[string]struct{}, len(warehouseIDs))
	for _, id := range warehouseIDs {
		set[id] = struct{}{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.contents[versionKey{resourcev3.RouteType, rdsVersion}] = set
	t.contents[versionKey{resourcev3.ClusterType, cdsVersion}] = set
	t.current[resourcev3.RouteType] = rdsVersion
	t.current[resourcev3.ClusterType] = cdsVersion
	t.gc()
}

// gc keeps the contents of current versions and of versions a connected node
// has ACKed, and forgets the rest.
func (t *tracker) gc() {
	keep := make(map[versionKey]bool, len(t.current)+2*len(t.nodes))
	for typeURL, version := range t.current {
		keep[versionKey{typeURL, version}] = true
	}
	for _, acks := range t.nodes {
		for typeURL, version := range acks.acked {
			keep[versionKey{typeURL, version}] = true
		}
	}
	for k := range t.contents {
		if !keep[k] {
			delete(t.contents, k)
		}
	}
}

func (t *tracker) routed(nodeIDs []string, warehouseID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(nodeIDs) == 0 {
		return false
	}
	for _, id := range nodeIDs {
		acks, ok := t.nodes[id]
		if !ok || !t.contains(acks, resourcev3.RouteType, warehouseID) || !t.contains(acks, resourcev3.ClusterType, warehouseID) {
			return false
		}
	}
	return true
}

func (t *tracker) contains(acks *nodeAcks, typeURL, warehouseID string) bool {
	_, ok := t.contents[versionKey{typeURL, acks.acked[typeURL]}][warehouseID]
	return ok
}
