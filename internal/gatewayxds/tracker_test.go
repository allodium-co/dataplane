package gatewayxds

import (
	"bytes"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
)

const (
	rds = resourcev3.RouteType
	cds = resourcev3.ClusterType
	whA = "0a1b2c3d-0000-4000-8000-000000000001"
	whB = "7f8e9d0c-0000-4000-8000-000000000002"
)

type event func(t *tracker)

func published(rdsVersion, cdsVersion string, ids ...string) event {
	return func(t *tracker) { t.publish(rdsVersion, cdsVersion, ids) }
}

// request sends a request on stream; an empty node leaves the node unset, as
// Envoy does after a stream's first request.
func request(stream int64, node, typeURL, version string) event {
	return func(t *tracker) {
		req := &discoveryv3.DiscoveryRequest{TypeUrl: typeURL, VersionInfo: version}
		if node != "" {
			req.Node = &corev3.Node{Id: node, Cluster: "allodium-gateway"}
		}
		_ = t.onStreamRequest(stream, req)
	}
}

func acked(stream int64, node, rdsVersion, cdsVersion string) event {
	return func(t *tracker) {
		request(stream, node, cds, cdsVersion)(t)
		request(stream, node, rds, rdsVersion)(t)
	}
}

func nacked(stream int64, typeURL, version, message string) event {
	return func(t *tracker) {
		_ = t.onStreamRequest(stream, &discoveryv3.DiscoveryRequest{
			TypeUrl:     typeURL,
			VersionInfo: version,
			ErrorDetail: &rpcstatus.Status{Message: message},
		})
	}
}

func closed(stream int64) event {
	return func(t *tracker) { t.onStreamClosed(stream, nil) }
}

func run(events ...event) *tracker {
	t := newTracker(slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, e := range events {
		e(t)
	}
	return t
}

func TestTracker_Routed(t *testing.T) {
	cases := []struct {
		name   string
		events []event
		nodes  []string
		wh     string
		want   bool
	}{
		{
			name:   "a node that ACKed both versions routes the warehouse",
			events: []event{published("r1", "c1", whA), acked(1, "gw-0", "r1", "c1")},
			nodes:  []string{"gw-0"}, wh: whA, want: true,
		},
		{
			name:   "a warehouse missing from the ACKed versions is not routed",
			events: []event{published("r1", "c1", whA), acked(1, "gw-0", "r1", "c1")},
			nodes:  []string{"gw-0"}, wh: whB, want: false,
		},
		{
			name:   "no nodes is never routed",
			events: []event{published("r1", "c1", whA), acked(1, "gw-0", "r1", "c1")},
			nodes:  nil, wh: whA, want: false,
		},
		{
			name:   "a node that never connected is not routed",
			events: []event{published("r1", "c1", whA), acked(1, "gw-0", "r1", "c1")},
			nodes:  []string{"gw-0", "gw-1"}, wh: whA, want: false,
		},
		{
			name:   "the first request's empty version is not an ACK",
			events: []event{published("r1", "c1", whA), acked(1, "gw-0", "", "")},
			nodes:  []string{"gw-0"}, wh: whA, want: false,
		},
		{
			name:   "an RDS ACK alone is not enough",
			events: []event{published("r1", "c1", whA), request(1, "gw-0", rds, "r1")},
			nodes:  []string{"gw-0"}, wh: whA, want: false,
		},
		{
			name: "the warehouse is in the ACKed RDS but not yet in the ACKed CDS",
			events: []event{
				published("r1", "c1"), acked(1, "gw-0", "r1", "c1"),
				published("r2", "c2", whA), request(1, "", rds, "r2"),
			},
			nodes: []string{"gw-0"}, wh: whA, want: false,
		},
		{
			name: "a NACK is not recorded",
			events: []event{
				published("r1", "c1"), acked(1, "gw-0", "r1", "c1"),
				published("r2", "c2", whA), request(1, "", rds, "r2"), nacked(1, cds, "c2", "bad cluster"),
			},
			nodes: []string{"gw-0"}, wh: whA, want: false,
		},
		{
			name:   "a closed stream forgets its node",
			events: []event{published("r1", "c1", whA), acked(1, "gw-0", "r1", "c1"), closed(1)},
			nodes:  []string{"gw-0"}, wh: whA, want: false,
		},
		{
			name: "two nodes where one lags: the new warehouse waits for both",
			events: []event{
				published("r1", "c1", whA), acked(1, "gw-0", "r1", "c1"), acked(2, "gw-1", "r1", "c1"),
				published("r2", "c2", whA, whB), acked(1, "gw-0", "r2", "c2"),
			},
			nodes: []string{"gw-0", "gw-1"}, wh: whB, want: false,
		},
		{
			name: "two nodes where one lags: a warehouse both have is routed",
			events: []event{
				published("r1", "c1", whA), acked(1, "gw-0", "r1", "c1"), acked(2, "gw-1", "r1", "c1"),
				published("r2", "c2", whA, whB), acked(1, "gw-0", "r2", "c2"),
			},
			nodes: []string{"gw-0", "gw-1"}, wh: whA, want: true,
		},
		{
			name: "a reconnect starts the node over until the new stream ACKs",
			events: []event{
				published("r1", "c1", whA), acked(1, "gw-0", "r1", "c1"), request(2, "gw-0", cds, ""),
			},
			nodes: []string{"gw-0"}, wh: whA, want: false,
		},
		{
			name: "closing the old stream after a reconnect keeps the new one's ACKs",
			events: []event{
				published("r1", "c1", whA), acked(1, "gw-0", "r1", "c1"), acked(2, "gw-0", "r1", "c1"), closed(1),
			},
			nodes: []string{"gw-0"}, wh: whA, want: true,
		},
		{
			name: "an ACK on the old stream after a reconnect is ignored",
			events: []event{
				published("r1", "c1", whA), request(2, "gw-0", cds, ""), acked(1, "gw-0", "r1", "c1"),
			},
			nodes: []string{"gw-0"}, wh: whA, want: false,
		},
		{
			name: "a stream whose newer sibling closed records nothing",
			events: []event{
				published("r1", "c1", whA), request(1, "gw-0", cds, ""), request(2, "gw-0", cds, ""), closed(2),
				acked(1, "", "r1", "c1"), closed(1),
			},
			nodes: []string{"gw-0"}, wh: whA, want: false,
		},
		{
			name:   "a request without a node on an unknown stream is ignored",
			events: []event{published("r1", "c1", whA), acked(1, "", "r1", "c1"), closed(9)},
			nodes:  []string{""}, wh: whA, want: false,
		},
		{
			name: "an ACKed version from before an agent restart counts once it is published",
			events: []event{
				acked(1, "gw-0", "r1", "c1"), published("r1", "c1", whA),
			},
			nodes: []string{"gw-0"}, wh: whA, want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(tc.events...).routed(tc.nodes, tc.wh); got != tc.want {
				t.Errorf("routed(%v, %s) = %v, want %v", tc.nodes, tc.wh, got, tc.want)
			}
		})
	}
}

func TestTracker_NACKIsLogged(t *testing.T) {
	var buf bytes.Buffer
	tr := newTracker(slog.New(slog.NewTextHandler(&buf, nil)))
	request(1, "gw-0", cds, "")(tr)
	nacked(1, cds, "", "unknown cluster type")(tr)

	for _, want := range []string{"gw-0", "unknown cluster type", cds} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log %q does not name %q", buf.String(), want)
		}
	}
}

func TestTracker_VersionGC(t *testing.T) {
	cases := []struct {
		name   string
		events []event
		want   []versionKey
	}{
		{
			name:   "only the current versions are kept with no nodes",
			events: []event{published("r1", "c1", whA), published("r2", "c2", whA), published("r3", "c3")},
			want:   []versionKey{{cds, "c3"}, {rds, "r3"}},
		},
		{
			name:   "a version a connected node ACKed is kept",
			events: []event{published("r1", "c1"), acked(1, "gw-0", "r1", "c1"), published("r2", "c2", whA)},
			want:   []versionKey{{cds, "c1"}, {cds, "c2"}, {rds, "r1"}, {rds, "r2"}},
		},
		{
			name: "a version is dropped once no node is on it",
			events: []event{
				published("r1", "c1"), acked(1, "gw-0", "r1", "c1"), published("r2", "c2", whA), acked(1, "", "r2", "c2"),
			},
			want: []versionKey{{cds, "c2"}, {rds, "r2"}},
		},
		{
			name: "a version is dropped once its node disconnects",
			events: []event{
				published("r1", "c1"), acked(1, "gw-0", "r1", "c1"), published("r2", "c2", whA), closed(1),
			},
			want: []versionKey{{cds, "c2"}, {rds, "r2"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := slices.SortedFunc(maps.Keys(run(tc.events...).contents), func(a, b versionKey) int {
				return strings.Compare(a.typeURL+a.version, b.typeURL+b.version)
			})
			if !slices.Equal(got, tc.want) {
				t.Errorf("kept versions = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTracker_OnChange(t *testing.T) {
	cases := []struct {
		name   string
		events []event
		want   int
	}{
		{
			name:   "an ACK of a new version fires",
			events: []event{request(1, "gw-0", cds, "c1")},
			want:   1,
		},
		{
			name:   "an ACK of each type fires once",
			events: []event{acked(1, "gw-0", "r1", "c1")},
			want:   2,
		},
		{
			name:   "a repeated identical ACK does not fire",
			events: []event{request(1, "gw-0", cds, "c1"), request(1, "", cds, "c1")},
			want:   1,
		},
		{
			name:   "a request with no version does not fire",
			events: []event{request(1, "gw-0", cds, "")},
			want:   0,
		},
		{
			name:   "a NACK does not fire",
			events: []event{request(1, "gw-0", cds, ""), nacked(1, cds, "c1", "bad cluster")},
			want:   0,
		},
		{
			name:   "a publish does not fire",
			events: []event{published("r1", "c1", whA)},
			want:   0,
		},
		{
			name:   "closing a node's stream fires",
			events: []event{request(1, "gw-0", cds, ""), closed(1)},
			want:   1,
		},
		{
			name:   "closing an unknown stream does not fire",
			events: []event{closed(9)},
			want:   0,
		},
		{
			name:   "closing a stream a reconnect replaced does not fire",
			events: []event{request(1, "gw-0", cds, ""), request(2, "gw-0", cds, ""), closed(1)},
			want:   0,
		},
		{
			name:   "an ACK on a stream a reconnect replaced does not fire",
			events: []event{request(2, "gw-0", cds, ""), request(1, "gw-0", cds, "c1")},
			want:   0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := 0
			tr := newTracker(slog.New(slog.NewTextHandler(io.Discard, nil)))
			tr.setOnChange(func() { got++ })
			for _, e := range tc.events {
				e(tr)
			}
			if got != tc.want {
				t.Errorf("onChange calls = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestTracker_OnChangeRunsOutsideTheLock(t *testing.T) {
	tr := newTracker(slog.New(slog.NewTextHandler(io.Discard, nil)))
	tr.setOnChange(func() { tr.routed([]string{"gw-0"}, whA) })
	done := make(chan struct{})
	go func() {
		acked(1, "gw-0", "r1", "c1")(tr)
		closed(1)(tr)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("onChange deadlocked on the tracker's lock")
	}
}
