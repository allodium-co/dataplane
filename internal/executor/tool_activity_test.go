package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	activityGatewaySelector = "app=gateway"
	activityGatewayPort     = 9195
	activitySidecarPort     = 8093
)

var (
	activityNow     = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	activityStarted = activityNow.Add(-2 * time.Hour)

	activityToolPodsPath    = toolPodsPath + "?labelSelector=" + domain.ToolSessionSelector
	activityGatewayPodsPath = toolPodsPath + "?labelSelector=app%3Dgateway"
)

// activityServer is an HTTP server standing in for one pod's activity
// listener, answering whatever the test sets and counting requests.
type activityServer struct {
	*httptest.Server
	status int
	body   string
	header http.Header
	hits   atomic.Int64
}

func newActivityServer(t *testing.T, body string) *activityServer {
	t.Helper()
	s := &activityServer{status: http.StatusOK, body: body}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		for k, v := range s.header {
			w.Header()[k] = v
		}
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(s.body))
	}))
	t.Cleanup(s.Close)
	return s
}

// activityPodJSON is a pod as the API server lists it: Ready, with an IP,
// created at activityStarted, and with the identity's activity port when
// port is not 0.
type activityPodJSON struct {
	name, id, ip string
	port         int
	unready      bool
	terminating  bool
	created      string
	// legacy is a pod whose identity container predates the activity port.
	legacy bool
}

func (p activityPodJSON) item() map[string]any {
	meta := map[string]any{"name": p.name, "creationTimestamp": activityStarted.Format(time.RFC3339)}
	if p.created != "" {
		meta["creationTimestamp"] = p.created
	}
	if p.id != "" {
		meta["labels"] = map[string]string{domain.ToolSessionLabelID: p.id, domain.ToolSessionLabelTool: "marimo"}
	}
	if p.terminating {
		meta["deletionTimestamp"] = activityNow.Format(time.RFC3339)
	}
	ready := "True"
	if p.unready {
		ready = "False"
	}
	containers := []map[string]any{{"name": "tool", "ports": []map[string]any{{"name": "http", "containerPort": 2718}}}}
	if p.legacy {
		containers = append(containers, map[string]any{"name": "identity", "ports": []map[string]any{
			{"name": domain.ToolIdentityPortName, "containerPort": 8091},
		}})
	}
	if p.port != 0 {
		containers = append(containers, map[string]any{"name": "identity", "ports": []map[string]any{
			{"name": domain.ToolIdentityPortName, "containerPort": 8091},
			{"name": domain.ToolActivityPortName, "containerPort": p.port},
		}})
	}
	return map[string]any{
		"metadata": meta,
		"spec":     map[string]any{"containers": containers},
		"status": map[string]any{
			"phase": "Running", "podIP": p.ip,
			"conditions": []map[string]string{{"type": "Ready", "status": ready}},
		},
	}
}

func podListJSON(pods ...activityPodJSON) []byte {
	items := make([]map[string]any, 0, len(pods))
	for _, p := range pods {
		items = append(items, p.item())
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return b
}

// activityFixture is an executor whose activity client reaches each fake
// pod address through the server standing in for it.
type activityFixture struct {
	e     *Executor
	k8s   *fakeK8s
	addrs map[string]string
}

func newActivityFixture(t *testing.T) *activityFixture {
	t.Helper()
	cfg := toolCfg()
	cfg.GatewayPodSelector = activityGatewaySelector
	cfg.GatewayActivityPort = activityGatewayPort
	f := &activityFixture{k8s: &fakeK8s{getByPath: map[string]fakeGetResp{}}, addrs: map[string]string{}}
	f.e = newWithClient(cfg, f.k8s)
	transport := f.e.activity.Transport.(*http.Transport).Clone()
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if to, ok := f.addrs[addr]; ok {
			addr = to
		}
		return dial(ctx, network, addr)
	}
	f.e.activity.Transport = transport
	return f
}

// serve makes ip:port reach s.
func (f *activityFixture) serve(ip string, port int, s *activityServer) {
	f.addrs[net.JoinHostPort(ip, fmt.Sprint(port))] = s.Listener.Addr().String()
}

func (f *activityFixture) toolPods(pods ...activityPodJSON) {
	f.k8s.getByPath[activityToolPodsPath] = fakeGetResp{status: http.StatusOK, body: podListJSON(pods...)}
}

func (f *activityFixture) gatewayPods(pods ...activityPodJSON) {
	f.k8s.getByPath[activityGatewayPodsPath] = fakeGetResp{status: http.StatusOK, body: podListJSON(pods...)}
}

// oneGateway lists one ready gateway pod answering body.
func (f *activityFixture) oneGateway(t *testing.T, body string) *activityServer {
	t.Helper()
	gw := newActivityServer(t, body)
	f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1"})
	f.serve("10.1.0.1", activityGatewayPort, gw)
	return gw
}

// oneSession lists one running session pod with an identity, whose
// activity listener answers body.
func (f *activityFixture) oneSession(t *testing.T, body string) {
	t.Helper()
	side := newActivityServer(t, body)
	f.toolPods(activityPodJSON{name: "t-a", id: "a", ip: "10.0.0.1", port: activitySidecarPort})
	f.serve("10.0.0.1", activitySidecarPort, side)
}

func unix(t time.Time) int64 { return t.Unix() }

// The gateway pods' times are merged, latest first, with each session's
// own kernel activity; a tool without an identity is judged on the gateway
// and its start; a session the gateway knows but that has no running pod is
// left out.
func TestToolSessionActivity_Merges(t *testing.T) {
	f := newActivityFixture(t)
	t1, t2, t3 := activityNow.Add(-90*time.Minute), activityNow.Add(-30*time.Minute), activityNow.Add(-10*time.Minute)
	gw1 := newActivityServer(t, fmt.Sprintf(`{"sessions":{"a":%d,"b":%d,"gone":%d}}`, unix(t1), unix(t2), unix(t3)))
	gw2 := newActivityServer(t, fmt.Sprintf(`{"sessions":{"a":%d}}`, unix(t2)))
	f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1"}, activityPodJSON{name: "gw-2", ip: "10.1.0.2"})
	f.serve("10.1.0.1", activityGatewayPort, gw1)
	f.serve("10.1.0.2", activityGatewayPort, gw2)
	side := newActivityServer(t, fmt.Sprintf(`{"busy":true,"last_busy_at":%d}`, unix(t1)))
	f.toolPods(
		activityPodJSON{name: "t-a", id: "a", ip: "10.0.0.1", port: activitySidecarPort},
		activityPodJSON{name: "t-b", id: "b", ip: "10.0.0.2"},
	)
	f.serve("10.0.0.1", activitySidecarPort, side)

	got, err := f.e.ToolSessionActivity(context.Background())
	if err != nil {
		t.Fatalf("ToolSessionActivity: %v", err)
	}
	want := map[string]domain.ToolSessionActivity{
		"a": {StartedAt: activityStarted, LastActive: t2, Busy: true},
		"b": {StartedAt: activityStarted, LastActive: t2},
	}
	if len(got) != len(want) {
		t.Fatalf("sessions = %+v, want %+v", got, want)
	}
	for id, w := range want {
		if g := got[id]; !g.StartedAt.Equal(w.StartedAt) || !g.LastActive.Equal(w.LastActive) || g.Busy != w.Busy {
			t.Errorf("session %s = %+v, want %+v", id, g, w)
		}
	}
}

// A kernel's last busy time later than the gateway's wins.
func TestToolSessionActivity_KernelLaterThanGateway(t *testing.T) {
	f := newActivityFixture(t)
	busy := activityNow.Add(-5 * time.Minute)
	f.oneGateway(t, fmt.Sprintf(`{"sessions":{"a":%d}}`, unix(activityNow.Add(-time.Hour))))
	f.oneSession(t, fmt.Sprintf(`{"busy":false,"last_busy_at":%d}`, unix(busy)))
	got, err := f.e.ToolSessionActivity(context.Background())
	if err != nil {
		t.Fatalf("ToolSessionActivity: %v", err)
	}
	if a := got["a"]; !a.LastActive.Equal(busy) || a.Busy {
		t.Errorf("session a = %+v, want last active at %v and not busy", a, busy)
	}
}

// Only a session whose pod is Ready, not terminating, with an IP and a
// creation time is read; its identity container is not even asked otherwise.
func TestToolSessionActivity_OnlyServingPods(t *testing.T) {
	cases := []activityPodJSON{
		{name: "t-a", id: "a", ip: "10.0.0.1", port: activitySidecarPort, unready: true},
		{name: "t-a", id: "a", ip: "10.0.0.1", port: activitySidecarPort, terminating: true},
		{name: "t-a", id: "a", ip: "", port: activitySidecarPort},
		{name: "t-a", id: "a", ip: "not-an-ip", port: activitySidecarPort},
		{name: "t-a", id: "a", ip: "10.0.0.1", port: activitySidecarPort, created: "yesterday"},
		{name: "t-a", ip: "10.0.0.1", port: activitySidecarPort},
		// An identity container without an activity port could be running
		// a cell nothing can see.
		{name: "t-a", id: "a", ip: "10.0.0.1", legacy: true},
	}
	for i, p := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			f := newActivityFixture(t)
			f.oneGateway(t, `{"sessions":{}}`)
			side := newActivityServer(t, `{"busy":false,"last_busy_at":0}`)
			f.toolPods(p)
			f.serve("10.0.0.1", activitySidecarPort, side)
			got, err := f.e.ToolSessionActivity(context.Background())
			if err != nil {
				t.Fatalf("ToolSessionActivity: %v", err)
			}
			if len(got) != 0 || side.hits.Load() != 0 {
				t.Errorf("sessions = %+v after %d reads, want none read", got, side.hits.Load())
			}
		})
	}
}

// Any answer from an identity container that is not what it serves
// leaves the session out, without failing the others.
func TestToolSessionActivity_UntrustedSidecarAnswers(t *testing.T) {
	ok := `{"busy":false,"last_busy_at":0}`
	cases := []struct {
		name     string
		status   int
		body     string
		header   http.Header
		closed   bool
		redirect bool
	}{
		{name: "an error status", status: http.StatusInternalServerError, body: ok},
		{name: "a redirect, not followed", status: http.StatusFound, body: ok, redirect: true},
		{name: "over the size cap", body: ok + strings.Repeat(" ", maxToolActivityBytes)},
		{name: "no busy", body: `{"last_busy_at":0}`},
		{name: "no last busy time", body: `{"busy":true}`},
		{name: "a fractional time", body: `{"busy":false,"last_busy_at":1.5}`},
		{name: "a second value after it", body: ok + ok},
		{name: "not JSON", body: "<html>busy</html>"},
		{name: "a header over the cap", body: ok, header: http.Header{"X-Pad": {strings.Repeat("a", maxActivityHeaderBytes)}}},
		{name: "nothing listening", closed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newActivityFixture(t)
			f.oneGateway(t, `{"sessions":{}}`)
			bad := newActivityServer(t, tc.body)
			if tc.status != 0 {
				bad.status = tc.status
			}
			bad.header = tc.header
			elsewhere := newActivityServer(t, ok)
			if tc.redirect {
				bad.header = http.Header{"Location": {elsewhere.URL + toolActivityPath}}
			}
			good := newActivityServer(t, ok)
			f.toolPods(
				activityPodJSON{name: "t-bad", id: "bad", ip: "10.0.0.1", port: activitySidecarPort},
				activityPodJSON{name: "t-good", id: "good", ip: "10.0.0.2", port: activitySidecarPort},
			)
			f.serve("10.0.0.1", activitySidecarPort, bad)
			f.serve("10.0.0.2", activitySidecarPort, good)
			if tc.closed {
				bad.Close()
			}
			got, err := f.e.ToolSessionActivity(context.Background())
			if err != nil {
				t.Fatalf("ToolSessionActivity: %v", err)
			}
			if _, read := got["bad"]; read {
				t.Errorf("the session with the bad answer was read: %+v", got["bad"])
			}
			if _, read := got["good"]; !read {
				t.Errorf("the other session was not read: %+v", got)
			}
			if elsewhere.hits.Load() != 0 {
				t.Error("the redirect was followed")
			}
		})
	}
}

// An identity container that does not answer in time is left out rather
// than allowed to hold up the pass.
func TestToolSessionActivity_SlowSidecar(t *testing.T) {
	f := newActivityFixture(t)
	f.oneGateway(t, `{"sessions":{}}`)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	f.toolPods(activityPodJSON{name: "t-a", id: "a", ip: "10.0.0.1", port: activitySidecarPort})
	f.addrs["10.0.0.1:8093"] = slow.Listener.Addr().String()
	f.e.activity.Timeout = 50 * time.Millisecond

	got, err := f.e.ToolSessionActivity(context.Background())
	if err != nil {
		t.Fatalf("ToolSessionActivity: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("sessions = %+v, want the slow one left out", got)
	}
}

// More sessions than are read at once are all read.
func TestToolSessionActivity_ManySessions(t *testing.T) {
	f := newActivityFixture(t)
	f.oneGateway(t, `{"sessions":{}}`)
	side := newActivityServer(t, `{"busy":false,"last_busy_at":0}`)
	var pods []activityPodJSON
	for i := range 3 * toolActivityReaders {
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		pods = append(pods, activityPodJSON{name: fmt.Sprintf("t-%d", i), id: fmt.Sprintf("s%d", i), ip: ip, port: activitySidecarPort})
		f.serve(ip, activitySidecarPort, side)
	}
	f.toolPods(pods...)
	got, err := f.e.ToolSessionActivity(context.Background())
	if err != nil {
		t.Fatalf("ToolSessionActivity: %v", err)
	}
	if len(got) != len(pods) {
		t.Errorf("read %d sessions, want %d", len(got), len(pods))
	}
}

// Times of zero or less are never; a time after now is passed on as read,
// for the reconciler to judge by its clock.
func TestToolSessionActivity_Times(t *testing.T) {
	cases := []struct {
		name            string
		gateway, kernel int64
		want            time.Time
	}{
		{name: "never on both", want: time.Time{}},
		{name: "negative on both", gateway: -5, kernel: -1, want: time.Time{}},
		{name: "a future gateway time", gateway: unix(activityNow.Add(24 * time.Hour)), want: activityNow.Add(24 * time.Hour)},
		{name: "a future kernel time", kernel: unix(activityNow.Add(24 * time.Hour)), want: activityNow.Add(24 * time.Hour)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newActivityFixture(t)
			f.oneGateway(t, fmt.Sprintf(`{"sessions":{"a":%d}}`, tc.gateway))
			f.oneSession(t, fmt.Sprintf(`{"busy":false,"last_busy_at":%d}`, tc.kernel))
			got, err := f.e.ToolSessionActivity(context.Background())
			if err != nil {
				t.Fatalf("ToolSessionActivity: %v", err)
			}
			if a := got["a"]; !a.LastActive.Equal(tc.want) {
				t.Errorf("last active = %v, want %v", a.LastActive, tc.want)
			}
		})
	}
}

// A gateway that answers no sessions, as a nil map or an empty one, is a
// reading of no requests, not a failure.
func TestToolSessionActivity_GatewayWithNoSessions(t *testing.T) {
	for _, body := range []string{`{"sessions":{}}`, `{"sessions":null}`} {
		t.Run(body, func(t *testing.T) {
			f := newActivityFixture(t)
			f.oneGateway(t, body)
			f.oneSession(t, `{"busy":false,"last_busy_at":0}`)
			got, err := f.e.ToolSessionActivity(context.Background())
			if err != nil {
				t.Fatalf("ToolSessionActivity: %v", err)
			}
			if _, ok := got["a"]; !ok {
				t.Errorf("sessions = %+v, want a read", got)
			}
		})
	}
}

// Without every ready gateway pod's reading, a session in use could look
// idle, so any failure to read the gateway is an error.
func TestToolSessionActivity_GatewayFailures(t *testing.T) {
	ok := `{"sessions":{}}`
	cases := []struct {
		name    string
		setup   func(t *testing.T, f *activityFixture)
		wantErr string
	}{
		{name: "no activity port configured", wantErr: "GATEWAY_ACTIVITY_PORT",
			setup: func(t *testing.T, f *activityFixture) { f.oneGateway(t, ok); f.e.cfg.GatewayActivityPort = 0 }},
		{name: "the gateway pods cannot be listed", wantErr: "list gateway pods: boom",
			setup: func(_ *testing.T, f *activityFixture) {
				f.k8s.getByPath[activityGatewayPodsPath] = fakeGetResp{err: errors.New("boom")}
			}},
		{name: "no ready gateway pod", wantErr: "no ready gateway pod",
			setup: func(_ *testing.T, f *activityFixture) {
				f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1", unready: true}, activityPodJSON{name: "gw-2"})
			}},
		{name: "one of two gateway pods fails", wantErr: "gateway pod gw-2: HTTP 503",
			setup: func(t *testing.T, f *activityFixture) {
				good, bad := newActivityServer(t, ok), newActivityServer(t, ok)
				bad.status = http.StatusServiceUnavailable
				f.gatewayPods(activityPodJSON{name: "gw-1", ip: "10.1.0.1"}, activityPodJSON{name: "gw-2", ip: "10.1.0.2"})
				f.serve("10.1.0.1", activityGatewayPort, good)
				f.serve("10.1.0.2", activityGatewayPort, bad)
			}},
		{name: "a redirect", wantErr: "HTTP 307",
			setup: func(t *testing.T, f *activityFixture) {
				gw, elsewhere := f.oneGateway(t, ok), newActivityServer(t, ok)
				gw.status, gw.header = http.StatusTemporaryRedirect, http.Header{"Location": {elsewhere.URL + gatewayActivityPath}}
			}},
		{name: "over the size cap", wantErr: errActivityTooLarge.Error(),
			setup: func(t *testing.T, f *activityFixture) {
				f.oneGateway(t, ok+strings.Repeat(" ", maxGatewayActivityBytes))
			}},
		{name: "no sessions field", wantErr: errActivityUndecodable.Error(),
			setup: func(t *testing.T, f *activityFixture) { f.oneGateway(t, `{}`) }},
		{name: "a time that is not an integer", wantErr: errActivityUndecodable.Error(),
			setup: func(t *testing.T, f *activityFixture) { f.oneGateway(t, `{"sessions":{"a":"now"}}`) }},
		{name: "the tool pods cannot be listed", wantErr: "list tool session pods: HTTP 403",
			setup: func(t *testing.T, f *activityFixture) {
				f.oneGateway(t, ok)
				f.k8s.getByPath[activityToolPodsPath] = fakeGetResp{status: http.StatusForbidden}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newActivityFixture(t)
			f.oneSession(t, `{"busy":false,"last_busy_at":0}`)
			tc.setup(t, f)
			got, err := f.e.ToolSessionActivity(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ToolSessionActivity = %+v, %v; want an error containing %q", got, err, tc.wantErr)
			}
		})
	}
}

// A field the reader does not know is ignored, so a sidecar or gateway that
// adds one keeps its sessions checked; its value is never kept.
func TestDecodeExactly_IgnoresUnknownFields(t *testing.T) {
	var answer struct {
		Busy *bool `json:"busy"`
	}
	if err := decodeExactly([]byte(`{"busy":true,"notebooks":["secret.py"]}`), &answer); err != nil {
		t.Fatalf("decodeExactly: %v", err)
	}
	if answer.Busy == nil || !*answer.Busy {
		t.Fatalf("busy = %v, want true", answer.Busy)
	}
	if err := decodeExactly([]byte(`{"busy":true}{"busy":false}`), &answer); err == nil {
		t.Fatal("decodeExactly accepted a second value after the first")
	}
}
