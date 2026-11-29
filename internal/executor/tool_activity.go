package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	// toolActivityPath is where a session's identity container answers
	// whether its kernel is running a cell and when it last was.
	toolActivityPath = "/v1/activity"
	// gatewayActivityPath is where each gateway pod's verifier answers when
	// it last let a request through to each session.
	gatewayActivityPath = "/v1/tool-activity"

	// activityTimeout bounds each read. Both answers are in-memory values a
	// healthy server returns in milliseconds; one that takes longer is
	// treated as unread rather than allowed to hold up the reconcile pass.
	activityTimeout = 2 * time.Second
	// maxToolActivityBytes caps the identity container's answer, a bit and
	// an integer. Its pod runs the tenant's code, so nothing larger is read.
	maxToolActivityBytes = 4 << 10
	// maxGatewayActivityBytes caps the gateway's answer, one session ID and
	// time per running session.
	maxGatewayActivityBytes = 1 << 20
	maxActivityHeaderBytes  = 16 << 10
	// toolActivityReaders is how many sessions' identity containers are read
	// at once. Each read can take up to activityTimeout, and the reconcile
	// pass waits for all of them, so they are not read one after another;
	// the bound keeps a large data plane from opening a connection per
	// session at once.
	toolActivityReaders = 8
)

var (
	errNoGatewayActivityPort = errors.New("the gateway's activity port is not configured (GATEWAY_ACTIVITY_PORT)")
	errNoGatewayActivity     = errors.New("no ready gateway pod to read tool session activity from")
	errActivityTooLarge      = errors.New("the answer is larger than its cap")
	// errActivityUndecodable stands for any answer that is not exactly the
	// expected JSON. The decoder's own error can quote the answer, which
	// comes from a pod the tenant controls, so it is never passed on.
	errActivityUndecodable = errors.New("the answer is not the expected JSON")
)

// newActivityClient is the client activity is read with. A session's
// identity container shares its pod with the tenant's code, so its answer is
// untrusted: the client follows no redirect, which leaves a 3xx as a failed
// read, never sends the request through a proxy from the environment, keeps
// no connection open to a pod between passes, and caps the time and the
// header size of each answer.
func newActivityClient() *http.Client {
	return &http.Client{
		Timeout: activityTimeout,
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            (&net.Dialer{Timeout: activityTimeout}).DialContext,
			DisableKeepAlives:      true,
			ResponseHeaderTimeout:  activityTimeout,
			MaxResponseHeaderBytes: maxActivityHeaderBytes,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ToolSessionActivity reads the gateway's last request to each session from
// every ready gateway pod, then each running session's kernel activity from
// its identity container, and merges them by session ID. Only sessions whose
// pod is Ready and not terminating are in the map. A session whose identity
// container cannot be read is left out, with a warning, so it is not judged
// idle on half a reading; a session of a tool without an identity container
// is judged on the gateway's reading and its start alone. Any failure to
// read the gateway is an error, since without it a session in use would
// look idle. Times are passed on as read, a time after now included: the
// reconciler judges them by its own clock.
func (e *Executor) ToolSessionActivity(ctx context.Context) (map[string]domain.ToolSessionActivity, error) {
	gateway, err := e.gatewayActivity(ctx)
	if err != nil {
		return nil, err
	}
	pods, err := e.listToolPods(ctx, domain.ToolSessionSelector)
	if err != nil {
		return nil, err
	}
	sessions := e.readToolActivity(ctx, toolActivityTargets(pods))
	for id, at := range gateway {
		if a, ok := sessions[id]; ok {
			a.LastActive = latest(a.LastActive, at)
			sessions[id] = a
		}
	}
	return sessions, nil
}

// toolActivityTarget is a running session's pod, where to read its kernel
// activity, and when it started.
type toolActivityTarget struct {
	id        string
	ip        string
	port      int // 0: the tool has no identity container to ask
	startedAt time.Time
}

func toolActivityTargets(pods []pod) []toolActivityTarget {
	targets := make([]toolActivityTarget, 0, len(pods))
	for _, p := range pods {
		if t, ok := toolActivityTargetOf(p); ok {
			targets = append(targets, t)
		}
	}
	return targets
}

// toolActivityTargetOf is the target of a session pod that is serving, and
// false for any other. The activity port is taken from the pod the agent
// created rather than from the catalog, so a session started before the
// catalog changed is still asked where its identity container listens. A
// pod with an identity container but no activity port was created before
// identity containers served one: it could be running a cell that nothing
// can see, so it gets no reading and is never stopped for idleness.
func toolActivityTargetOf(p pod) (toolActivityTarget, bool) {
	id := p.Metadata.Labels[domain.ToolSessionLabelID]
	if id == "" || !p.serving() {
		return toolActivityTarget{}, false
	}
	ip := net.ParseIP(p.Status.PodIP)
	if ip == nil {
		return toolActivityTarget{}, false
	}
	started, err := time.Parse(time.RFC3339, p.Metadata.CreationTimestamp)
	if err != nil {
		return toolActivityTarget{}, false
	}
	port := p.namedPort(domain.ToolActivityPortName)
	if port == 0 && p.namedPort(domain.ToolIdentityPortName) != 0 {
		return toolActivityTarget{}, false
	}
	return toolActivityTarget{id: id, ip: ip.String(), port: port, startedAt: started}, true
}

// namedPort is the pod's container port called name, or 0.
func (p pod) namedPort(name string) int {
	for _, c := range p.Spec.Containers {
		for _, port := range c.Ports {
			if port.Name == name {
				return port.ContainerPort
			}
		}
	}
	return 0
}

// readToolActivity reads each target's kernel activity, toolActivityReaders
// at a time, and returns the sessions read.
func (e *Executor) readToolActivity(ctx context.Context, targets []toolActivityTarget) map[string]domain.ToolSessionActivity {
	sessions := make(map[string]domain.ToolSessionActivity, len(targets))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, toolActivityReaders)
	for _, t := range targets {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			a, err := e.toolSessionActivity(ctx, t)
			if err != nil {
				slog.Warn("tool sessions: cannot read a session's activity, not judging it idle this pass", "session_id", t.id, "err", err)
				return
			}
			mu.Lock()
			sessions[t.id] = a
			mu.Unlock()
		})
	}
	wg.Wait()
	return sessions
}

// toolSessionActivity is one session's start and, when its tool has an
// identity container, whether its kernel is busy and when it last was.
func (e *Executor) toolSessionActivity(ctx context.Context, t toolActivityTarget) (domain.ToolSessionActivity, error) {
	a := domain.ToolSessionActivity{StartedAt: t.startedAt}
	if t.port == 0 {
		return a, nil
	}
	var answer struct {
		Busy       *bool  `json:"busy"`
		LastBusyAt *int64 `json:"last_busy_at"`
	}
	if err := e.getActivity(ctx, activityURL(t.ip, t.port, toolActivityPath), maxToolActivityBytes, &answer); err != nil {
		return a, err
	}
	if answer.Busy == nil || answer.LastBusyAt == nil {
		return a, errActivityUndecodable
	}
	a.Busy = *answer.Busy
	a.LastActive = activityTime(*answer.LastBusyAt)
	return a, nil
}

// gatewayActivity is the latest request any ready gateway pod let through
// to each session, by session ID.
func (e *Executor) gatewayActivity(ctx context.Context) (map[string]time.Time, error) {
	if e.cfg.GatewayActivityPort == 0 {
		return nil, errNoGatewayActivityPort
	}
	pods, err := e.listGatewayPods(ctx)
	if err != nil {
		return nil, err
	}
	merged := map[string]time.Time{}
	read := 0
	for _, p := range pods {
		ip := net.ParseIP(p.Status.PodIP)
		if !p.serving() || ip == nil {
			continue
		}
		if err := e.mergeGatewayPodActivity(ctx, ip.String(), merged); err != nil {
			return nil, fmt.Errorf("gateway pod %s: %w", p.Metadata.Name, err)
		}
		read++
	}
	if read == 0 {
		return nil, errNoGatewayActivity
	}
	return merged, nil
}

// mergeGatewayPodActivity reads one gateway pod's times into merged, keeping
// the later of the two for a session both have.
func (e *Executor) mergeGatewayPodActivity(ctx context.Context, ip string, merged map[string]time.Time) error {
	var answer struct {
		Sessions json.RawMessage `json:"sessions"`
	}
	if err := e.getActivity(ctx, activityURL(ip, e.cfg.GatewayActivityPort, gatewayActivityPath), maxGatewayActivityBytes, &answer); err != nil {
		return err
	}
	var sessions map[string]int64
	if len(answer.Sessions) == 0 || json.Unmarshal(answer.Sessions, &sessions) != nil {
		return errActivityUndecodable
	}
	for id, sec := range sessions {
		merged[id] = latest(merged[id], activityTime(sec))
	}
	return nil
}

// getActivity GETs url and decodes its answer into v. Anything but a 200
// whose body is at most limit bytes of one JSON value of v's shape is an
// error.
func (e *Executor) getActivity(ctx context.Context, url string, limit int, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := e.activity.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return err
	}
	if len(body) > limit {
		return errActivityTooLarge
	}
	return decodeExactly(body, v)
}

// decodeExactly decodes body into v, refusing anything after the value. A
// field v does not have is ignored rather than refused: the answer's size
// is already capped, and refusing one would turn a field added to the
// sidecar or the gateway into every session silently going unchecked.
func decodeExactly(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if dec.Decode(v) != nil {
		return errActivityUndecodable
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errActivityUndecodable
	}
	return nil
}

func activityURL(ip string, port int, path string) string {
	return "http://" + net.JoinHostPort(ip, strconv.Itoa(port)) + path
}

// activityTime is a reading's Unix seconds as a time. Zero or less means
// never, and is the zero time.
func activityTime(sec int64) time.Time {
	if sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// latest is the later of a and b.
func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
