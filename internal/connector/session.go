package connector

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/clusterspec"
)

// usageSend is a usage frame awaiting delivery through the single send goroutine,
// with a channel to receive the send outcome.
type usageSend struct {
	rep  *agentpb.UsageReport
	resp chan error
}

// session is the state of one live gRPC stream connection: the goroutines
// that feed and drain agentpb.AgentMessage frames, and the plumbing to tear
// them all down together on disconnect. runOnce builds one session per
// successful StreamCommands call; it is not reused across reconnects.
type session struct {
	stream   agentpb.AgentService_StreamCommandsClient
	applier  DesiredApplier
	usage    UsageDrainer
	reporter StatusReporter

	// ctx is Run's own context (outlives this session, since it survives
	// reconnects); passed to ApplySpec so a desired-state apply is not cut
	// short just because this stream disconnects mid-apply.
	ctx context.Context

	// streamCtx bounds this session's own goroutines (usage drain, status
	// reporter, send loop). cancel is called once recvLoop returns, which
	// stops all of them together.
	streamCtx context.Context
	cancel    context.CancelFunc

	// usageSendCh carries usage sends that need a send result: gRPC streams
	// permit only one concurrent sender, so the usage-drain goroutine routes
	// each frame through sendLoop (the only goroutine allowed to call
	// stream.Send) and waits for the outcome, so the buffer stops sending once
	// the stream breaks. A successful send only hands the frame to the stream;
	// the buffer keeps the sample until the control plane's UsageAck
	// (at-least-once; the control plane dedups on SampleID).
	usageSendCh chan usageSend

	// observedCh carries observed-status frames from the status-reporter
	// goroutine into sendLoop.
	observedCh chan *clusterspec.ClusterStatus

	// sendDone closes when sendLoop returns, so recvLoop can wait for it
	// before returning — nothing calls stream.Send after that.
	sendDone    chan struct{}
	confirmOnce sync.Once
	confirmed   atomic.Bool
	onConfirmed func()
}

// newSession builds the per-connection state for one open stream. ctx is
// Run's context; the session's own streamCtx is a child of it, cancelled by
// recvLoop on exit (see session.cancel).
func (c *Connector) newSession(ctx context.Context, stream agentpb.AgentService_StreamCommandsClient) *session {
	streamCtx, cancel := context.WithCancel(ctx)
	return &session{
		stream:      stream,
		applier:     c.applier,
		usage:       c.usage,
		reporter:    c.reporter,
		ctx:         ctx,
		streamCtx:   streamCtx,
		cancel:      cancel,
		usageSendCh: make(chan usageSend),
		observedCh:  make(chan *clusterspec.ClusterStatus, 4),
		sendDone:    make(chan struct{}),
	}
}

// startUsageDrain runs the usage-buffer drain goroutine for the life of the
// session, if a UsageDrainer is configured. Sampling itself runs elsewhere on
// the agent's own clock (usagereporter.RunSampler), so a dropped stream never
// pauses metering — only delivery.
func (s *session) startUsageDrain() {
	if s.usage == nil {
		return
	}
	go func() {
		if err := s.usage.Drain(s.streamCtx, s.sendUsage); err != nil && s.streamCtx.Err() == nil {
			slog.Warn("connector: usage drain error", "err", err)
		}
	}()
}

// sendUsage routes one usage frame through sendLoop and waits for the send
// outcome, so the usage buffer learns when the stream has broken and stops
// sending. Success only means the frame reached the stream; the buffer
// deletes the sample when its UsageAck arrives (see dispatch).
func (s *session) sendUsage(rep *agentpb.UsageReport) error {
	resp := make(chan error, 1)
	select {
	case s.usageSendCh <- usageSend{rep: rep, resp: resp}:
	case <-s.streamCtx.Done():
		return context.Canceled
	}
	select {
	case err := <-resp:
		return err
	case <-s.streamCtx.Done():
		return context.Canceled
	}
}

// startStatusReporter runs the observed-status forwarding goroutine, if a
// StatusReporter is configured: once immediately on connect (so the control
// plane re-hydrates real phases after a reconnect), then every
// statusReportInterval.
func (s *session) startStatusReporter() {
	if s.reporter == nil {
		return
	}
	go func() {
		s.reportOnce()
		ticker := time.NewTicker(statusReportInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.streamCtx.Done():
				return
			case <-ticker.C:
				s.reportOnce()
			}
		}
	}()
}

// reportOnce reads the observed ClusterSpec status (10s timeout) and hands it
// to sendLoop via observedCh. A read error is logged and dropped — the next
// tick (or the ticker's defer-ed next call) tries again rather than retrying
// early.
func (s *session) reportOnce() {
	qCtx, cancel := context.WithTimeout(s.streamCtx, 10*time.Second)
	defer cancel()
	st, err := s.reporter.ObservedStatus(qCtx)
	if err != nil {
		slog.Warn("connector: observed status read failed", "err", err)
		return
	}
	select {
	case s.observedCh <- st:
	case <-s.streamCtx.Done():
	}
}

// errSessionDone is sendNext's sentinel for "the session is tearing down" —
// never logged, just a signal for sendLoop to stop.
var errSessionDone = errors.New("connector: session done")

// sendLoop is the only goroutine permitted to call stream.Send (gRPC forbids
// concurrent Send on one stream). It closes sendDone on exit so recvLoop can
// wait for it before returning.
func (s *session) sendLoop() {
	defer close(s.sendDone)
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		if err := s.sendNext(ticker.C); err != nil {
			return
		}
	}
}

// sendNext blocks for exactly one event — session teardown, an observed-status
// frame, a usage frame, or a heartbeat tick — and sends it. A non-nil return
// (including errSessionDone) tells sendLoop to stop.
func (s *session) sendNext(heartbeat <-chan time.Time) error {
	select {
	case <-s.streamCtx.Done():
		return errSessionDone
	case obs := <-s.observedCh:
		return s.sendObserved(obs)
	case us := <-s.usageSendCh:
		return s.sendUsageFrame(us)
	case <-heartbeat:
		return s.sendHeartbeat()
	}
}

func (s *session) sendObserved(obs *clusterspec.ClusterStatus) error {
	if err := s.stream.Send(&agentpb.AgentMessage{Observed: obs}); err != nil {
		slog.Warn("connector: send observed status error", "err", err)
		return err
	}
	return nil
}

// sendUsageFrame sends one usage frame and reports the outcome back through
// us.resp before returning, so sendUsage (and the usage buffer behind it)
// learns the result even though the stream just broke.
func (s *session) sendUsageFrame(us usageSend) error {
	err := s.stream.Send(&agentpb.AgentMessage{Usage: us.rep})
	us.resp <- err
	if err != nil {
		slog.Warn("connector: send usage error", "err", err)
	}
	return err
}

// sendHeartbeat sends one heartbeat frame (Phase "heartbeat"), the keepalive
// the control plane uses to tell a quiet-but-live agent from a dead one.
func (s *session) sendHeartbeat() error {
	hb := &agentpb.ClusterStatus{
		Phase:     "heartbeat",
		Timestamp: time.Now(),
	}
	if err := s.stream.Send(&agentpb.AgentMessage{Status: hb}); err != nil {
		slog.Warn("connector: send heartbeat error", "err", err)
		return err
	}
	return nil
}

func (s *session) startConfirm(delay time.Duration, onConfirmed func()) func() {
	s.onConfirmed = onConfirmed
	done := make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-s.streamCtx.Done():
		case <-timer.C:
			s.confirm()
		}
	}()
	return func() { <-done }
}

func (s *session) confirm() {
	s.confirmOnce.Do(func() {
		s.confirmed.Store(true)
		if s.onConfirmed != nil {
			s.onConfirmed()
		}
	})
}

func (s *session) recvLoop() error {
	for {
		msg, err := s.stream.Recv()
		if err != nil {
			s.cancel()
			<-s.sendDone
			return err
		}
		s.confirm()
		s.dispatch(msg)
	}
}

// dispatch routes one control-plane frame: desired state to the
// DesiredApplier, a usage ack to the UsageDrainer. It runs on the receive
// goroutine, so nothing it calls may wait on the send path: a receive loop
// blocked behind a send can deadlock against gRPC flow control.
func (s *session) dispatch(msg *agentpb.AgentMessage) {
	s.applyDesired(msg.Desired)
	s.ackUsage(msg.UsageAck)
}

// applyDesired hands pushed desired state to the DesiredApplier, if both are
// present.
func (s *session) applyDesired(spec *clusterspec.ClusterSpec) {
	if spec == nil || s.applier == nil {
		return
	}
	if err := s.applier.ApplySpec(s.ctx, spec); err != nil {
		slog.Warn("connector: apply desired state failed", "err", err)
	}
}

// ackUsage tells the usage buffer the control plane has stored a sample, so
// it may delete it. A failed Ack leaves the sample buffered; it is resent and
// acked again later, which the control plane's idempotent store absorbs.
func (s *session) ackUsage(ack *agentpb.UsageAck) {
	if ack == nil || s.usage == nil {
		return
	}
	if err := s.usage.Ack(ack.SampleID); err != nil {
		slog.Warn("connector: usage ack failed", "sample_id", ack.SampleID, "err", err)
	}
}
