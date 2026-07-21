// Package connector manages the outbound gRPC stream to the control plane,
// reconnecting with exponential backoff on any failure.
package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/clusterspec"
)

const (
	heartbeatInterval = 30 * time.Second
	// statusReportInterval is how often the agent forwards the observed ClusterSpec
	// status up to the control plane (in addition to an immediate report on connect).
	statusReportInterval = 15 * time.Second
	initialBackoff       = 1 * time.Second
	maxBackoff           = 5 * time.Minute
)

type Connector struct {
	controlPlaneURL string
	agentID         string
	workspaceID     string
	enrollmentToken string
	agentVersion    string
	// useTLS selects the gRPC transport security for the control-plane dial.
	// false (default) keeps the historical plaintext behaviour for in-cluster /
	// kind dev against a non-TLS agentserver; true dials with real TLS validated
	// against the host's system root CAs (see transportCredentials).
	useTLS bool
	// caBundlePEM is an optional custom CA bundle (PEM-encoded) used to validate
	// the control-plane server certificate instead of the system root CAs — e.g.
	// a locally-trusted/self-signed cert for a kind dev cluster (al-eee.8). Nil
	// or empty keeps the default system-root-CA validation.
	caBundlePEM []byte
	usage       UsageDrainer
	applier     DesiredApplier
	reporter    StatusReporter
	connected   atomic.Bool
}

// DesiredApplier receives the desired compute state pushed down by the control
// plane and reconciles it onto the data plane (writes the ClusterSpec CR).
// *reconciler.SpecStore is the production implementation; nil disables the
// downstream desired-state path (e.g. an agent with no CLUSTER_SPEC_NAME).
type DesiredApplier interface {
	ApplySpec(ctx context.Context, spec *clusterspec.ClusterSpec) error
}

// StatusReporter reads the observed compute status the agent forwards up to the
// control plane (the ClusterSpec CR's .status, written by the in-cluster
// operator). *reconciler.SpecStore is the production implementation; nil
// disables the up-status path (the control plane then only sees connectivity).
type StatusReporter interface {
	ObservedStatus(ctx context.Context) (*clusterspec.ClusterStatus, error)
}

// UsageDrainer flushes durably-buffered usage samples to the stream while
// connected. Drain runs for the life of ctx (one stream connection): it calls
// send for each buffered sample oldest-first and must delete a sample only after
// send returns nil, so a dropped connection loses nothing (billing epic cff.1.2).
// The durable buffer (usagebuffer.Buffer) implements this; nil disables usage.
type UsageDrainer interface {
	Drain(ctx context.Context, send func(*agentpb.UsageReport) error) error
}

// usageSend is a usage frame awaiting delivery through the single send goroutine,
// with a channel to receive the send outcome.
type usageSend struct {
	rep  *agentpb.UsageReport
	resp chan error
}

// New constructs a Connector for the given control-plane dial target and
// agent identity. caBundlePEM is an optional PEM-encoded CA bundle used to
// validate the control-plane server certificate; pass nil to keep the default
// system root CA validation (see transportCredentials).
func New(controlPlaneURL, agentID, workspaceID, enrollmentToken, agentVersion string, useTLS bool, caBundlePEM []byte, usage UsageDrainer, applier DesiredApplier, reporter StatusReporter) *Connector {
	c := &Connector{
		controlPlaneURL: controlPlaneURL,
		agentID:         agentID,
		workspaceID:     workspaceID,
		enrollmentToken: enrollmentToken,
		agentVersion:    agentVersion,
		useTLS:          useTLS,
		caBundlePEM:     caBundlePEM,
		applier:         applier,
		reporter:        reporter,
	}
	// Guard against a typed-nil interface (e.g. a nil *Buffer) reading as non-nil.
	if usage != nil {
		c.usage = usage
	}
	return c
}

func (c *Connector) IsConnected() bool { return c.connected.Load() }

func (c *Connector) Run(ctx context.Context) {
	backoff := initialBackoff
	for {
		err := c.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil && err != io.EOF {
			slog.Warn("connector: stream error, reconnecting", "err", err, "backoff", backoff)
		} else {
			slog.Info("connector: stream closed, reconnecting", "backoff", backoff)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// transportCredentials picks the gRPC transport security for the control-plane
// dial. With useTLS the client speaks real TLS, verifying the server
// certificate and name (no InsecureSkipVerify, so the enrollment token in
// stream metadata is never exposed to a passive eavesdropper). By default this
// validates against the host's system root CAs — the decided CA strategy for
// a publicly-trusted cert on the external control-plane endpoint. When
// caBundlePEM is non-empty (e.g. a locally-trusted/self-signed cert for a kind
// dev cluster, al-eee.8), it is parsed into a custom x509.CertPool and used as
// tls.Config.RootCAs instead, so the client trusts that CA in addition to
// nothing else — system roots are not merged in, matching how RootCAs works.
// If the bundle contains no valid certificates, this falls back to system
// root CAs and logs a warning rather than dialling with a pool that can never
// validate anything. Without useTLS the historical plaintext transport is kept
// for in-cluster / kind dev against a non-TLS agentserver; there is
// deliberately no skip-verify middle ground (it is not meaningfully safer than
// plaintext for token leakage).
func transportCredentials(useTLS bool, caBundlePEM []byte) credentials.TransportCredentials {
	if !useTLS {
		return insecure.NewCredentials()
	}
	return credentials.NewTLS(tlsConfig(caBundlePEM))
}

// tlsConfig builds the *tls.Config for the control-plane dial, split out from
// transportCredentials so the RootCAs decision is directly testable —
// credentials.TransportCredentials does not expose the tls.Config it wraps.
// An empty caBundlePEM (or one with no valid certificates) leaves RootCAs nil,
// which makes crypto/tls fall back to the system root pool.
func tlsConfig(caBundlePEM []byte) *tls.Config {
	if len(caBundlePEM) == 0 {
		return &tls.Config{}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBundlePEM) {
		slog.Warn("connector: CA bundle has no valid certificates, falling back to system root CAs")
		return &tls.Config{}
	}
	return &tls.Config{RootCAs: pool}
}

func (c *Connector) runOnce(ctx context.Context) error {
	conn, err := grpc.NewClient(
		c.controlPlaneURL,
		grpc.WithTransportCredentials(transportCredentials(c.useTLS, c.caBundlePEM)),
	)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	// Agent identity in metadata lets the server register the stream to the right workspace.
	pairs := []string{
		"agent-id", c.agentID,
		"workspace-id", c.workspaceID,
	}
	if c.enrollmentToken != "" {
		pairs = append(pairs, "enrollment-token", c.enrollmentToken)
	}
	if c.agentVersion != "" {
		pairs = append(pairs, "agent-version", c.agentVersion)
	}
	md := metadata.Pairs(pairs...)
	streamCtx := metadata.NewOutgoingContext(ctx, md)

	client := agentpb.NewAgentServiceClient(conn)
	stream, err := client.StreamCommands(streamCtx)
	if err != nil {
		return fmt.Errorf("StreamCommands: %w", err)
	}

	slog.Info("connector: stream opened", "agent_id", c.agentID, "control_plane", c.controlPlaneURL, "tls", c.useTLS)
	c.connected.Store(true)
	defer c.connected.Store(false)

	// usageSendCh carries usage sends that need a delivery result: gRPC streams
	// permit only one concurrent sender, so the flusher routes each frame through
	// the single send goroutine and waits for the outcome before the buffer
	// deletes the sample (at-least-once; control plane dedups on idempotency key).
	usageSendCh := make(chan usageSend)

	// streamCtx2 is cancelled when the recv loop exits, which stops the usage
	// drainer, the observed-status reporter, and the send goroutine on disconnect.
	streamCtx2, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	// Usage Reporter (billing epic cff.1.2): drain the durable buffer to the
	// stream while connected. Sampling itself runs elsewhere on the agent's own
	// clock (usagereporter.RunSampler), so a dropped stream never pauses metering
	// — only delivery. Bound to streamCtx2 so the drain stops on disconnect;
	// unsent samples stay buffered and replay on the next connection.
	if c.usage != nil {
		go func() {
			send := func(rep *agentpb.UsageReport) error {
				resp := make(chan error, 1)
				select {
				case usageSendCh <- usageSend{rep: rep, resp: resp}:
				case <-streamCtx2.Done():
					return context.Canceled
				}
				select {
				case err := <-resp:
					return err
				case <-streamCtx2.Done():
					return context.Canceled
				}
			}
			if err := c.usage.Drain(streamCtx2, send); err != nil && streamCtx2.Err() == nil {
				slog.Warn("connector: usage drain error", "err", err)
			}
		}()
	}

	// Forward the observed ClusterSpec status up: once immediately on connect (so
	// the control plane re-hydrates real phases after a reconnect) and then on a
	// ticker. Bound to streamCtx2 so it stops on disconnect. All frames go through
	// observedCh into the single send goroutine — gRPC forbids concurrent Send.
	observedCh := make(chan *clusterspec.ClusterStatus, 4)
	if c.reporter != nil {
		go func() {
			report := func() {
				qCtx, cancel := context.WithTimeout(streamCtx2, 10*time.Second)
				defer cancel()
				st, err := c.reporter.ObservedStatus(qCtx)
				if err != nil {
					slog.Warn("connector: observed status read failed", "err", err)
					return
				}
				select {
				case observedCh <- st:
				case <-streamCtx2.Done():
				}
			}
			report()
			ticker := time.NewTicker(statusReportInterval)
			defer ticker.Stop()
			for {
				select {
				case <-streamCtx2.Done():
					return
				case <-ticker.C:
					report()
				}
			}
		}()
	}

	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-streamCtx2.Done():
				return
			case obs := <-observedCh:
				if err := stream.Send(&agentpb.AgentMessage{Observed: obs}); err != nil {
					slog.Warn("connector: send observed status error", "err", err)
					return
				}
			case us := <-usageSendCh:
				err := stream.Send(&agentpb.AgentMessage{Usage: us.rep})
				us.resp <- err // report the outcome so the buffer only deletes on success
				if err != nil {
					slog.Warn("connector: send usage error", "err", err)
					return
				}
			case <-ticker.C:
				hb := &agentpb.ClusterStatus{
					Phase:     "heartbeat",
					Timestamp: time.Now(),
				}
				if err := stream.Send(&agentpb.AgentMessage{Status: hb}); err != nil {
					slog.Warn("connector: send heartbeat error", "err", err)
					return
				}
			}
		}
	}()

	for {
		msg, err := stream.Recv()
		if err != nil {
			cancelStream() // stop the sender + reporters
			<-sendDone
			return err
		}
		if msg.Desired != nil && c.applier != nil {
			if err := c.applier.ApplySpec(ctx, msg.Desired); err != nil {
				slog.Warn("connector: apply desired state failed", "err", err)
			}
		}
	}
}
