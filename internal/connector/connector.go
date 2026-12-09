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
	// caBundlePEM is an optional custom CA bundle (PEM-encoded) trusted for the
	// control-plane server certificate in addition to the system root CAs —
	// e.g. a locally-trusted/self-signed cert for a kind dev cluster, or a
	// TLS-intercepting proxy's CA. Nil or empty keeps the system root CAs alone.
	caBundlePEM []byte
	usage       UsageDrainer
	applier     DesiredApplier
	reporter    StatusReporter
	connected   atomic.Bool

	// initialBackoff and maxBackoff bound Run's reconnect backoff. Defaulted in
	// New to the package consts of the same name; an unexported test seam
	// (ALL-164) so connector_test.go can shrink them and observe retry/backoff
	// behaviour without waiting on the real 1s-to-5m schedule. Never settable
	// by a caller of New — the exported signature and the production values
	// are unchanged.
	initialBackoff time.Duration
	maxBackoff     time.Duration

	// runOnceFn is the per-connection session Run drives in its retry loop.
	// Defaulted in New to c.runOnce; an unexported test seam (ALL-164) so
	// connector_test.go can inject a stub that fails or blocks without a real
	// gRPC dial. Never settable by a caller of New.
	runOnceFn func(context.Context) error

	extraDialOpts []grpc.DialOption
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

// UsageDrainer delivers durably-buffered usage samples to the control plane.
// Drain runs for the life of ctx (one stream connection) and calls send for
// each buffered sample oldest-first. send returning nil only means the frame
// was handed to the stream, so a sample must stay buffered until the control
// plane acknowledges it has stored it: the connector routes each UsageAck
// frame to Ack, which deletes the sample. Drain resends every unacknowledged
// sample when a new connection begins and any sample whose ack is overdue, so
// neither a dropped connection nor a failed store on the control plane loses
// usage. The durable buffer (usagebuffer.Buffer) implements this; nil disables
// usage.
type UsageDrainer interface {
	Drain(ctx context.Context, send func(*agentpb.UsageReport) error) error
	Ack(sampleID string) error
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
		initialBackoff:  initialBackoff,
		maxBackoff:      maxBackoff,
	}
	// Guard against a typed-nil interface (e.g. a nil *Buffer) reading as non-nil.
	if usage != nil {
		c.usage = usage
	}
	c.runOnceFn = c.runOnce
	return c
}

func (c *Connector) IsConnected() bool { return c.connected.Load() }

// Run drives the reconnect loop: open one session via runOnceFn, and on any
// exit (clean close or error) wait out an exponential backoff — starting at
// initialBackoff, doubling, capped at maxBackoff — before trying again. It
// returns as soon as ctx is done, whether that happens during the session or
// during the backoff wait.
func (c *Connector) Run(ctx context.Context) {
	backoff := c.initialBackoff
	for {
		err := c.runOnceFn(ctx)
		if ctx.Err() != nil {
			return
		}
		logRunOnceExit(err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, c.maxBackoff)
	}
}

// logRunOnceExit logs why one session ended, split out of Run so the
// stream-error-vs-clean-close distinction (io.EOF is a clean close, not a
// warning) doesn't add to Run's own branching.
func logRunOnceExit(err error, backoff time.Duration) {
	if err != nil && err != io.EOF {
		slog.Warn("connector: stream error, reconnecting", "err", err, "backoff", backoff)
	} else {
		slog.Info("connector: stream closed, reconnecting", "backoff", backoff)
	}
}

// transportCredentials picks the gRPC transport security for the control-plane
// dial. With useTLS the client speaks real TLS, verifying the server
// certificate and name (no InsecureSkipVerify, so the enrollment token in
// stream metadata is never exposed to a passive eavesdropper). By default this
// validates against the host's system root CAs — the decided CA strategy for
// a publicly-trusted cert on the external control-plane endpoint. When
// caBundlePEM is non-empty (a private CA, a self-signed cert for a kind dev
// cluster, or a TLS-intercepting proxy), its certificates are added to the
// system roots, so the client trusts that CA and every publicly-trusted one:
// a bundle set for a proxy must not silently drop public trust.
// If the bundle contains no valid certificates, this falls back to system
// root CAs and logs a warning rather than failing the dial on a
// misconfigured bundle. Without useTLS the plaintext transport is kept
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
// A non-empty caBundlePEM sets RootCAs to the system roots plus the bundle;
// when the system roots cannot be loaded, to the bundle alone, with a
// warning. An empty caBundlePEM (or one with no valid certificates) leaves
// RootCAs nil, which makes crypto/tls use the system root pool alone.
//
// This mirrors the auth gateway's jwks client roots rather than sharing a
// package with it: the query-log service builds from that package, and it
// must share no package with the agent.
func tlsConfig(caBundlePEM []byte) *tls.Config {
	if len(caBundlePEM) == 0 {
		return &tls.Config{}
	}
	pool, err := systemCertPool()
	if err != nil {
		slog.Warn("connector: system root CAs unavailable, trusting the CA bundle only", "err", err)
		pool = x509.NewCertPool()
	}
	// Appending is safe: SystemCertPool returns a copy, so the bundle never
	// reaches the process-wide pool a nil RootCAs uses.
	if !pool.AppendCertsFromPEM(caBundlePEM) {
		slog.Warn("connector: CA bundle has no valid certificates, falling back to system root CAs")
		return &tls.Config{}
	}
	return &tls.Config{RootCAs: pool}
}

// systemCertPool is the source of the system roots, a variable so the tests
// can stand in a known root instead of depending on the host's store.
var systemCertPool = x509.SystemCertPool

// dial opens the gRPC client connection to the control plane. grpc.NewClient
// is lazy (no network I/O happens here); a dial "failure" at this point is a
// malformed target, not connectivity.
func (c *Connector) dial() (*grpc.ClientConn, error) {
	opts := append([]grpc.DialOption{
		grpc.WithTransportCredentials(transportCredentials(c.useTLS, c.caBundlePEM)),
		grpc.WithDefaultCallOptions(grpc.CallContentSubtype(agentpb.ContentSubtype)),
	}, c.extraDialOpts...)
	conn, err := grpc.NewClient(c.controlPlaneURL, opts...)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	return conn, nil
}

// streamMetadata builds the outgoing gRPC metadata the control plane uses to
// register the stream to the right workspace: agent-id and workspace-id
// always, enrollment-token and agent-version only when set. Pure, so it's
// table-tested directly rather than through a live dial.
func streamMetadata(agentID, workspaceID, enrollmentToken, agentVersion string) metadata.MD {
	pairs := []string{
		"agent-id", agentID,
		"workspace-id", workspaceID,
	}
	if enrollmentToken != "" {
		pairs = append(pairs, "enrollment-token", enrollmentToken)
	}
	if agentVersion != "" {
		pairs = append(pairs, "agent-version", agentVersion)
	}
	return metadata.Pairs(pairs...)
}

// openStream attaches streamMetadata to ctx and opens the StreamCommands
// call on conn.
func (c *Connector) openStream(ctx context.Context, conn *grpc.ClientConn) (agentpb.AgentService_StreamCommandsClient, error) {
	md := streamMetadata(c.agentID, c.workspaceID, c.enrollmentToken, c.agentVersion)
	streamCtx := metadata.NewOutgoingContext(ctx, md)

	client := agentpb.NewAgentServiceClient(conn)
	stream, err := client.StreamCommands(streamCtx)
	if err != nil {
		return nil, fmt.Errorf("StreamCommands: %w", err)
	}
	return stream, nil
}

// runOnce is one control-plane connection: dial, open the stream, start the
// usage-drain and status-reporter goroutines and the single send loop, then
// read Desired frames until the stream errors. ctx outlives the connection
// (Run reconnects on return); the session's own goroutines are bound to a
// child context cancelled when recvLoop returns.
func (c *Connector) runOnce(ctx context.Context) error {
	conn, err := c.dial()
	if err != nil {
		return err
	}
	defer conn.Close()

	stream, err := c.openStream(ctx, conn)
	if err != nil {
		return err
	}

	slog.Info("connector: stream opened", "agent_id", c.agentID, "control_plane", c.controlPlaneURL, "tls", c.useTLS)
	c.connected.Store(true)
	defer c.connected.Store(false)

	sess := c.newSession(ctx, stream)
	defer sess.cancel()

	sess.startUsageDrain()
	sess.startStatusReporter()
	go sess.sendLoop()

	return sess.recvLoop()
}
