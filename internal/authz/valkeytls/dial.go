// Package valkeytls is how the auth gateway's Valkey clients connect: TLS
// 1.3, verifying the server against only the certificates in a mounted CA
// file, never the system roots. Valkey's certificate is signed by a CA the
// chart generates, so a public CA vouching for the name proves nothing.
//
// The CA file is read again on every new connection, so a CA rotated in the
// mounted file reaches a running gateway without a restart. Connections are
// pooled and dialled ahead of need, so the read is rare. A file that cannot
// be read, or holds no certificate, fails the dial: the call errors, and the
// gateway answers 503 rather than connecting unverified.
package valkeytls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

// Dial is the shape of go-redis's Options.Dialer: it opens one connection
// to addr (host:port).
type Dial = func(ctx context.Context, network, addr string) (net.Conn, error)

// LoadRoots reads caFile and returns a pool holding only its certificates.
// It fails when the file cannot be read or holds no PEM certificate. The
// error names the file, never its contents.
func LoadRoots(caFile string) (*x509.CertPool, error) {
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("valkeytls: read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("valkeytls: CA file %s holds no PEM certificate", caFile)
	}
	return pool, nil
}

// NewDialer returns a Dial that connects over TLS 1.3 and verifies the
// server's certificate for addr's host against only the certificates in
// caFile, read afresh for each connection. It sets no timeout of its own:
// go-redis bounds every dial, TCP connect and TLS handshake together, by
// the context it passes, which carries the client's DialTimeout.
func NewDialer(caFile string) Dial {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		cfg, err := clientConfig(caFile, addr)
		if err != nil {
			return nil, err
		}
		d := &tls.Dialer{Config: cfg}
		return d.DialContext(ctx, network, addr)
	}
}

// clientConfig is the TLS configuration for one connection to addr.
func clientConfig(caFile, addr string) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("valkeytls: %w", err)
	}
	roots, err := LoadRoots(caFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		RootCAs:    roots,
		ServerName: host,
		MinVersion: tls.VersionTLS13,
	}, nil
}

// errNoDialer is what Refuse fails with.
var errNoDialer = errors.New("valkeytls: no Valkey dialer configured")

// Refuse is a Dial that never connects. A store given no Dial uses it, so
// leaving the Dial out fails closed instead of falling back to go-redis's
// plaintext default.
func Refuse(context.Context, string, string) (net.Conn, error) {
	return nil, errNoDialer
}

func OrRefuse(d Dial) Dial {
	if d == nil {
		return Refuse
	}
	return d
}

type checkableTLSConn struct {
	*tls.Conn
	raw syscall.Conn
}

func (c checkableTLSConn) SyscallConn() (syscall.RawConn, error) {
	return c.raw.SyscallConn()
}

func Checkable(d Dial) Dial {
	base := OrRefuse(d)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := base(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return wrapCheckableConn(conn), nil
	}
}

func wrapCheckableConn(conn net.Conn) net.Conn {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return conn
	}
	sc, ok := tc.NetConn().(syscall.Conn)
	if !ok {
		return conn
	}
	return checkableTLSConn{Conn: tc, raw: sc}
}
