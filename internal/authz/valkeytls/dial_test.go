package valkeytls_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/valkeytls"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls/valkeytlstest"
)

func dialAndClose(t *testing.T, d valkeytls.Dial, addr string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := d(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

func TestNewDialerVerifiesAgainstTheCAFileOnly(t *testing.T) {
	ca := valkeytlstest.NewCA(t, "valkey-ca")
	mr := valkeytlstest.Run(t, ca)

	t.Run("trusted CA", func(t *testing.T) {
		d := valkeytls.NewDialer(ca.WriteFile(t))
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, err := d(ctx, "tcp", mr.Addr())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		state := conn.(*tls.Conn).ConnectionState()
		if state.Version != tls.VersionTLS13 {
			t.Fatalf("TLS version = %x, want 1.3", state.Version)
		}
	})

	tests := []struct {
		name    string
		caFile  func(t testing.TB) string
		addr    string
		wantErr func(error) bool
	}{
		{
			name:    "unrelated CA",
			caFile:  func(t testing.TB) string { return valkeytlstest.NewCA(t, "valkey-ca").WriteFile(t) },
			addr:    mr.Addr(),
			wantErr: isUnknownAuthority,
		},
		{
			name:    "missing CA file",
			caFile:  func(t testing.TB) string { return filepath.Join(t.TempDir(), "nope") },
			addr:    mr.Addr(),
			wantErr: func(err error) bool { return errors.Is(err, os.ErrNotExist) },
		},
		{
			name:    "CA file without a certificate",
			caFile:  func(t testing.TB) string { return writeFile(t, "not a certificate\n") },
			addr:    mr.Addr(),
			wantErr: func(err error) bool { return err != nil && strings.Contains(err.Error(), "no PEM certificate") },
		},
		{
			name:    "address without a port",
			caFile:  ca.WriteFile,
			addr:    "127.0.0.1",
			wantErr: func(err error) bool { return err != nil && strings.Contains(err.Error(), "missing port") },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := dialAndClose(t, valkeytls.NewDialer(tc.caFile(t)), tc.addr)
			if !tc.wantErr(err) {
				t.Fatalf("dial err = %v", err)
			}
		})
	}
}

func isUnknownAuthority(err error) bool {
	var unknown x509.UnknownAuthorityError
	return errors.As(err, &unknown)
}

// A CA rotated in the mounted file is used from the next connection on,
// without building a new dialer.
func TestNewDialerRereadsTheCAFileOnEveryDial(t *testing.T) {
	ca := valkeytlstest.NewCA(t, "valkey-ca")
	mr := valkeytlstest.Run(t, ca)
	caFile := valkeytlstest.NewCA(t, "old-ca").WriteFile(t)
	d := valkeytls.NewDialer(caFile)

	if err := dialAndClose(t, d, mr.Addr()); !isUnknownAuthority(err) {
		t.Fatalf("dial trusting another CA: err = %v, want unknown authority", err)
	}
	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dialAndClose(t, d, mr.Addr()); err != nil {
		t.Fatalf("dial after the CA file was rotated: %v", err)
	}
	if err := os.WriteFile(caFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dialAndClose(t, d, mr.Addr()); err == nil {
		t.Fatal("dial after the CA file was emptied succeeded; want it to fail closed")
	}
}

// The dialer has no timeout of its own: a server that accepts but never
// completes the handshake is given up on when the caller's context ends,
// which go-redis bounds by DialTimeout.
func TestNewDialerHandshakeEndsWithTheContext(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			defer func() { _ = conn.Close() }()
			<-t.Context().Done()
		}
	}()
	d := valkeytls.NewDialer(valkeytlstest.NewCA(t, "valkey-ca").WriteFile(t))
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d(ctx, "tcp", ln.Addr().String())
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("handshake with a silent server succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dial did not end with its context")
	}
}

func TestLoadRoots(t *testing.T) {
	ca := valkeytlstest.NewCA(t, "valkey-ca")
	if _, err := valkeytls.LoadRoots(ca.WriteFile(t)); err != nil {
		t.Fatalf("LoadRoots: %v", err)
	}
	secretish := "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n"
	_, err := valkeytls.LoadRoots(writeFile(t, secretish))
	if err == nil || strings.Contains(err.Error(), "c2VjcmV0") {
		t.Fatalf("LoadRoots of a file without a certificate: err = %v, want an error that does not quote the file", err)
	}
}

func TestOrRefuse(t *testing.T) {
	if err := dialAndClose(t, valkeytls.OrRefuse(nil), "127.0.0.1:6379"); err == nil {
		t.Fatal("no dialer must refuse to connect")
	}
	ca := valkeytlstest.NewCA(t, "valkey-ca")
	mr := valkeytlstest.Run(t, ca)
	if err := dialAndClose(t, valkeytls.OrRefuse(valkeytls.NewDialer(ca.WriteFile(t))), mr.Addr()); err != nil {
		t.Fatalf("a given dialer is used: %v", err)
	}
}

func TestCheckableExposesSyscallConnForTLS(t *testing.T) {
	ca := valkeytlstest.NewCA(t, "valkey-ca")
	mr := valkeytlstest.Run(t, ca)

	if err := dialAndClose(t, valkeytls.Checkable(nil), mr.Addr()); err == nil {
		t.Fatal("nil dialer must fail")
	}

	d := valkeytls.Checkable(valkeytls.NewDialer(ca.WriteFile(t)))
	conn, err := d(t.Context(), "tcp", mr.Addr())
	if err != nil {
		t.Fatalf("dial TLS: %v", err)
	}
	defer func() { _ = conn.Close() }()
	sc, ok := conn.(syscall.Conn)
	if !ok {
		t.Fatal("TLS conn does not implement syscall.Conn")
	}
	raw, err := sc.SyscallConn()
	if err != nil || raw == nil {
		t.Fatalf("SyscallConn() = (%v, %v), want non-nil raw conn", raw, err)
	}

	plain := valkeytls.Checkable(func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c2.Close() })
		return c1, nil
	})
	pc, err := plain(t.Context(), "tcp", "unused")
	if err != nil {
		t.Fatalf("dial pipe: %v", err)
	}
	_ = pc.Close()

	nonSysTLS := valkeytls.Checkable(func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c2.Close() })
		return tls.Client(c1, &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS13}), nil
	})
	tc, err := nonSysTLS(t.Context(), "tcp", "unused")
	if err != nil {
		t.Fatalf("dial non-syscall TLS: %v", err)
	}
	if _, ok := tc.(syscall.Conn); ok {
		t.Fatal("TLS conn over net.Pipe must not claim syscall.Conn")
	}
	_ = tc.Close()
}

func writeFile(t testing.TB, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
