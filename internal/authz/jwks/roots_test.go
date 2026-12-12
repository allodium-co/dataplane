package jwks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testCA is a throwaway certificate authority that can sign a server
// certificate for 127.0.0.1.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return &testCA{
		cert: cert,
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

// serve starts a TLS endpoint on 127.0.0.1 whose certificate chains to ca and
// returns its host:port.
func (ca *testCA) serve(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	// A refused handshake is what some tests expect; keep the server's log of
	// it out of the test output.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://")
}

// handshake completes a real TLS handshake with addr, verifying its
// certificate against roots.
func handshake(t *testing.T, addr string, roots *x509.CertPool) error {
	t.Helper()
	d := &tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	conn, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// stubSystemRoots makes the system roots exactly the given CAs for the rest
// of the test. Each call hands out a fresh pool, as x509.SystemCertPool does.
func stubSystemRoots(t *testing.T, cas ...*testCA) {
	t.Helper()
	orig := systemCertPool
	t.Cleanup(func() { systemCertPool = orig })
	systemCertPool = func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		for _, ca := range cas {
			pool.AddCert(ca.cert)
		}
		return pool, nil
	}
}

func mustSystemPlus(t *testing.T, bundle []byte) *x509.CertPool {
	t.Helper()
	pool, err := systemPlus(bundle)
	if err != nil {
		t.Fatalf("systemPlus: %v", err)
	}
	return pool
}

// TestBundleKeepsPublicEndpointsTrusted is the customer's case: a CA bundle
// set to trust a private CA or an intercepting proxy must not stop the
// fetch client trusting an issuer signed by a publicly trusted CA.
func TestBundleKeepsPublicEndpointsTrusted(t *testing.T) {
	public := newTestCA(t, "public-root")
	proxy := newTestCA(t, "intercepting-proxy")
	stubSystemRoots(t, public)
	publicEndpoint := public.serve(t)

	client, err := NewHTTPClient(proxy.pem)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+publicEndpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("publicly signed endpoint not trusted once a CA bundle is set: %v", err)
	}
	_ = resp.Body.Close()

	// The control: a pool of the bundle alone, which replaces the system
	// roots, must refuse the same endpoint, or the assertion above proves
	// nothing about the system roots being kept.
	bundleOnly := x509.NewCertPool()
	bundleOnly.AppendCertsFromPEM(proxy.pem)
	var unknown x509.UnknownAuthorityError
	if err := handshake(t, publicEndpoint, bundleOnly); !errors.As(err, &unknown) {
		t.Fatalf("bundle-only pool: got %v, want an unknown-authority error", err)
	}
}

// TestBundleCATrusted checks that the bundle's own CA is trusted alongside the
// system roots.
func TestBundleCATrusted(t *testing.T) {
	public := newTestCA(t, "public-root")
	private := newTestCA(t, "private-ca")
	stubSystemRoots(t, public)

	if err := handshake(t, private.serve(t), mustSystemPlus(t, private.pem)); err != nil {
		t.Fatalf("endpoint signed by the bundle's CA not trusted: %v", err)
	}
}

// TestUnrelatedEndpointRefused checks that adding a bundle trusts nothing
// beyond the system roots and the bundle.
func TestUnrelatedEndpointRefused(t *testing.T) {
	public := newTestCA(t, "public-root")
	private := newTestCA(t, "private-ca")
	other := newTestCA(t, "unrelated-ca")
	stubSystemRoots(t, public)

	var unknown x509.UnknownAuthorityError
	if err := handshake(t, other.serve(t), mustSystemPlus(t, private.pem)); !errors.As(err, &unknown) {
		t.Fatalf("got %v, want an unknown-authority error", err)
	}
}

// TestSystemPlusLeavesSystemPoolUntouched checks that the bundle is added to
// a copy: a later call without it does not see the earlier bundle.
func TestSystemPlusLeavesSystemPoolUntouched(t *testing.T) {
	public := newTestCA(t, "public-root")
	private := newTestCA(t, "private-ca")
	stubSystemRoots(t, public)

	withBundle := mustSystemPlus(t, private.pem)
	system, err := systemCertPool()
	if err != nil {
		t.Fatal(err)
	}
	if withBundle.Equal(system) {
		t.Fatal("pool with the bundle equals the system pool: the bundle was not added")
	}
	want := x509.NewCertPool()
	want.AddCert(public.cert)
	if !system.Equal(want) {
		t.Fatal("system pool changed after systemPlus")
	}
}

func TestSystemPlusRejectsBundleWithoutCertificate(t *testing.T) {
	stubSystemRoots(t, newTestCA(t, "public-root"))
	for name, bundle := range map[string][]byte{
		"empty":           nil,
		"not PEM":         []byte("not a certificate"),
		"PEM without one": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}),
	} {
		t.Run(name, func(t *testing.T) {
			pool, err := systemPlus(bundle)
			if !errors.Is(err, errNoCertificates) {
				t.Fatalf("got error %v, want errNoCertificates", err)
			}
			if pool != nil {
				t.Fatal("got a pool for a bundle without a certificate")
			}
		})
	}
}

// TestSystemRootsUnavailable checks that a host whose system roots cannot be
// loaded still trusts the bundle.
func TestSystemRootsUnavailable(t *testing.T) {
	private := newTestCA(t, "private-ca")
	orig := systemCertPool
	t.Cleanup(func() { systemCertPool = orig })
	systemCertPool = func() (*x509.CertPool, error) { return nil, errors.New("no system roots") }

	if err := handshake(t, private.serve(t), mustSystemPlus(t, private.pem)); err != nil {
		t.Fatalf("endpoint signed by the bundle's CA not trusted without system roots: %v", err)
	}
}

func TestPrivateCAHTTPClientRefusesSystemRoots(t *testing.T) {
	public := newTestCA(t, "public-root")
	private := newTestCA(t, "issuer-private-ca")
	stubSystemRoots(t, public)

	client, err := NewPrivateCAHTTPClient(private.pem)
	if err != nil {
		t.Fatalf("NewPrivateCAHTTPClient: %v", err)
	}

	reqPriv, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+private.serve(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(reqPriv)
	if err != nil {
		t.Fatalf("private CA endpoint must be trusted: %v", err)
	}
	_ = resp.Body.Close()

	reqPub, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+public.serve(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	respPub, err := client.Do(reqPub)
	if err == nil {
		_ = respPub.Body.Close()
		t.Fatal("private-CA-only client must refuse endpoint signed by a system root CA")
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("got error %v, want x509.UnknownAuthorityError", err)
	}

	for name, bad := range map[string][]byte{
		"empty":   nil,
		"not PEM": []byte("not a cert"),
	} {
		if _, err := NewPrivateCAHTTPClient(bad); !errors.Is(err, errNoCertificates) {
			t.Fatalf("%s: got %v, want errNoCertificates", name, err)
		}
	}
}
