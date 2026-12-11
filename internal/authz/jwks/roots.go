package jwks

import (
	"crypto/x509"
	"errors"
	"log/slog"
)

var errNoCertificates = errors.New("jwks: CA bundle contains no PEM certificate")

// systemCertPool is the source of the system roots, a variable so the tests
// can stand in a known "public" root instead of depending on the host's store.
var systemCertPool = x509.SystemCertPool

// systemPlus returns a pool holding the system roots plus every certificate
// in pemBundle, or errNoCertificates when pemBundle holds none. The bundle is
// added, never substituted: a bundle set to trust a private CA or a
// TLS-intercepting proxy must not silently stop the client trusting publicly
// signed endpoints.
//
// When the system roots cannot be loaded, the pool starts empty and holds the
// bundle's certificates only; that is logged, since such a client trusts
// nothing publicly signed.
//
// Appending to the pool x509.SystemCertPool returns is safe: it is a copy, so
// the bundle never leaks into the process-wide system pool that a client with
// a nil RootCAs uses.
//
// The agent's control-plane dial has its own copy of this logic rather than
// sharing a package: the query-log service builds from this package, and it
// shares no package with the agent.
func privateOnly(pemBundle []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBundle) {
		return nil, errNoCertificates
	}
	return pool, nil
}

func systemPlus(pemBundle []byte) (*x509.CertPool, error) {
	pool, err := systemCertPool()
	if err != nil {
		slog.Warn("jwks: system root CAs unavailable, trusting the CA bundle only", "err", err)
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBundle) {
		return nil, errNoCertificates
	}
	return pool, nil
}
