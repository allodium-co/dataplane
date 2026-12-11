package issuer

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type certStamp struct {
	certMod  time.Time
	certSize int64
	keyMod   time.Time
	keySize  int64
}

type CertReloader struct {
	certPath string
	keyPath  string
	logger   *slog.Logger

	mu    sync.RWMutex
	cert  *tls.Certificate
	stamp certStamp
}

func NewCertReloader(dir string, logger *slog.Logger) (*CertReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	r := &CertReloader{
		certPath: filepath.Join(dir, "tls.crt"),
		keyPath:  filepath.Join(dir, "tls.key"),
		logger:   logger,
	}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	stamp, err := r.readStamp()
	if err == nil && r.stampMatches(stamp) {
		return r.current(), nil
	}
	if reloadErr := r.reload(); reloadErr != nil {
		r.logger.Warn("issuer: jwks tls certificate reload failed; keeping cached certificate", "err", reloadErr)
	}
	return r.current(), nil
}

func (r *CertReloader) Loaded() bool {
	return r.current() != nil
}

func (r *CertReloader) current() *tls.Certificate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert
}

func (r *CertReloader) stampMatches(s certStamp) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert != nil && r.stamp == s
}

func (r *CertReloader) readStamp() (certStamp, error) {
	ci, err := os.Stat(r.certPath)
	if err != nil {
		return certStamp{}, err
	}
	ki, err := os.Stat(r.keyPath)
	if err != nil {
		return certStamp{}, err
	}
	return certStamp{
		certMod:  ci.ModTime(),
		certSize: ci.Size(),
		keyMod:   ki.ModTime(),
		keySize:  ki.Size(),
	}, nil
}

func (r *CertReloader) reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	stamp, err := r.readStamp()
	if err != nil {
		return fmt.Errorf("jwks tls cert stat: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return fmt.Errorf("jwks tls keypair: %w", err)
	}
	r.cert = &cert
	r.stamp = stamp
	return nil
}
