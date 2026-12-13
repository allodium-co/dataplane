package releasecli

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type Signer interface {
	crypto.Signer
	TUFKey() (*metadata.Key, error)
	KeyID() (string, error)
	Hardware() bool
	Description() string
	Close() error
}

type SignerOpener interface {
	OpenSigner(spec string) (Signer, error)
	LoadPublicKey(spec string) (*metadata.Key, error)
}

type SoftwareSigner struct {
	key  crypto.Signer
	desc string
}

var _ Signer = (*SoftwareSigner)(nil)

func NewSoftwareSigner(key crypto.Signer, desc string) (*SoftwareSigner, error) {
	if key == nil {
		return nil, errors.New("nil signing key")
	}
	if _, err := signerOptsForPublic(key.Public()); err != nil {
		return nil, err
	}
	return &SoftwareSigner{key: key, desc: desc}, nil
}

func GenerateSoftwareP256Key() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func WritePrivateKeyPEM(path string, key crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		return fmt.Errorf("write private key %s: %w", path, err)
	}
	return nil
}

func MarshalPublicKeyPEM(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func LoadSoftwareSigner(path string) (*SoftwareSigner, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", path, err)
	}
	key, err := ParsePrivateKeyPEM(raw)
	if err != nil {
		return nil, fmt.Errorf("parse private key %s: %w", path, err)
	}
	return NewSoftwareSigner(key, "file:"+path)
}

func ParsePrivateKeyPEM(raw []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(bytes.TrimSpace(raw))
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	switch block.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		signer, ok := parsed.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("unsupported private key type %T", parsed)
		}
		return signer, nil
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
}

func ParsePublicKeyPEM(raw []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(bytes.TrimSpace(raw))
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("expected PUBLIC KEY PEM block, got %q", block.Type)
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}

func (s *SoftwareSigner) Public() crypto.PublicKey {
	return s.key.Public()
}

func (s *SoftwareSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(r, digest, opts)
}

func (s *SoftwareSigner) TUFKey() (*metadata.Key, error) {
	return metadata.KeyFromPublicKey(s.key.Public())
}

func (s *SoftwareSigner) KeyID() (string, error) {
	k, err := s.TUFKey()
	if err != nil {
		return "", err
	}
	return k.ID()
}

func (s *SoftwareSigner) Hardware() bool {
	return false
}

func (s *SoftwareSigner) Description() string {
	return s.desc
}

func (s *SoftwareSigner) Close() error {
	return nil
}

type tufSignatureAdapter struct {
	signer Signer
	opts   crypto.SignerOpts
}

func newTUFSigner(s Signer) (signature.Signer, error) {
	if s == nil {
		return nil, errors.New("nil signer")
	}
	opts, err := signerOptsForPublic(s.Public())
	if err != nil {
		return nil, err
	}
	return &tufSignatureAdapter{signer: s, opts: opts}, nil
}

func (a *tufSignatureAdapter) PublicKey(_ ...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return a.signer.Public(), nil
}

func (a *tufSignatureAdapter) SignMessage(message io.Reader, _ ...signature.SignOption) ([]byte, error) {
	payload, err := io.ReadAll(message)
	if err != nil {
		return nil, err
	}
	if hash := a.opts.HashFunc(); hash != crypto.Hash(0) {
		h := hash.New()
		h.Write(payload)
		payload = h.Sum(nil)
	}
	return a.signer.Sign(rand.Reader, payload, a.opts)
}

func signerOptsForPublic(pub crypto.PublicKey) (crypto.SignerOpts, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("unsupported ECDSA curve %s; require P-256", k.Curve.Params().Name)
		}
		return crypto.SHA256, nil
	case ed25519.PublicKey:
		return crypto.Hash(0), nil
	default:
		return nil, fmt.Errorf("unsupported public key type %T; require ECDSA P-256 or Ed25519", pub)
	}
}

type DefaultSignerOpener struct {
	PIV       PIVBackend
	PINPrompt func(reader string) (string, error)
}

func NewDefaultSignerOpener(pinPrompt func(reader string) (string, error)) *DefaultSignerOpener {
	return &DefaultSignerOpener{
		PIV:       defaultPIVBackend(),
		PINPrompt: pinPrompt,
	}
}

func (o *DefaultSignerOpener) OpenSigner(spec string) (Signer, error) {
	spec = strings.TrimSpace(spec)
	switch {
	case strings.HasPrefix(spec, "piv:"):
		cfg, err := ParsePIVSpec(spec)
		if err != nil {
			return nil, err
		}
		return OpenPIVSigner(o.PIV, cfg, o.PINPrompt)
	case strings.HasPrefix(spec, "file:"):
		return LoadSoftwareSigner(strings.TrimPrefix(spec, "file:"))
	default:
		return LoadSoftwareSigner(spec)
	}
}

func (o *DefaultSignerOpener) LoadPublicKey(spec string) (*metadata.Key, error) {
	spec = strings.TrimSpace(spec)
	if path, ok := strings.CutPrefix(spec, "pub:"); ok {
		return loadTUFKeyFromPublicPEM(path)
	}
	if strings.HasPrefix(spec, "piv:") || strings.HasPrefix(spec, "file:") {
		return o.loadPublicKeyFromSigner(spec)
	}
	if k, err := loadTUFKeyFromPublicPEM(spec); err == nil {
		return k, nil
	}
	return o.loadPublicKeyFromSigner(spec)
}

func (o *DefaultSignerOpener) loadPublicKeyFromSigner(spec string) (*metadata.Key, error) {
	s, err := o.OpenSigner(spec)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	return s.TUFKey()
}

func loadTUFKeyFromPublicPEM(path string) (*metadata.Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pub, err := ParsePublicKeyPEM(raw)
	if err != nil {
		return nil, err
	}
	if _, err := signerOptsForPublic(pub); err != nil {
		return nil, err
	}
	return metadata.KeyFromPublicKey(pub)
}
