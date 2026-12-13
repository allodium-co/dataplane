package initsecrets

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	NotAfterAnnotation  = "allodium.co/not-after"
	TLSSHA256Annotation = "allodium.co/tls-sha256"
	tlsCACertKey        = "ca.crt"
	tlsLeafCertKey      = "tls.crt"
	tlsLeafKeyKey       = "tls.key"
)

type TLSConfig struct {
	Namespace         string
	SecretName        string
	AdoptSecret       string
	CACommonName      string
	LeafCommonName    string
	DNSNames          []string
	ValidDays         int
	RenewBeforeDays   int
	RestartDeployment string
	ManagedBy         string
	Now               func() time.Time
}

type TLSMaterial struct {
	CACertPEM   []byte
	LeafCertPEM []byte
	LeafKeyPEM  []byte
	NotAfter    string
}

func (c TLSConfig) validate() error {
	if strings.TrimSpace(c.Namespace) == "" {
		return errors.New("initsecrets: tls: namespace is required")
	}
	if strings.TrimSpace(c.SecretName) == "" {
		return errors.New("initsecrets: tls: secret is required")
	}
	if strings.TrimSpace(c.CACommonName) == "" || strings.TrimSpace(c.LeafCommonName) == "" {
		return errors.New("initsecrets: tls: ca-cn and leaf-cn are required")
	}
	if len(c.DNSNames) == 0 {
		return errors.New("initsecrets: tls: dns-names must not be empty")
	}
	return c.validateDurations()
}

func (c TLSConfig) validateDurations() error {
	if c.ValidDays < 1 {
		return errors.New("initsecrets: tls: valid-days must be positive")
	}
	if c.RenewBeforeDays < 0 || c.RenewBeforeDays >= c.ValidDays {
		return errors.New("initsecrets: tls: renew-before-days must be between 0 and valid-days-1")
	}
	if c.AdoptSecret != "" && c.AdoptSecret == c.SecretName {
		return errors.New("initsecrets: tls: adopt-secret must differ from secret")
	}
	return nil
}

func (c TLSConfig) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c TLSConfig) managedBy() string {
	if m := strings.TrimSpace(c.ManagedBy); m != "" {
		return m
	}
	return defaultManagedBy
}

func (c TLSConfig) renewBefore() time.Duration {
	return time.Duration(c.RenewBeforeDays) * 24 * time.Hour
}

func EnsureTLSSecret(ctx context.Context, client *Client, cfg TLSConfig) (string, error) {
	if err := cfg.validate(); err != nil {
		return "", err
	}
	now := cfg.now()
	existing, found, err := client.GetSecret(ctx, cfg.Namespace, cfg.SecretName)
	if err != nil {
		return "", err
	}
	if found && isReusableTLSSecret(existing, now, cfg.renewBefore()) {
		return "kept", nil
	}
	if !found {
		return createOrAdoptTLSSecret(ctx, client, cfg, now)
	}
	return rotateTLSSecret(ctx, client, cfg, now)
}

func createOrAdoptTLSSecret(ctx context.Context, client *Client, cfg TLSConfig, now time.Time) (string, error) {
	if cfg.AdoptSecret != "" {
		action, done, err := tryAdoptTLSSecret(ctx, client, cfg, now)
		if err != nil || done {
			return action, err
		}
	}
	return createFreshTLSSecret(ctx, client, cfg, now)
}

func createFreshTLSSecret(ctx context.Context, client *Client, cfg TLSConfig, now time.Time) (string, error) {
	mat, err := GenerateTLSMaterial(cfg.CACommonName, cfg.LeafCommonName, cfg.DNSNames, cfg.ValidDays, now)
	if err != nil {
		return "", err
	}
	created, err := client.CreateSecret(ctx, buildTLSSecret(cfg, mat))
	if err != nil {
		return "", err
	}
	if !created {
		return "kept", nil
	}
	if err := maybeRestartDeployment(ctx, client, cfg, mat.LeafCertPEM); err != nil {
		return "", err
	}
	return "created", nil
}

func tryAdoptTLSSecret(ctx context.Context, client *Client, cfg TLSConfig, now time.Time) (string, bool, error) {
	legacy, found, err := client.GetSecret(ctx, cfg.Namespace, cfg.AdoptSecret)
	if err != nil || !found || !isReusableTLSSecret(legacy, now, cfg.renewBefore()) {
		return "", false, err
	}
	sec := Secret{
		Metadata: SecretMetadata{
			Name:      cfg.SecretName,
			Namespace: cfg.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": cfg.managedBy(),
			},
			Annotations: map[string]string{
				NotAfterAnnotation: legacy.Metadata.Annotations[NotAfterAnnotation],
			},
		},
		Type: "kubernetes.io/tls",
		Data: map[string]string{
			tlsCACertKey:   legacy.Data[tlsCACertKey],
			tlsLeafCertKey: legacy.Data[tlsLeafCertKey],
			tlsLeafKeyKey:  legacy.Data[tlsLeafKeyKey],
		},
	}
	created, err := client.CreateSecret(ctx, sec)
	if err != nil {
		return "", false, err
	}
	if !created {
		return "kept", true, nil
	}
	return "adopted", true, nil
}

func rotateTLSSecret(ctx context.Context, client *Client, cfg TLSConfig, now time.Time) (string, error) {
	mat, err := GenerateTLSMaterial(cfg.CACommonName, cfg.LeafCommonName, cfg.DNSNames, cfg.ValidDays, now)
	if err != nil {
		return "", err
	}
	payload := map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				NotAfterAnnotation: mat.NotAfter,
			},
		},
		"data": map[string]string{
			tlsCACertKey:   base64.StdEncoding.EncodeToString(mat.CACertPEM),
			tlsLeafCertKey: base64.StdEncoding.EncodeToString(mat.LeafCertPEM),
			tlsLeafKeyKey:  base64.StdEncoding.EncodeToString(mat.LeafKeyPEM),
		},
	}
	if err := client.PatchSecret(ctx, cfg.Namespace, cfg.SecretName, payload); err != nil {
		return "", err
	}
	if err := maybeRestartDeployment(ctx, client, cfg, mat.LeafCertPEM); err != nil {
		return "", err
	}
	return "rotated", nil
}

func maybeRestartDeployment(ctx context.Context, client *Client, cfg TLSConfig, leafCertPEM []byte) error {
	if strings.TrimSpace(cfg.RestartDeployment) == "" {
		return nil
	}
	sum := sha256.Sum256(leafCertPEM)
	_, err := client.PatchDeploymentAnnotations(ctx, cfg.Namespace, cfg.RestartDeployment, map[string]string{
		TLSSHA256Annotation: hex.EncodeToString(sum[:]),
	})
	return err
}

func buildTLSSecret(cfg TLSConfig, mat TLSMaterial) Secret {
	return Secret{
		Metadata: SecretMetadata{
			Name:      cfg.SecretName,
			Namespace: cfg.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": cfg.managedBy(),
			},
			Annotations: map[string]string{
				NotAfterAnnotation: mat.NotAfter,
			},
		},
		Type: "kubernetes.io/tls",
		Data: map[string]string{
			tlsCACertKey:   base64.StdEncoding.EncodeToString(mat.CACertPEM),
			tlsLeafCertKey: base64.StdEncoding.EncodeToString(mat.LeafCertPEM),
			tlsLeafKeyKey:  base64.StdEncoding.EncodeToString(mat.LeafKeyPEM),
		},
	}
}

func isReusableTLSSecret(sec *Secret, now time.Time, renewBefore time.Duration) bool {
	if !hasAllTLSKeys(sec) {
		return false
	}
	rawExpiry := sec.Metadata.Annotations[NotAfterAnnotation]
	expiry, err := time.Parse(time.RFC3339, rawExpiry)
	if err != nil {
		return false
	}
	return expiry.Sub(now) >= renewBefore
}

func hasAllTLSKeys(sec *Secret) bool {
	return hasNonEmptyKey(sec, tlsCACertKey) &&
		hasNonEmptyKey(sec, tlsLeafCertKey) &&
		hasNonEmptyKey(sec, tlsLeafKeyKey)
}

func GenerateTLSMaterial(caCN, leafCN string, dnsNames []string, validDays int, start time.Time) (TLSMaterial, error) {
	startUTC := start.UTC().Truncate(time.Second)
	notAfter := startUTC.Add(time.Duration(validDays) * 24 * time.Hour)
	caKey, caCert, caDER, err := generateCA(caCN, startUTC, notAfter)
	if err != nil {
		return TLSMaterial{}, err
	}
	leafDER, leafKeyDER, err := generateLeaf(leafCN, dnsNames, startUTC, notAfter, caCert, caKey)
	if err != nil {
		return TLSMaterial{}, err
	}
	return TLSMaterial{
		CACertPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		LeafCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		LeafKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}),
		NotAfter:    notAfter.Format(time.RFC3339),
	}, nil
}

func generateCA(cn string, notBefore, notAfter time.Time) (*ecdsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("initsecrets: generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("initsecrets: create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("initsecrets: parse CA cert: %w", err)
	}
	return key, cert, der, nil
}

func generateLeaf(cn string, dnsNames []string, notBefore, notAfter time.Time, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("initsecrets: generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("initsecrets: create leaf cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("initsecrets: marshal leaf key: %w", err)
	}
	return der, keyDER, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("initsecrets: generate serial number: %w", err)
	}
	return n.Add(n, big.NewInt(1)), nil
}
