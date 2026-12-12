package issuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

const (
	//nolint:gosec // G101: Kubernetes Secret name, not a credential
	DefaultJWKSTLSSecretName = "issuer-jwks-tls-cert"
	//nolint:gosec // G101: Kubernetes Secret name, not a credential
	LegacyJWKSTLSSecretName = "issuer-jwks-tls"
	//nolint:gosec // G101: Kubernetes Secret name, not a credential
	DefaultJWKSCASecretName = "issuer-jwks-ca-cert"
	DefaultJWKSServiceName  = "issuer-jwks"
	DefaultJWKSCACommonName = "issuer-jwks-ca"
	//nolint:gosec // G101: Kubernetes Secret name, not a credential
	DefaultValkeyPasswordSecretName = "issuer-valkey-password"
	//nolint:gosec // G101: Kubernetes Secret name, not a credential
	LegacyValkeyPasswordSecretName = "issuer-valkey"
	//nolint:gosec // G101: Kubernetes Secret name, not a credential
	DefaultValkeyTLSSecretName = "issuer-valkey-tls-cert"
	//nolint:gosec // G101: Kubernetes Secret name, not a credential
	LegacyValkeyTLSSecretName = "issuer-valkey-tls"
	DefaultValkeyServiceName  = "issuer-valkey"
	DefaultValkeyCACommonName = "issuer-valkey-ca"

	//nolint:gosec // G101: Kubernetes Secret type, not a credential
	tlsSecretType          = "kubernetes.io/tls"
	tlsNotAfterAnnotation  = "allodium.co/not-after"
	tlsCertLifetime        = 3650 * 24 * time.Hour
	tlsCertClockSkew       = 5 * time.Minute
	valkeyPasswordLength   = 48
	valkeyPasswordAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	serialBitSize          = 128
)

type InitSecretStore interface {
	GetSecret(ctx context.Context, namespace, name string) (SecretRecord, error)
	CreateSecret(ctx context.Context, rec SecretRecord) (SecretRecord, error)
	PatchSecretData(ctx context.Context, namespace, name string, data map[string][]byte) error
}

type TLSSecretInitConfig struct {
	Namespace        string
	SecretName       string
	AdoptSecret      string
	ServiceName      string
	CACommonName     string
	Labels           map[string]string
	MirrorNamespaces []string
	CASecretName     string
	Now              func() time.Time
}

type TLSSecretInitResult struct {
	Action       string
	Mirrored     int
	MirrorKept   int
	MirrorSynced int
}

type ValkeySecretsInitConfig struct {
	Namespace           string
	PasswordSecretName  string
	AdoptPasswordSecret string
	TLSSecretName       string
	AdoptTLSSecret      string
	ServiceName         string
	CACommonName        string
	Now                 func() time.Time
}

type ValkeySecretsInitResult struct {
	PasswordAction string
	TLSAction      string
}

type tlsMaterial struct {
	CACrt    []byte
	TLSCrt   []byte
	TLSKey   []byte
	NotAfter string
}

type caMirrorAction int

const (
	caMirrorCreated caMirrorAction = iota + 1
	caMirrorKept
	caMirrorSynced
)

func EnsureTLSSecret(ctx context.Context, store InitSecretStore, cfg TLSSecretInitConfig) (TLSSecretInitResult, error) {
	if err := cfg.validate(); err != nil {
		return TLSSecretInitResult{}, err
	}
	caCrt, action, err := ensureSourceTLSSecret(ctx, store, cfg)
	if err != nil {
		return TLSSecretInitResult{}, err
	}
	res := TLSSecretInitResult{Action: action}
	for _, ns := range cfg.MirrorNamespaces {
		mirrorAct, err := ensureCAMirrorSecret(ctx, store, ns, cfg.CASecretName, caCrt)
		if err != nil {
			return res, err
		}
		recordCAMirrorOutcome(&res, mirrorAct)
	}
	return res, nil
}

func (c TLSSecretInitConfig) validate() error {
	if strings.TrimSpace(c.Namespace) == "" {
		return errors.New("issuer: init-tls: namespace is required")
	}
	if strings.TrimSpace(c.SecretName) == "" {
		return errors.New("issuer: init-tls: secret name is required")
	}
	if strings.TrimSpace(c.ServiceName) == "" {
		return errors.New("issuer: init-tls: service name is required")
	}
	if strings.TrimSpace(c.CACommonName) == "" {
		return errors.New("issuer: init-tls: CA common name is required")
	}
	return c.validateMirrors()
}

func (c TLSSecretInitConfig) validateMirrors() error {
	if len(c.MirrorNamespaces) == 0 {
		return nil
	}
	if strings.TrimSpace(c.CASecretName) == "" {
		return errors.New("issuer: init-tls: ca-secret is required when mirror-namespaces is set")
	}
	seen := make(map[string]struct{}, len(c.MirrorNamespaces))
	for _, ns := range c.MirrorNamespaces {
		if err := validateMirrorNamespace(c.Namespace, ns, seen); err != nil {
			return err
		}
	}
	return nil
}

func validateMirrorNamespace(sourceNS, mirrorNS string, seen map[string]struct{}) error {
	if strings.TrimSpace(mirrorNS) == "" {
		return errors.New("issuer: init-tls: mirror-namespaces contains an empty namespace")
	}
	if mirrorNS == sourceNS {
		return fmt.Errorf("issuer: init-tls: mirror namespace %q must differ from namespace", mirrorNS)
	}
	if _, dup := seen[mirrorNS]; dup {
		return fmt.Errorf("issuer: init-tls: duplicate mirror namespace %q", mirrorNS)
	}
	seen[mirrorNS] = struct{}{}
	return nil
}

func ensureSourceTLSSecret(ctx context.Context, store InitSecretStore, cfg TLSSecretInitConfig) ([]byte, string, error) {
	existing, err := store.GetSecret(ctx, cfg.Namespace, cfg.SecretName)
	if err == nil {
		if err := validateTLSSecretData(existing, cfg.Namespace, cfg.SecretName); err != nil {
			return nil, "", err
		}
		return existing.Data["ca.crt"], "kept", nil
	}
	if !errors.Is(err, ErrSecretNotFound) {
		return nil, "", err
	}
	return createOrAdoptTLSSecret(ctx, store, cfg)
}

func createOrAdoptTLSSecret(ctx context.Context, store InitSecretStore, cfg TLSSecretInitConfig) ([]byte, string, error) {
	mat, action, err := prepareTLSMaterial(ctx, store, cfg)
	if err != nil {
		return nil, "", err
	}
	rec := buildTLSSecretRecord(cfg, mat)
	if _, err := store.CreateSecret(ctx, rec); err == nil {
		return mat.CACrt, action, nil
	} else if !errors.Is(err, ErrSecretConflict) {
		return nil, "", err
	}
	return loadConflictedTLSSecret(ctx, store, cfg.Namespace, cfg.SecretName)
}

func prepareTLSMaterial(ctx context.Context, store InitSecretStore, cfg TLSSecretInitConfig) (tlsMaterial, string, error) {
	if adopted, ok, err := tryAdoptTLSSecret(ctx, store, cfg); err != nil {
		return tlsMaterial{}, "", err
	} else if ok {
		return adopted, "adopted", nil
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	mat, err := generatePrivateCAAndLeaf(cfg.CACommonName, cfg.ServiceName, serviceDNSNames(cfg.ServiceName, cfg.Namespace), nowFn().UTC())
	if err != nil {
		return tlsMaterial{}, "", err
	}
	return mat, "created", nil
}

func tryAdoptTLSSecret(ctx context.Context, store InitSecretStore, cfg TLSSecretInitConfig) (tlsMaterial, bool, error) {
	if strings.TrimSpace(cfg.AdoptSecret) == "" || cfg.AdoptSecret == cfg.SecretName {
		return tlsMaterial{}, false, nil
	}
	legacy, err := store.GetSecret(ctx, cfg.Namespace, cfg.AdoptSecret)
	if errors.Is(err, ErrSecretNotFound) {
		return tlsMaterial{}, false, nil
	}
	if err != nil {
		return tlsMaterial{}, false, err
	}
	if !hasRequiredTLSKeys(legacy.Data) {
		return tlsMaterial{}, false, nil
	}
	return tlsMaterial{
		CACrt:    slices.Clone(legacy.Data["ca.crt"]),
		TLSCrt:   slices.Clone(legacy.Data["tls.crt"]),
		TLSKey:   slices.Clone(legacy.Data["tls.key"]),
		NotAfter: resolveNotAfter(legacy.Annotations, legacy.Data["tls.crt"]),
	}, true, nil
}

func loadConflictedTLSSecret(ctx context.Context, store InitSecretStore, namespace, name string) ([]byte, string, error) {
	existing, err := store.GetSecret(ctx, namespace, name)
	if err != nil {
		return nil, "", fmt.Errorf("issuer: reload secret %s/%s after conflict: %w", namespace, name, err)
	}
	if err := validateTLSSecretData(existing, namespace, name); err != nil {
		return nil, "", err
	}
	return existing.Data["ca.crt"], "kept", nil
}

func buildTLSSecretRecord(cfg TLSSecretInitConfig, mat tlsMaterial) SecretRecord {
	labels := map[string]string{"app.kubernetes.io/managed-by": managedByIssuerLabel}
	for k, v := range cfg.Labels {
		labels[k] = v
	}
	var annotations map[string]string
	if mat.NotAfter != "" {
		annotations = map[string]string{tlsNotAfterAnnotation: mat.NotAfter}
	}
	return SecretRecord{
		Name:        cfg.SecretName,
		Namespace:   cfg.Namespace,
		Type:        tlsSecretType,
		Labels:      labels,
		Annotations: annotations,
		Data: map[string][]byte{
			"ca.crt":  mat.CACrt,
			"tls.crt": mat.TLSCrt,
			"tls.key": mat.TLSKey,
		},
	}
}

func hasRequiredTLSKeys(data map[string][]byte) bool {
	return len(data["ca.crt"]) > 0 && len(data["tls.crt"]) > 0 && len(data["tls.key"]) > 0
}

func validateTLSSecretData(rec SecretRecord, namespace, name string) error {
	if !hasRequiredTLSKeys(rec.Data) {
		return fmt.Errorf("issuer: secret %s/%s is missing required TLS keys (ca.crt, tls.crt, tls.key)", namespace, name)
	}
	return nil
}

func resolveNotAfter(annotations map[string]string, certPEM []byte) string {
	if v := strings.TrimSpace(annotations[tlsNotAfterAnnotation]); v != "" {
		return v
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return cert.NotAfter.UTC().Format(time.RFC3339)
}

func ensureCAMirrorSecret(ctx context.Context, store InitSecretStore, namespace, name string, wantCACrt []byte) (caMirrorAction, error) {
	existing, err := store.GetSecret(ctx, namespace, name)
	if errors.Is(err, ErrSecretNotFound) {
		return createOrSyncCAMirror(ctx, store, namespace, name, wantCACrt)
	}
	if err != nil {
		return 0, err
	}
	if bytes.Equal(existing.Data["ca.crt"], wantCACrt) {
		return caMirrorKept, nil
	}
	if err := store.PatchSecretData(ctx, namespace, name, map[string][]byte{"ca.crt": wantCACrt}); err != nil {
		return 0, err
	}
	return caMirrorSynced, nil
}

func createOrSyncCAMirror(ctx context.Context, store InitSecretStore, namespace, name string, wantCACrt []byte) (caMirrorAction, error) {
	rec := SecretRecord{
		Name:      name,
		Namespace: namespace,
		Type:      "Opaque",
		Labels: map[string]string{
			"app.kubernetes.io/name":       "allodium-issuer",
			"app.kubernetes.io/component":  "jwks-ca",
			"app.kubernetes.io/managed-by": managedByIssuerLabel,
		},
		Data: map[string][]byte{"ca.crt": wantCACrt},
	}
	if _, err := store.CreateSecret(ctx, rec); err == nil {
		return caMirrorCreated, nil
	} else if !errors.Is(err, ErrSecretConflict) {
		return 0, err
	}
	return syncConflictedCAMirror(ctx, store, namespace, name, wantCACrt)
}

func syncConflictedCAMirror(ctx context.Context, store InitSecretStore, namespace, name string, wantCACrt []byte) (caMirrorAction, error) {
	existing, err := store.GetSecret(ctx, namespace, name)
	if err != nil {
		return 0, err
	}
	if bytes.Equal(existing.Data["ca.crt"], wantCACrt) {
		return caMirrorKept, nil
	}
	if err := store.PatchSecretData(ctx, namespace, name, map[string][]byte{"ca.crt": wantCACrt}); err != nil {
		return 0, err
	}
	return caMirrorSynced, nil
}

func recordCAMirrorOutcome(res *TLSSecretInitResult, act caMirrorAction) {
	switch act {
	case caMirrorCreated:
		res.Mirrored++
	case caMirrorKept:
		res.MirrorKept++
	case caMirrorSynced:
		res.MirrorSynced++
	}
}

func EnsureValkeySecrets(ctx context.Context, store InitSecretStore, cfg ValkeySecretsInitConfig) (ValkeySecretsInitResult, error) {
	if strings.TrimSpace(cfg.Namespace) == "" {
		return ValkeySecretsInitResult{}, errors.New("issuer: init-valkey-secrets: namespace is required")
	}
	res := ValkeySecretsInitResult{PasswordAction: "skipped"}
	if strings.TrimSpace(cfg.PasswordSecretName) != "" {
		pwAct, err := ensurePasswordSecret(ctx, store, cfg.Namespace, cfg.PasswordSecretName, cfg.AdoptPasswordSecret)
		if err != nil {
			return res, err
		}
		res.PasswordAction = pwAct
	}
	tlsRes, err := EnsureTLSSecret(ctx, store, TLSSecretInitConfig{
		Namespace:    cfg.Namespace,
		SecretName:   cfg.TLSSecretName,
		AdoptSecret:  cfg.AdoptTLSSecret,
		ServiceName:  cfg.ServiceName,
		CACommonName: cfg.CACommonName,
		Labels: map[string]string{
			"app.kubernetes.io/name":      "allodium-issuer",
			"app.kubernetes.io/component": "valkey",
		},
		Now: cfg.Now,
	})
	if err != nil {
		return res, err
	}
	res.TLSAction = tlsRes.Action
	return res, nil
}

func ensurePasswordSecret(ctx context.Context, store InitSecretStore, namespace, name, adoptName string) (string, error) {
	existing, err := store.GetSecret(ctx, namespace, name)
	if err == nil {
		if len(existing.Data["password"]) == 0 {
			return "", fmt.Errorf("issuer: secret %s/%s is missing password key", namespace, name)
		}
		return "kept", nil
	}
	if !errors.Is(err, ErrSecretNotFound) {
		return "", err
	}
	return createOrAdoptPasswordSecret(ctx, store, namespace, name, adoptName)
}

func createOrAdoptPasswordSecret(ctx context.Context, store InitSecretStore, namespace, name, adoptName string) (string, error) {
	pw, action, err := prepareValkeyPassword(ctx, store, namespace, name, adoptName)
	if err != nil {
		return "", err
	}
	rec := SecretRecord{
		Name:      name,
		Namespace: namespace,
		Type:      "Opaque",
		Labels: map[string]string{
			"app.kubernetes.io/name":       "allodium-issuer",
			"app.kubernetes.io/component":  "valkey",
			"app.kubernetes.io/managed-by": managedByIssuerLabel,
		},
		Data: map[string][]byte{"password": pw},
	}
	if _, err := store.CreateSecret(ctx, rec); err == nil {
		return action, nil
	} else if !errors.Is(err, ErrSecretConflict) {
		return "", err
	}
	return verifyConflictedPasswordSecret(ctx, store, namespace, name)
}

func prepareValkeyPassword(ctx context.Context, store InitSecretStore, namespace, name, adoptName string) ([]byte, string, error) {
	if adopted, ok, err := tryAdoptPasswordSecret(ctx, store, namespace, name, adoptName); err != nil {
		return nil, "", err
	} else if ok {
		return adopted, "adopted", nil
	}
	pw, err := generateRandomPassword(valkeyPasswordLength)
	if err != nil {
		return nil, "", err
	}
	return pw, "created", nil
}

func tryAdoptPasswordSecret(ctx context.Context, store InitSecretStore, namespace, name, adoptName string) ([]byte, bool, error) {
	if strings.TrimSpace(adoptName) == "" || adoptName == name {
		return nil, false, nil
	}
	legacy, err := store.GetSecret(ctx, namespace, adoptName)
	if errors.Is(err, ErrSecretNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(legacy.Data["password"]) == 0 {
		return nil, false, nil
	}
	return slices.Clone(legacy.Data["password"]), true, nil
}

func verifyConflictedPasswordSecret(ctx context.Context, store InitSecretStore, namespace, name string) (string, error) {
	existing, err := store.GetSecret(ctx, namespace, name)
	if err != nil {
		return "", fmt.Errorf("issuer: reload secret %s/%s after conflict: %w", namespace, name, err)
	}
	if len(existing.Data["password"]) == 0 {
		return "", fmt.Errorf("issuer: secret %s/%s is missing password key", namespace, name)
	}
	return "kept", nil
}

func generateRandomPassword(length int) ([]byte, error) {
	maxIdx := big.NewInt(int64(len(valkeyPasswordAlphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return nil, fmt.Errorf("issuer: generate password: %w", err)
		}
		out[i] = valkeyPasswordAlphabet[n.Int64()]
	}
	return out, nil
}

func serviceDNSNames(serviceName, namespace string) []string {
	return []string{
		serviceName,
		serviceName + "." + namespace,
		serviceName + "." + namespace + ".svc",
		serviceName + "." + namespace + ".svc.cluster.local",
	}
}

func generatePrivateCAAndLeaf(caCommonName, leafCommonName string, dnsNames []string, now time.Time) (tlsMaterial, error) {
	caKey, caCert, caDER, err := generateSelfSignedCA(caCommonName, now)
	if err != nil {
		return tlsMaterial{}, err
	}
	leafKey, leafDER, notAfter, err := generateSignedLeaf(leafCommonName, dnsNames, caCert, caKey, now)
	if err != nil {
		return tlsMaterial{}, err
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return tlsMaterial{}, fmt.Errorf("issuer: marshal leaf private key: %w", err)
	}
	return tlsMaterial{
		CACrt:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		TLSCrt:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		TLSKey:   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER}),
		NotAfter: notAfter.UTC().Format(time.RFC3339),
	}, nil
}

func generateSelfSignedCA(commonName string, now time.Time) (*ecdsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issuer: generate CA key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-tlsCertClockSkew),
		NotAfter:              now.Add(tlsCertLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          ecdsaSubjectKeyID(&key.PublicKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issuer: create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issuer: parse CA cert: %w", err)
	}
	return key, cert, der, nil
}

func generateSignedLeaf(commonName string, dnsNames []string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, now time.Time) (*ecdsa.PrivateKey, []byte, time.Time, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("issuer: generate leaf key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	notAfter := now.Add(tlsCertLifetime)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              dnsNames,
		NotBefore:             now.Add(-tlsCertClockSkew),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ecdsaSubjectKeyID(&key.PublicKey),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("issuer: create leaf cert: %w", err)
	}
	return key, der, notAfter, nil
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), serialBitSize)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("issuer: generate cert serial: %w", err)
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func ecdsaSubjectKeyID(pub *ecdsa.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(der)
	return sum[:20]
}
