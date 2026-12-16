package installconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	CurrentSchemaVersion = 1
	ConfigMapName        = "install-config"
	SchemaVersionKey     = "schema_version"
	HandoffReadyKey      = "handoff_ready"
	HandoffReadyValue    = "1"
	InstallJSONKey       = "install.json"
	CRDRevisionKey       = "crd_revision"
	ModuleVersionKey     = "module_version"
)

var (
	ErrMissingInstallConfig = errors.New("install-config ConfigMap not found")
	ErrInvalidInstallConfig = errors.New("invalid install-config")

	k8sNamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	dnsNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	sha256Pattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Config struct {
	SchemaVersion   int                `json:"schemaVersion"`
	Enabled         bool               `json:"enabled"`
	WorkspaceID     string             `json:"workspaceId"`
	AgentID         string             `json:"agentId"`
	Domain          string             `json:"domain"`
	ToolsDomain     string             `json:"toolsDomain"`
	WorkspaceOrigin string             `json:"workspaceOrigin"`
	ControlPlane    ControlPlaneConfig `json:"controlPlane"`
	Namespaces      NamespacesConfig   `json:"namespaces"`
	Storage         StorageConfig      `json:"storage"`
	ObjectStore     ObjectStoreConfig  `json:"objectStore"`
	Auth            AuthConfig         `json:"auth"`
	Catalog         CatalogConfig      `json:"catalog"`
	Spark           SparkConfig        `json:"spark"`
	Issuer          IssuerConfig       `json:"issuer"`
	Gateway         GatewayConfig      `json:"gateway"`
	Tools           ToolsConfig        `json:"tools"`
	QueryLog        QueryLogConfig     `json:"queryLog"`
	Secrets         SecretsConfig      `json:"secrets"`
	ServiceAccounts ServiceAccounts    `json:"serviceAccounts"`
}

type SecretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

type ControlPlaneConfig struct {
	URL         string       `json:"url"`
	TLS         bool         `json:"tls"`
	CASecretRef SecretKeyRef `json:"caSecretRef"`
}

type NamespacesConfig struct {
	Issuer            string `json:"issuer"`
	Storage           string `json:"storage"`
	Compute           string `json:"compute"`
	IngressController string `json:"ingressController"`
}

type StorageConfig struct {
	ClassName                   string `json:"className"`
	PostgresSize                string `json:"postgresSize"`
	PostgresHost                string `json:"postgresHost"`
	QueryHistoryRetentionMonths int    `json:"queryHistoryRetentionMonths"`
}

type ObjectStoreConfig struct {
	Endpoint            string `json:"endpoint"`
	Region              string `json:"region"`
	Warehouse           string `json:"warehouse"`
	CredentialMode      string `json:"credentialMode"`
	STSEndpoint         string `json:"stsEndpoint"`
	RoleARN             string `json:"roleArn"`
	CredentialsSecret   string `json:"credentialsSecret"`
	CredentialsChecksum string `json:"credentialsChecksum"`
}

type AuthConfig struct {
	IssuerURL        string `json:"issuerUrl"`
	JWKSURI          string `json:"jwksUri"`
	TokenURL         string `json:"tokenUrl"`
	Audience         string `json:"audience"`
	RequireAuth      bool   `json:"requireAuth"`
	JWKSCASecretName string `json:"jwksCaSecretName"`
	JWKSCASecretKey  string `json:"jwksCaSecretKey"`
}

type CatalogConfig struct {
	AdminGroup    string `json:"adminGroup"`
	DropWithPurge bool   `json:"dropWithPurge"`
}

type SparkConfig struct {
	Enabled               bool               `json:"enabled"`
	CredentialsSecret     string             `json:"credentialsSecret"`
	RetiredKeySecret      string             `json:"retiredKeySecret"`
	ExecutorPriorityClass string             `json:"executorPriorityClass"`
	ExecutorQuota         SparkExecutorQuota `json:"executorQuota"`
}

type SparkExecutorQuota struct {
	Pods   int    `json:"pods"`
	CPU    string `json:"cpu"`
	Memory string `json:"memory"`
}

type IssuerConfig struct {
	IDPMappingConfigMap string                          `json:"idpMappingConfigMap"`
	IDPMappingHash      string                          `json:"idpMappingHash"`
	ServiceAccounts     map[string]IssuerServiceAccount `json:"serviceAccounts"`
	SigningKey          SigningKeyConfig                `json:"signingKey"`
	IDP                 *IDPConfig                      `json:"idp,omitempty"`
}

type IssuerServiceAccount struct {
	Enabled   bool   `json:"enabled"`
	ExpiresAt string `json:"expiresAt"`
}

type SigningKeyConfig struct {
	ExistingSecret string             `json:"existingSecret"`
	Rotation       SigningKeyRotation `json:"rotation"`
}

type SigningKeyRotation struct {
	Enabled     bool   `json:"enabled"`
	Schedule    string `json:"schedule"`
	MaxKeyAge   string `json:"maxKeyAge"`
	PublishWait string `json:"publishWait"`
	RetireWait  string `json:"retireWait"`
}

type IDPConfig struct {
	Issuer          string       `json:"issuer"`
	ClientID        string       `json:"clientId"`
	ClientSecretRef SecretKeyRef `json:"clientSecretRef"`
	CABundle        string       `json:"caBundle"`
	Preset          string       `json:"preset"`
	HostedDomain    string       `json:"hostedDomain"`
	SubjectClaim    string       `json:"subjectClaim"`
	UsernameClaim   string       `json:"usernameClaim"`
	GroupsClaim     string       `json:"groupsClaim"`
	Scopes          string       `json:"scopes"`
	EgressProxyURL  string       `json:"egressProxyUrl"`
}

type GatewayConfig struct {
	TrustedProxyHops             int              `json:"trustedProxyHops"`
	AllowUnenforcedNetworkPolicy bool             `json:"allowUnenforcedNetworkPolicy"`
	TLS                          GatewayTLSConfig `json:"tls"`
}

type GatewayTLSConfig struct {
	SecretName      string             `json:"secretName"`
	ToolsSecretName string             `json:"toolsSecretName"`
	CertManager     *CertManagerConfig `json:"certManager,omitempty"`
}

type CertManagerConfig struct {
	IssuerKind string `json:"issuerKind"`
	IssuerName string `json:"issuerName"`
}

type ToolsConfig struct {
	GatewayAddress     string `json:"gatewayAddress"`
	GatewayCAConfigMap string `json:"gatewayCAConfigMap"`
}

type QueryLogConfig struct {
	Collector QueryLogCollectorConfig `json:"collector"`
}

type QueryLogCollectorConfig struct {
	ExtraExporters   map[string]any `json:"extraExporters"`
	ExtraEnv         []SecretEnvVar `json:"extraEnv"`
	QueueSize        string         `json:"queueSize"`
	QueueMaxBytes    int64          `json:"queueMaxBytes"`
	StorageClassName string         `json:"storageClassName"`
}

type SecretEnvVar struct {
	Name       string `json:"name"`
	SecretName string `json:"secretName"`
	SecretKey  string `json:"secretKey"`
}

type SecretsConfig struct {
	PostgresAdmin       string                 `json:"postgresAdmin"`
	PolarisDB           string                 `json:"polarisDb"`
	QueryLogWriter      string                 `json:"queryLogWriter"`
	QueryLogReader      string                 `json:"queryLogReader"`
	QueryLogMaintainer  string                 `json:"queryLogMaintainer"`
	AccessRulesVerifier string                 `json:"accessRulesVerifier"`
	ImagePull           ImagePullSecretsConfig `json:"imagePull"`
}

type ImagePullSecretsConfig struct {
	Issuer  []string `json:"issuer"`
	Storage []string `json:"storage"`
	Compute []string `json:"compute"`
}

type ServiceAccounts struct {
	Issuer                    string `json:"issuer"`
	IssuerKeyInit             string `json:"issuerKeyInit"`
	IssuerKeyRotator          string `json:"issuerKeyRotator"`
	IssuerJWKSTLSInit         string `json:"issuerJwksTlsInit"`
	IssuerValkeyInit          string `json:"issuerValkeyInit"`
	IssuerServiceAccountsInit string `json:"issuerServiceAccountsInit"`
	PostgresRoleSecrets       string `json:"postgresRoleSecrets"`
	Agent                     string `json:"agent"`
	Gateway                   string `json:"gateway"`
	GatewayMaskSaltInit       string `json:"gatewayMaskSaltInit"`
	GatewayValkeyInit         string `json:"gatewayValkeyInit"`
	PolarisBootstrap          string `json:"polarisBootstrap"`
	PolarisCredsInit          string `json:"polarisCredsInit"`
	TrinoInternalInit         string `json:"trinoInternalInit"`
	TrinoWarehouse            string `json:"trinoWarehouse"`
	SparkDriver               string `json:"sparkDriver"`
	SparkExecutor             string `json:"sparkExecutor"`
}

type Facts struct {
	Config       Config
	HandoffReady bool
	Hash         string

	CRDRevision   int
	ModuleVersion string
}

func ParseFacts(data map[string]string) (Facts, error) {
	cfg, err := ParseConfigMap(data)
	if err != nil {
		return Facts{}, err
	}
	hash, err := hashFacts(cfg.SchemaVersion, data[InstallJSONKey])
	if err != nil {
		return Facts{}, err
	}
	return Facts{
		Config:        cfg,
		HandoffReady:  data[HandoffReadyKey] == HandoffReadyValue,
		Hash:          hash,
		CRDRevision:   knownRevision(data[CRDRevisionKey]),
		ModuleVersion: strings.TrimSpace(data[ModuleVersionKey]),
	}, nil
}

func knownRevision(raw string) int {
	revision, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	return max(revision, 0)
}

func hashFacts(schemaVersion int, installJSON string) (string, error) {
	dec := json.NewDecoder(strings.NewReader(installJSON))
	dec.UseNumber()
	var install any
	if err := dec.Decode(&install); err != nil {
		return "", fmt.Errorf("%w: decode json: %w", ErrInvalidInstallConfig, err)
	}
	canonical, err := json.Marshal(map[string]any{
		SchemaVersionKey: schemaVersion,
		InstallJSONKey:   install,
	})
	if err != nil {
		return "", fmt.Errorf("%w: encode facts: %w", ErrInvalidInstallConfig, err)
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func ParseConfigMap(data map[string]string) (Config, error) {
	if len(data) == 0 {
		return Config{}, fmt.Errorf("%w: empty ConfigMap data", ErrInvalidInstallConfig)
	}
	schemaVer, err := parseSchemaVersionKey(data[SchemaVersionKey])
	if err != nil {
		return Config{}, err
	}
	raw, ok := data[InstallJSONKey]
	if !ok || strings.TrimSpace(raw) == "" {
		return Config{}, fmt.Errorf("%w: missing %s key", ErrInvalidInstallConfig, InstallJSONKey)
	}
	cfg, err := ParseJSON([]byte(raw))
	if err != nil {
		return Config{}, err
	}
	if cfg.SchemaVersion != schemaVer {
		return Config{}, fmt.Errorf("%w: %s (%d) does not match install.json schemaVersion (%d)", ErrInvalidInstallConfig, SchemaVersionKey, schemaVer, cfg.SchemaVersion)
	}
	return cfg, nil
}

func parseSchemaVersionKey(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, fmt.Errorf("%w: missing %s key", ErrInvalidInstallConfig, SchemaVersionKey)
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v < 1 {
		return 0, fmt.Errorf("%w: invalid %s %q", ErrInvalidInstallConfig, SchemaVersionKey, raw)
	}
	return v, nil
}

func ParseJSON(raw []byte) (Config, error) {
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("%w: decode json: %w", ErrInvalidInstallConfig, err)
	}
	if err := ensureSingleJSONValue(dec); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func ensureSingleJSONValue(dec *json.Decoder) error {
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing content after JSON object", ErrInvalidInstallConfig)
	}
	return nil
}

func (c Config) Validate() error {
	if c.SchemaVersion < 1 {
		return fmt.Errorf("%w: schemaVersion must be >= 1, got %d", ErrInvalidInstallConfig, c.SchemaVersion)
	}
	if err := c.validateCoreFields(); err != nil {
		return err
	}
	if err := c.validateNamespaces(); err != nil {
		return err
	}
	if err := c.validateObjectStore(); err != nil {
		return err
	}
	return c.validateHashesAndRefs()
}

func (c Config) validateCoreFields() error {
	if c.Domain != "" && !dnsNamePattern.MatchString(c.Domain) {
		return fmt.Errorf("%w: invalid domain %q", ErrInvalidInstallConfig, c.Domain)
	}
	if c.ToolsDomain != "" && !dnsNamePattern.MatchString(c.ToolsDomain) {
		return fmt.Errorf("%w: invalid toolsDomain %q", ErrInvalidInstallConfig, c.ToolsDomain)
	}
	return nil
}

func (c Config) validateNamespaces() error {
	for _, pair := range [][2]string{
		{"namespaces.issuer", c.Namespaces.Issuer},
		{"namespaces.storage", c.Namespaces.Storage},
		{"namespaces.compute", c.Namespaces.Compute},
		{"namespaces.ingressController", c.Namespaces.IngressController},
	} {
		if err := validateOptionalK8sName(pair[0], pair[1]); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) validateObjectStore() error {
	mode := c.ObjectStore.CredentialMode
	if mode != "" && mode != "vended" && mode != "catalog_only" {
		return fmt.Errorf("%w: invalid objectStore.credentialMode %q", ErrInvalidInstallConfig, mode)
	}
	if err := validateOptionalSHA256("objectStore.credentialsChecksum", c.ObjectStore.CredentialsChecksum); err != nil {
		return err
	}
	return validateOptionalK8sName("objectStore.credentialsSecret", c.ObjectStore.CredentialsSecret)
}

func (c Config) validateHashesAndRefs() error {
	if err := validateOptionalSHA256("issuer.idpMappingHash", c.Issuer.IDPMappingHash); err != nil {
		return err
	}
	if err := validateOptionalK8sName("issuer.idpMappingConfigMap", c.Issuer.IDPMappingConfigMap); err != nil {
		return err
	}
	if err := validateOptionalK8sName("auth.jwksCaSecretName", c.Auth.JWKSCASecretName); err != nil {
		return err
	}
	return validateOptionalK8sName("controlPlane.caSecretRef.name", c.ControlPlane.CASecretRef.Name)
}

func validateOptionalK8sName(field, value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 253 || !k8sNamePattern.MatchString(value) {
		return fmt.Errorf("%w: invalid %s %q", ErrInvalidInstallConfig, field, value)
	}
	return nil
}

func validateOptionalSHA256(field, value string) error {
	if value == "" {
		return nil
	}
	if !sha256Pattern.MatchString(value) {
		return fmt.Errorf("%w: invalid %s %q", ErrInvalidInstallConfig, field, value)
	}
	return nil
}

func (c Config) ToMap() (map[string]any, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("marshal install config: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("unmarshal install config map: %w", err)
	}
	return out, nil
}

func (c Config) ToRenderValues() (map[string]any, error) {
	m, err := c.ToMap()
	if err != nil {
		return nil, err
	}
	mCopy, err := c.ToMap()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"install": m,
		"global": map[string]any{
			"install": mCopy,
		},
	}, nil
}
