package executor

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// whOPAPolicy is the one Allodium policy every warehouse coordinator's OPA
// sidecar runs. It is compiled into the agent, so a coordinator enforces the
// policy of the agent that rendered it, and it reaches the pod through the
// warehouse ConfigMap: a changed policy changes warehouseConfigHash and so
// restarts running warehouses onto it.
//
//go:embed opa/allodium.rego
var whOPAPolicy string

// whOPAAuthzPolicy is the sidecar's own authorization policy, which lets its
// API answer only Trino's decision queries and the kubelet's probes. It ships
// and reaches the pod the same way as whOPAPolicy.
//
//go:embed opa/system_authz.rego
var whOPAAuthzPolicy string

// defaultTrinoOPAImage is the OPA image run as the coordinator's access-control
// sidecar when Config.TrinoOPAImage is empty. Overridable via config so
// deployments can mirror it into a private registry.
//
// Pinned by digest (rather than a tag, which can be repointed) to keep
// warehouse provisioning reproducible. Digest of the multi-arch index of
// openpolicyagent/opa:1.22.4-static; update the tag comment and digest
// together when re-pinning, and move the OPA version the CI rego job tests
// the policy with along with them.
const defaultTrinoOPAImage = "openpolicyagent/opa@sha256:12cecac5a174368f7d3f09d3a19d040ebe0c91d576e520335ae7a985a26e39d3"

const (
	// whOPAContainerName names the sidecar in the coordinator pod.
	whOPAContainerName = "opa"
	// whOPAAddr is where the sidecar serves its API: loopback, so only the
	// containers of the coordinator's own pod can query it, and it is no
	// container port and in no Service.
	whOPAAddr = "127.0.0.1:8181"
	// whOPADiagPort is the diagnostic listener, for the kubelet's probes of
	// /health; the authorization policy refuses everything else on it.
	whOPADiagPort = 8282
	// whOPADiagPortName names whOPADiagPort for the probes.
	whOPADiagPortName = "opa-diag"
	// whOPAPolicyKey, whOPAAuthzKey and whOPADataKey are the ConfigMap keys
	// of the access policy, the sidecar's authorization policy and the
	// identity data; the *File constants are where the sidecar mounts them.
	whOPAPolicyKey  = "opa-policy.rego"
	whOPAAuthzKey   = "opa-authz.rego"
	whOPADataKey    = "opa-data.json"
	whOPAPolicyFile = "/etc/opa/policy/allodium.rego"
	whOPAAuthzFile  = "/etc/opa/policy/system_authz.rego"
	whOPADataFile   = "/etc/opa/policy/data.json"
	// whOPAConfigKey is the ConfigMap key of the sidecar's config file, which
	// has it poll the rule bundle, and whOPAConfigFile is where it mounts it.
	// Neither exists without a rule bundle configured.
	whOPAConfigKey  = "opa-config.yaml"
	whOPAConfigFile = "/etc/opa/policy/config.yaml"
	// whRuleBundleVolume is the projected volume of the ServiceAccount token
	// the sidecar presents to the rule bundle endpoint, mounted at
	// whRuleBundleDir in the opa container only, so trino and the init
	// containers never see it.
	whRuleBundleVolume    = "rule-bundle-token"
	whRuleBundleDir       = "/var/run/allodium/rule-bundle"
	whRuleBundleTokenFile = whRuleBundleDir + "/token"
	// whRuleBundleAudience is the token's audience, the one the verifier's
	// TokenReview requires. The API server accepts no token issued for
	// another audience, so this one is worth nothing against the Kubernetes
	// API.
	whRuleBundleAudience = "allodium-rule-bundle"
	// whRuleBundleTokenSeconds is the token's lifetime, the shortest the API
	// server issues. The kubelet replaces the file before it expires and OPA
	// re-reads it on every request, so rotation needs no restart.
	whRuleBundleTokenSeconds = 600
	// whRuleBundleTokenMode is the token file's mode. The pod sets no
	// runAsUser or fsGroup, so the kubelet writes the file owned by root and
	// the non-root OPA container can read it only through the "other" bits.
	// World-readable exposes nothing more: only the opa container mounts the
	// volume, and that container runs OPA alone. Nothing writes the token
	// but the kubelet, so no write bit is set.
	whRuleBundleTokenMode = 0o444
)

// whOPAConfigFormat is the sidecar's config file once a rule bundle is
// configured, with the endpoint's URL as its one parameter. OPA long-polls
// the rules bundle: each request waits at the verifier for up to 30 seconds
// and is answered as soon as the rules change, so a changed rule reaches the
// sidecar without waiting for a poll. After a failed request, or when the
// verifier does not answer in long-polling mode, OPA tries again within 1 to
// 5 seconds. Every request presents the projected ServiceAccount token,
// which OPA reads from the file each time, so the kubelet's refreshed token
// takes effect without a restart. Bundles are never persisted: the root
// filesystem is read-only, and a restarted sidecar is not Ready, and the
// policy refuses every query, until it has fetched the rules again. No
// decision_logs, status or discovery section is set, so OPA sends nothing
// anywhere.
const whOPAConfigFormat = `services:
  verifier:
    url: %s
    credentials:
      bearer:
        token_path: ` + whRuleBundleTokenFile + `
bundles:
  rules:
    service: verifier
    resource: /v1/rule-bundle
    polling:
      min_delay_seconds: 1
      max_delay_seconds: 5
      long_polling_timeout_seconds: 30
`

// whOPADecisionBase is the sidecar's data API path for the policy's package,
// allodium.trino; each rule Trino asks about is a document beneath it.
const whOPADecisionBase = "http://" + whOPAAddr + "/v1/data/allodium/trino/"

// whAccessControlProperties points the coordinator's system access control at
// Trino's OPA plugin, which asks the sidecar for every access decision.
//
// The policy allows what Trino's built-in "default" access control does:
// every operation except running as another user and shutting a node down.
// Impersonation is what matters here. A user who authenticated with their own
// token must not run a query as someone else, by the X-Trino-User header or
// by SET SESSION AUTHORIZATION; the gateway strips the header but cannot see
// SQL, so Trino has to refuse both. Naming yourself is not impersonation and
// still works. Everything else stays allowed because what a user may read or
// write is decided by Polaris, through the catalog, and Trino must not become
// a second policy store. The policy is fixed and compiled into the agent; no
// one edits it per warehouse.
//
// What a user sees of a table they may read is narrowed by the customer's
// access rules, row filters and column masks: the sidecar pulls them from
// the gateway's verifier as a bundle, where Config.TrinoRuleBundle names,
// and Trino asks for them through the row-filter and column-mask URIs. The
// sidecar proves it runs in a coordinator pod with a projected token of the
// coordinator's ServiceAccount, mounted into the opa container only; no
// Secret reaches it. The rules are data for the fixed policy, never policy,
// and they travel only from the verifier to the sidecar, inside the data
// plane; the agent renders where to fetch them and never reads them. The
// policy requires the rules, so without the setting, with no bundle to
// load, it refuses every query.
//
// The sidecar listens on the pod's loopback, so nothing outside the
// coordinator pod can query it or read a decision. Trino forwards the extra
// credential "token", the user's verified access token the gateway sets, so
// the policy can verify it and read the user's groups from it. Because every
// request carries that token, request and response logging stays off, and is
// rendered explicitly so the guarantee shows in the config.
//
// Permission-management operations (GRANT, REVOKE, DENY and the role
// statements) are allowed in bulk, without asking the policy: the Iceberg
// connector refuses them itself, with its own message, which is what users
// get under Trino's "default" access control too. With the flag false the
// plugin would answer them with an access denial instead.
//
// It fails closed: the plugin refuses any operation it cannot get a decision
// for, so with the sidecar down queries fail rather than run unchecked, and
// the coordinator pod is not Ready without the sidecar. A sidecar that has
// not loaded the rules denies every check, so no query runs without the
// filters and masks it is owed, and with a rule bundle configured the pod is
// not Ready until the rules are loaded.
//
// Coordinator only: access control is checked where queries are analysed, and
// workers analyse none.
const whAccessControlProperties = "access-control.name=opa\n" +
	"opa.policy.uri=" + whOPADecisionBase + "allow\n" +
	"opa.policy.batched-uri=" + whOPADecisionBase + "batch\n" +
	"opa.policy.row-filters-uri=" + whOPADecisionBase + "rowFilters\n" +
	"opa.policy.batch-column-masking-uri=" + whOPADecisionBase + "batchColumnMasks\n" +
	"opa.identity.extra-credentials-keys=token\n" +
	"opa.log-requests=false\n" +
	"opa.log-responses=false\n" +
	"opa.allow-permission-management-operations=true\n"

// trinoOPAImage returns the configured OPA sidecar image or the default.
func (e *Executor) trinoOPAImage() string {
	if img := strings.TrimSpace(e.cfg.TrinoOPAImage); img != "" {
		return img
	}
	return defaultTrinoOPAImage
}

// whOPAIdentity is what the policy needs to verify the user's token itself:
// the issuer and audience Trino requires, and the signing keys, either the
// static public keys by kid or the live key endpoint with the trust file for
// fetching it. Absent fields are omitted.
type whOPAIdentity struct {
	Issuer   string            `json:"issuer,omitempty"`
	Audience string            `json:"audience,omitempty"`
	Keys     map[string]string `json:"keys,omitempty"`
	JWKSURI  string            `json:"jwksUri,omitempty"`
	CAFile   string            `json:"caFile,omitempty"`
}

// whOPAData renders the sidecar's data document: {"identity": …} with auth on,
// {} with it off. It never carries the rules, which come from the bundle
// alone. The static keys are the vetted PKIX PEMs Trino mounts, keyed by
// kid, never the raw JWKS from config. json.Marshal sorts the key map and
// keeps the struct's field order, so the document is byte-stable and does
// not churn warehouseConfigHash.
func whOPAData(auth warehouseAuth) string {
	var doc struct {
		Identity *whOPAIdentity `json:"identity,omitempty"`
	}
	if auth.enabled {
		doc.Identity = &whOPAIdentity{
			Issuer:   auth.issuer,
			Audience: auth.audience,
			Keys:     whOPAKeys(auth),
			JWKSURI:  auth.jwksURI,
			CAFile:   auth.trino.JWKSTrustStorePath,
		}
	}
	// Strings and a string map always encode.
	b, _ := json.Marshal(doc)
	return string(b)
}

// whOPAKeys maps each static signing key's kid to its PEM, nil in URI mode.
func whOPAKeys(auth warehouseAuth) map[string]string {
	if len(auth.trino.KeyFiles) == 0 {
		return nil
	}
	keys := make(map[string]string, len(auth.trino.KeyFiles))
	for _, f := range auth.trino.KeyFiles {
		keys[strings.TrimSuffix(f.Name, ".pem")] = f.PEM
	}
	return keys
}

// whCoordOPAData is the coordinator's ConfigMap entries for the sidecar: both
// embedded policies verbatim, the data document, and the config file when a
// rule bundle is configured. The config names the token's path, never the
// token, so nothing secret enters the ConfigMap.
func (e *Executor) whCoordOPAData(auth warehouseAuth) map[string]string {
	bundle := e.cfg.TrinoRuleBundle
	data := map[string]string{
		whOPAPolicyKey: whOPAPolicy,
		whOPAAuthzKey:  whOPAAuthzPolicy,
		whOPADataKey:   whOPAData(auth),
	}
	if bundle.configured() {
		data[whOPAConfigKey] = whOPAConfig(bundle.URL)
	}
	return data
}

// whOPAConfig renders whOPAConfigFormat for the bundle endpoint at bundleURL.
// The URL is written as a JSON string, which is a YAML double-quoted scalar,
// so no character in it can end the value or start another key. Everything
// else is fixed text, so the file is byte-stable for warehouseConfigHash.
func whOPAConfig(bundleURL string) string {
	// A string always encodes.
	quoted, _ := json.Marshal(bundleURL)
	return fmt.Sprintf(whOPAConfigFormat, quoted)
}

// whOPAMounts is the sidecar's mounts of its policies and data from the
// warehouse ConfigMap and, with a rule bundle configured, of its config file
// and the projected token's volume.
func (e *Executor) whOPAMounts() []map[string]any {
	mounts := []map[string]any{
		{"name": "config", "mountPath": whOPAPolicyFile, "subPath": whOPAPolicyKey},
		{"name": "config", "mountPath": whOPAAuthzFile, "subPath": whOPAAuthzKey},
		{"name": "config", "mountPath": whOPADataFile, "subPath": whOPADataKey},
	}
	if e.cfg.TrinoRuleBundle.configured() {
		mounts = append(mounts,
			map[string]any{"name": "config", "mountPath": whOPAConfigFile, "subPath": whOPAConfigKey},
			map[string]any{"name": whRuleBundleVolume, "mountPath": whRuleBundleDir, "readOnly": true},
		)
	}
	return mounts
}

// whRuleBundleVolumes is the coordinator pod's volume of the rule bundle
// token, none when no rule bundle is configured: a token the kubelet issues
// for the pod's ServiceAccount, bound to the pod and valid only for the
// verifier's audience, as the file token. The agent names the audience and
// never sees the token.
func (e *Executor) whRuleBundleVolumes() []map[string]any {
	if !e.cfg.TrinoRuleBundle.configured() {
		return nil
	}
	return []map[string]any{{
		"name": whRuleBundleVolume,
		"projected": map[string]any{
			"defaultMode": whRuleBundleTokenMode,
			"sources": []map[string]any{{
				"serviceAccountToken": map[string]any{
					"audience":          whRuleBundleAudience,
					"expirationSeconds": whRuleBundleTokenSeconds,
					"path":              "token",
				},
			}},
		},
	}}
}

// whCoordServiceAccount is the ServiceAccount the coordinator pod runs as so
// the kubelet can issue the sidecar's token for it, and empty, the
// namespace's default, when no rule bundle is configured. The chart creates
// it without any RBAC binding.
func (e *Executor) whCoordServiceAccount() string {
	if !e.cfg.TrinoRuleBundle.configured() {
		return ""
	}
	return e.cfg.TrinoRuleBundle.ServiceAccount
}

// whOPAArgs is the sidecar's command line. The config file, when there is
// one, comes before the files OPA loads.
func (e *Executor) whOPAArgs() []string {
	args := []string{
		"run", "--server",
		"--addr=" + whOPAAddr,
		"--diagnostic-addr=0.0.0.0:" + strconv.Itoa(whOPADiagPort),
		"--log-level=error",
		"--disable-telemetry",
		"--authorization=basic",
	}
	if e.cfg.TrinoRuleBundle.configured() {
		args = append(args, "--config-file="+whOPAConfigFile)
	}
	return append(args, whOPAPolicyFile, whOPAAuthzFile, whOPADataFile)
}

// whOPAReadyPath is the readiness probe's path: /health, and with a rule
// bundle configured /health?bundles, which OPA answers healthy only once
// every bundle is activated, so a coordinator whose sidecar has not loaded
// the rules stays out of its Service.
func (e *Executor) whOPAReadyPath() string {
	if e.cfg.TrinoRuleBundle.configured() {
		return "/health?bundles"
	}
	return "/health"
}

// whOPAContainer is the coordinator's OPA sidecar.
//
// The API listens on loopback only, which keeps other pods out; the
// diagnostic listener is the one container port, for the kubelet's probes.
// Loopback does not keep out the other containers of the coordinator pod, so
// the sidecar runs with --authorization=basic and its own policy
// (system_authz.rego): on either listener it answers only Trino's decision
// queries and the probes' GET /health, so nothing else in the pod can replace
// the policy, change its data, or read anything beyond a decision. The
// readiness probe keeps the coordinator pod out of its Service while OPA is
// not serving, or has not loaded a configured rule bundle; liveness checks
// only that OPA serves, so an unreachable verifier never restarts it.
// --log-level=error and no decision-log config mean OPA never logs a request
// body, each of which carries the user's token. Telemetry is off; the pod's
// egress is default-deny, and the verifier, in the same namespace, is the one
// place a configured rule bundle has it connect to. It gets no env, and no
// Secret reaches it. With a rule bundle configured it alone mounts the
// projected token of the coordinator's ServiceAccount, valid only for the
// verifier's audience, which the verifier checks to know a request comes
// from a coordinator pod; no other container of the pod mounts it, and no
// Kubernetes API token is mounted at all. It holds the tenant's rules in
// memory, which is what its memory request is sized for.
func (e *Executor) whOPAContainer(mounts []map[string]any) map[string]any {
	health := map[string]any{"path": "/health", "port": whOPADiagPortName}
	ready := map[string]any{"path": e.whOPAReadyPath(), "port": whOPADiagPortName}
	return map[string]any{
		"name": whOPAContainerName, "image": e.trinoOPAImage(), "imagePullPolicy": "IfNotPresent",
		// The image's entrypoint is /opa.
		"args":           e.whOPAArgs(),
		"ports":          []map[string]any{{"name": whOPADiagPortName, "containerPort": whOPADiagPort, "protocol": "TCP"}},
		"readinessProbe": map[string]any{"httpGet": ready, "initialDelaySeconds": 2, "periodSeconds": 5},
		"livenessProbe":  map[string]any{"httpGet": health, "initialDelaySeconds": 10, "periodSeconds": 20, "failureThreshold": 3},
		"resources": map[string]any{
			// OPA holds the tenant's rules in memory: about 4,000 rules
			// measured 56 MB.
			"requests": map[string]any{"memory": "128Mi", "cpu": "50m"},
			"limits":   map[string]any{"memory": "256Mi"},
		},
		"securityContext": map[string]any{
			"runAsNonRoot":             true,
			"allowPrivilegeEscalation": false,
			"capabilities":             map[string]any{"drop": []string{"ALL"}},
			"readOnlyRootFilesystem":   true,
		},
		"volumeMounts": mounts,
	}
}
