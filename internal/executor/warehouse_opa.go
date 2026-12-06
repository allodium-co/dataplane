package executor

import (
	_ "embed"
	"encoding/json"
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
)

// whOPADecisionBase is the sidecar's data API path for the policy's package,
// allodium.trino; each rule Trino asks about is a document beneath it.
const whOPADecisionBase = "http://" + whOPAAddr + "/v1/data/allodium/trino/"

// whAccessControlProperties points the coordinator's system access control at
// Trino's OPA plugin, which asks the sidecar for every access decision.
//
// The policy reproduces exactly what Trino's built-in "default" access control
// does: every operation is allowed except running as another user and
// shutting a node down. Impersonation is what matters here. A user who
// authenticated with their own token must not run a query as someone else, by
// the X-Trino-User header or by SET SESSION AUTHORIZATION; the gateway strips
// the header but cannot see SQL, so Trino has to refuse both. Naming yourself
// is not impersonation and still works. Everything else stays allowed because
// what a user may read or write is decided by Polaris, through the catalog,
// and Trino must not become a second policy store. The policy is fixed and
// compiled into the agent; no one edits it per warehouse.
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
// the coordinator pod is not Ready without the sidecar.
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
// {} with it off. The static keys are the vetted PKIX PEMs Trino mounts, keyed
// by kid, never the raw JWKS from config. json.Marshal sorts the key map and
// keeps the struct's field order, so the document is byte-stable and does not
// churn warehouseConfigHash.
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
// embedded policies verbatim and the identity data.
func whCoordOPAData(auth warehouseAuth) map[string]string {
	return map[string]string{
		whOPAPolicyKey: whOPAPolicy,
		whOPAAuthzKey:  whOPAAuthzPolicy,
		whOPADataKey:   whOPAData(auth),
	}
}

// whOPAMounts is the sidecar's mounts of its policies and data from the
// warehouse ConfigMap.
func whOPAMounts() []map[string]any {
	return []map[string]any{
		{"name": "config", "mountPath": whOPAPolicyFile, "subPath": whOPAPolicyKey},
		{"name": "config", "mountPath": whOPAAuthzFile, "subPath": whOPAAuthzKey},
		{"name": "config", "mountPath": whOPADataFile, "subPath": whOPADataKey},
	}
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
// not serving. --log-level=error and no decision-log config mean
// OPA never logs a request body, each of which carries the user's token.
// Telemetry is off; the pod's egress is default-deny anyway. It gets no env,
// so no Secret reaches it.
func (e *Executor) whOPAContainer(mounts []map[string]any) map[string]any {
	health := map[string]any{"path": "/health", "port": whOPADiagPortName}
	return map[string]any{
		"name": whOPAContainerName, "image": e.trinoOPAImage(), "imagePullPolicy": "IfNotPresent",
		// The image's entrypoint is /opa.
		"args": []string{
			"run", "--server",
			"--addr=" + whOPAAddr,
			"--diagnostic-addr=0.0.0.0:" + strconv.Itoa(whOPADiagPort),
			"--log-level=error",
			"--disable-telemetry",
			"--authorization=basic",
			whOPAPolicyFile, whOPAAuthzFile, whOPADataFile,
		},
		"ports":          []map[string]any{{"name": whOPADiagPortName, "containerPort": whOPADiagPort, "protocol": "TCP"}},
		"readinessProbe": map[string]any{"httpGet": health, "initialDelaySeconds": 2, "periodSeconds": 5},
		"livenessProbe":  map[string]any{"httpGet": health, "initialDelaySeconds": 10, "periodSeconds": 20, "failureThreshold": 3},
		"resources": map[string]any{
			"requests": map[string]any{"memory": "64Mi", "cpu": "50m"},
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
