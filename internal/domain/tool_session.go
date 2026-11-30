package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/allodium-co/contract/clusterspec"
)

type (
	// ToolSessionSpec is the desired state of one user's tool session: who
	// owns it, which catalog tool and size it runs, and whether it should be
	// running. It names no image: the agent's own catalog decides what runs.
	ToolSessionSpec = clusterspec.ToolSessionSpec
	// ToolSessionStatus is the observed phase of one tool session.
	ToolSessionStatus = clusterspec.ToolSessionStatus
)

// The labels and annotation every tool session object carries. The executor
// selects on them and the gateway renderer reads them, so they are named once
// here.
const (
	ToolSessionLabelApp       = "app"
	ToolSessionLabelManagedBy = "managed-by"
	ToolSessionLabelID        = "tool-session-id"
	ToolSessionLabelTool      = "tool"
	ToolSessionLabelVolume    = "tool-volume"

	ToolSessionAppValue       = "tool-session"
	ToolSessionManagedByValue = "platform-agent"

	// ToolSessionOwnerAnnotation holds the owner's subject on the pod and the
	// Service. A subject is not a valid label value, so it never goes in a
	// label, and the PVC, which outlives any session, does not carry it.
	ToolSessionOwnerAnnotation = "allodium.dev/tool-owner-sub"

	// ToolSessionSelector selects every tool session pod and Service the agent
	// manages.
	ToolSessionSelector = ToolSessionLabelApp + "=" + ToolSessionAppValue + "," +
		ToolSessionLabelManagedBy + "=" + ToolSessionManagedByValue

	// ToolSessionPortName names the tool's container port, which the Service
	// targets and the readiness probe checks, and which the static
	// NetworkPolicy admits the gateway to.
	ToolSessionPortName = "http"

	// ToolActivityPortName names the identity container's activity port on
	// the pod, which the tool NetworkPolicy admits the agent alone to. It is
	// never a Service port: the gateway routes from Services, and the
	// browser must not reach it.
	ToolActivityPortName = "activity"
)

const (
	toolContainerName = "tool"
	toolWorkVolume    = "work"
	toolTmpVolume     = "tmp"
	toolHomeVolume    = "home"
	toolTmpDir        = "/tmp"
	// toolHomeDir is HOME when the root filesystem is read-only: tools and git
	// write config and caches under HOME, and a read-only image directory
	// would make them fail at startup.
	toolHomeDir = "/home/tool"
	// toolVolumeHashLen is how many hex characters of the owner's hashed
	// subject name a volume: 64 bits, so two users of the same tool do not
	// collide in practice.
	toolVolumeHashLen = 16
	// maxLabelValueLen is Kubernetes' limit on a label value, which the
	// volume name must meet because pods carry it as a label.
	maxLabelValueLen = 63
	maxPort          = 65535
	// maxDNSSubdomainLen is Kubernetes' limit on a ConfigMap name.
	maxDNSSubdomainLen = 253
)

// The identity container's state volume, and the gateway CA the tool
// container trusts.
const (
	toolIdentityStateVolume = "identity-state"
	toolIdentityStateDir    = "/var/run/allodium/identity"
	// toolIdentityStateSize bounds the memory the identity's state may take:
	// it holds one key and one token set, a few kilobytes.
	toolIdentityStateSize = "1Mi"
	toolKernelHealthPath  = ToolKernelPathPrefix + "healthz"

	toolGatewayCAVolume = "gateway-ca"
	toolGatewayCADir    = "/etc/allodium/gateway-ca"
	toolGatewayCAKey    = "ca.crt"
)

// toolImageDigestPattern is an image reference pinned by digest. A tag can be
// moved to other content after review; a digest cannot.
var toolImageDigestPattern = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`)

// toolConfigMapNamePattern is a DNS-1123 subdomain, the form of a ConfigMap
// name; toolValidConfigMapName also checks its length.
var toolConfigMapNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// ToolCatalog is the set of tools this data plane offers, as the agent chart
// renders it into the TOOL_CATALOG env var. It is operator configuration: the
// control plane names a tool and a size and nothing else.
type ToolCatalog struct {
	// StorageClassName is the StorageClass of the per-user volumes. Empty
	// uses the cluster's default StorageClass.
	StorageClassName string `json:"storageClassName"`
	// Kernel is how the identity container of every tool that has one
	// reaches the IdP and the gateway.
	Kernel ToolKernel `json:"kernel"`
	// Catalog maps a tool key, such as "marimo", to how that tool runs.
	Catalog map[string]ToolEntry `json:"catalog"`
}

// ToolKernel is the data plane's side of a kernel's sign-in, shared by every
// tool with an identity container.
type ToolKernel struct {
	// TokenURL is where the identity container sends its token requests: the
	// gateway's IdP route, which forwards them to the IdP's token endpoint.
	// Required once any tool asked for has an identity.
	TokenURL string `json:"tokenURL"`
	// GatewayAddress is the host:port the kernel connects to for hosts under
	// the gateway domain, in place of what DNS says. Empty resolves them
	// normally.
	GatewayAddress string `json:"gatewayAddress"`
	// GatewayCAConfigMap names a ConfigMap whose ca.crt the kernel trusts
	// for the gateway's certificate. Empty trusts the image's system roots.
	GatewayCAConfigMap string `json:"gatewayCAConfigMap"`
}

// ToolEntry is how one tool runs: its pinned image, the HTTP port its UI
// listens on, how it is told its public origin, and the sizes offered.
type ToolEntry struct {
	// Image is repository@sha256:<digest>. Empty means the tool is not
	// offered.
	Image           string `json:"image"`
	ImagePullPolicy string `json:"imagePullPolicy"`
	Port            int    `json:"port"`
	HealthPath      string `json:"healthPath"`
	// OriginFlag is the flag the tool takes its public origin from; the
	// agent passes it followed by https://t-<session>.<gateway domain>.
	OriginFlag     string             `json:"originFlag"`
	TrustedProxies ToolTrustedProxies `json:"trustedProxies"`
	// WorkDir is where the user's volume mounts.
	WorkDir                string `json:"workDir"`
	RunAsUser              int64  `json:"runAsUser"`
	ReadOnlyRootFilesystem bool   `json:"readOnlyRootFilesystem"`
	// Storage is the size of a new per-user volume.
	Storage string `json:"storage"`
	// Env is extra environment, set after the agent's own, so an entry here
	// with the same name wins.
	Env   map[string]ToolValue `json:"env"`
	Sizes map[string]ToolSize  `json:"sizes"`
	// Identity, when set, runs an identity container next to the tool, so
	// code in the tool can act as the session's owner without ever holding
	// the owner's refresh token or the key it is bound to. Nil runs the tool
	// alone.
	Identity *ToolIdentity `json:"identity"`
}

// ToolIdentity is how a tool's identity container runs. It runs from the
// tool's own image, so the catalog names the command and nothing in the
// agent knows what the tool is.
type ToolIdentity struct {
	Command []string `json:"command"`
	// Port is the browser-facing port the gateway routes the session's
	// identity host, k-<session id>.<gateway domain>, to.
	Port int `json:"port"`
	// SignerPort is the loopback port the kernel asks for request
	// credentials on. It is never a container port: only the pod's own
	// containers reach it.
	SignerPort int `json:"signerPort"`
	// ActivityPort is where the identity container tells the agent, which
	// reads it by pod IP, whether the kernel is busy and when the session was
	// last active, so the agent can stop an idle session. Those two values
	// are all it serves: no notebook content leaves the pod through it.
	ActivityPort int `json:"activityPort"`
	// RunAsUser must differ from the tool's, so code in the tool cannot read
	// the identity's files or processes.
	RunAsUser int64    `json:"runAsUser"`
	Resources ToolSize `json:"resources"`
}

// ToolTrustedProxies is the env var a tool reads the proxies it trusts for
// forwarded headers from, and its value. An empty Env sets nothing.
type ToolTrustedProxies struct {
	Env   string `json:"env"`
	Value string `json:"value"`
}

// ToolSize is the resources of one size of a tool.
type ToolSize struct {
	Requests ToolResources `json:"requests"`
	Limits   ToolResources `json:"limits"`
}

// ToolResources is a CPU and memory quantity; either may be empty.
type ToolResources struct {
	CPU    ToolValue `json:"cpu"`
	Memory ToolValue `json:"memory"`
}

// ToolValue is a catalog string that also accepts a bare JSON number or
// boolean, because a YAML value such as cpu: 1 reaches the agent as a number
// once Helm renders the values to JSON.
type ToolValue string

// UnmarshalJSON accepts a string, a number or a boolean.
func (v *ToolValue) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*v = ToolValue(s)
		return nil
	}
	var scalar any
	if err := json.Unmarshal(b, &scalar); err != nil {
		return err
	}
	switch scalar.(type) {
	case float64, bool:
		*v = ToolValue(bytes.TrimSpace(b))
		return nil
	}
	return fmt.Errorf("want a string, number or boolean, got %s", b)
}

// ParseToolCatalog reads the TOOL_CATALOG JSON. Empty means no tools are
// offered. Entries are checked when a session asks for them, so one
// misconfigured tool does not stop the agent or any other tool.
func ParseToolCatalog(raw string) (ToolCatalog, error) {
	var c ToolCatalog
	if raw == "" {
		return c, nil
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return ToolCatalog{}, err
	}
	return c, nil
}

// ResolvedTool is a session's tool and size looked up in the catalog and
// checked: everything the render functions need besides the session.
type ResolvedTool struct {
	Key              string
	Entry            ToolEntry
	Size             ToolSize
	StorageClassName string
	Kernel           ToolKernel
}

// Resolve looks the session's tool and size up in the catalog. It refuses a
// tool the catalog does not have or leaves without an image, a size the tool
// does not define, and an entry that cannot make a working pod, so nothing is
// created for a session that cannot run.
func (c ToolCatalog) Resolve(s ToolSessionSpec) (ResolvedTool, error) {
	entry, ok := c.Catalog[s.Tool]
	if !ok {
		return ResolvedTool{}, fmt.Errorf("tool %q is not in this data plane's catalog", s.Tool)
	}
	if entry.Image == "" {
		return ResolvedTool{}, fmt.Errorf("tool %q is not offered: the catalog has no image for it", s.Tool)
	}
	size, ok := entry.Sizes[s.Size]
	if !ok {
		return ResolvedTool{}, fmt.Errorf("tool %q has no size %q", s.Tool, s.Size)
	}
	if err := entry.check(s.Tool, c.Kernel); err != nil {
		return ResolvedTool{}, fmt.Errorf("tool %q: %w", s.Tool, err)
	}
	return ResolvedTool{Key: s.Tool, Entry: entry, Size: size, StorageClassName: c.StorageClassName, Kernel: c.Kernel}, nil
}

// check refuses an entry the pod could not be built or started from, and,
// for a tool with an identity, kernel settings it could not sign in with.
func (e ToolEntry) check(key string, kernel ToolKernel) error {
	if !toolImageDigestPattern.MatchString(e.Image) {
		return fmt.Errorf("image %q is not pinned by digest (repository@sha256:<64 hex>)", e.Image)
	}
	if e.Port < 1 || e.Port > maxPort {
		return fmt.Errorf("port %d is out of range", e.Port)
	}
	if e.RunAsUser < 1 {
		return errors.New("runAsUser must be a non-root UID")
	}
	if len(ToolVolumeName(key, "")) > maxLabelValueLen {
		return fmt.Errorf("the key is too long to name a volume in %d characters", maxLabelValueLen)
	}
	if err := e.checkPaths(); err != nil {
		return err
	}
	return e.checkIdentity(kernel)
}

// checkIdentity checks the identity container and the kernel settings it
// signs in with. A tool without an identity uses neither.
func (e ToolEntry) checkIdentity(kernel ToolKernel) error {
	if e.Identity == nil {
		return nil
	}
	if err := e.Identity.check(e); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	if err := kernel.check(); err != nil {
		return fmt.Errorf("kernel: %w", err)
	}
	return nil
}

// check refuses an identity container that could not start, or that would
// share a port or its user with the tool.
func (id ToolIdentity) check(tool ToolEntry) error {
	if len(id.Command) == 0 {
		return errors.New("command is required")
	}
	if err := id.checkPorts(tool.Port); err != nil {
		return err
	}
	if id.RunAsUser < 1 {
		return errors.New("runAsUser must be a non-root UID")
	}
	if id.RunAsUser == tool.RunAsUser {
		return fmt.Errorf("runAsUser %d is the tool's: it must differ, so code in the tool cannot read the identity's key", id.RunAsUser)
	}
	return nil
}

// checkPorts refuses a port out of range, and any two of the identity's
// ports and the tool's port that are the same: the containers share the
// pod's network.
func (id ToolIdentity) checkPorts(toolPort int) error {
	if !toolValidPort(id.Port) {
		return fmt.Errorf("port %d is out of range", id.Port)
	}
	if !toolValidPort(id.SignerPort) {
		return fmt.Errorf("signerPort %d is out of range", id.SignerPort)
	}
	if !toolValidPort(id.ActivityPort) {
		return fmt.Errorf("activityPort %d is out of range", id.ActivityPort)
	}
	if !toolDistinctPorts(id.Port, id.SignerPort, id.ActivityPort, toolPort) {
		return fmt.Errorf("port %d, signerPort %d, activityPort %d and the tool's port %d must all differ",
			id.Port, id.SignerPort, id.ActivityPort, toolPort)
	}
	return nil
}

func toolValidPort(p int) bool { return p >= 1 && p <= maxPort }

// toolDistinctPorts reports whether no two of ports are the same.
func toolDistinctPorts(ports ...int) bool {
	seen := make(map[int]bool, len(ports))
	for _, p := range ports {
		if seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

// check refuses kernel settings an identity container could not use: no
// absolute token URL, a gateway address that is not host:port, or a CA
// ConfigMap name Kubernetes would refuse.
func (k ToolKernel) check() error {
	if !toolAbsoluteHTTPURL(k.TokenURL) {
		return fmt.Errorf("tokenURL %q must be an absolute http(s) URL", k.TokenURL)
	}
	if k.GatewayAddress != "" && !toolHostPort(k.GatewayAddress) {
		return fmt.Errorf("gatewayAddress %q must be host:port", k.GatewayAddress)
	}
	if k.GatewayCAConfigMap != "" && !toolValidConfigMapName(k.GatewayCAConfigMap) {
		return fmt.Errorf("gatewayCAConfigMap %q is not a valid ConfigMap name", k.GatewayCAConfigMap)
	}
	return nil
}

func toolAbsoluteHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

func toolHostPort(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	p, err := strconv.Atoi(port)
	return err == nil && toolValidPort(p)
}

func toolValidConfigMapName(name string) bool {
	return len(name) <= maxDNSSubdomainLen && toolConfigMapNamePattern.MatchString(name)
}

// checkPaths refuses an entry whose probe, origin flag, work directory or
// storage size is missing, any of which leaves a pod that never works.
func (e ToolEntry) checkPaths() error {
	if !path.IsAbs(e.HealthPath) {
		return fmt.Errorf("healthPath %q must be an absolute path", e.HealthPath)
	}
	if !path.IsAbs(e.WorkDir) {
		return fmt.Errorf("workDir %q must be an absolute path", e.WorkDir)
	}
	if e.OriginFlag == "" {
		return errors.New("originFlag is required")
	}
	if e.Storage == "" {
		return errors.New("storage is required")
	}
	return nil
}

// ToolSessionName names a session's pod and Service: the same t-<id> as its
// public hostname's first label.
func ToolSessionName(id string) string {
	return clusterspec.ToolSessionHostPrefix + id
}

// ToolVolumeName names the volume one user keeps for one tool. It is derived
// from a hash of the owner's subject, so every session of that user and tool
// mounts the same volume, and the subject itself appears in no name or label.
func ToolVolumeName(tool, ownerSub string) string {
	sum := sha256.Sum256([]byte(ownerSub))
	return "tool-" + tool + "-" + hex.EncodeToString(sum[:])[:toolVolumeHashLen]
}

// ToolSessionOrigin is the public origin a session is served at.
func ToolSessionOrigin(id, gatewayDomain string) string {
	return "https://" + ToolSessionName(id) + "." + gatewayDomain
}

// toolSessionLabels are the pod's and the Service's labels.
func toolSessionLabels(s ToolSessionSpec) map[string]string {
	return map[string]string{
		ToolSessionLabelApp:       ToolSessionAppValue,
		ToolSessionLabelManagedBy: ToolSessionManagedByValue,
		ToolSessionLabelID:        s.ID,
		ToolSessionLabelTool:      s.Tool,
		ToolSessionLabelVolume:    ToolVolumeName(s.Tool, s.OwnerSub),
	}
}

// toolSessionSelector matches exactly one session's pod.
func toolSessionSelector(id string) map[string]string {
	return map[string]string{ToolSessionLabelApp: ToolSessionAppValue, ToolSessionLabelID: id}
}

func toolSessionMetadata(s ToolSessionSpec, namespace string) map[string]any {
	return map[string]any{
		"name":        ToolSessionName(s.ID),
		"namespace":   namespace,
		"labels":      toolSessionLabels(s),
		"annotations": map[string]string{ToolSessionOwnerAnnotation: s.OwnerSub},
	}
}

// ToolPodContext is what a session's pod takes from the agent's own
// configuration rather than from the session or the catalog.
type ToolPodContext struct {
	Namespace     string
	GatewayDomain string
	// WorkspaceID, Issuer and Audience are needed only by a tool with an
	// identity: they name the IdP client its kernel signs in as, the IdP,
	// and the scope of the tokens it asks for.
	WorkspaceID string
	Issuer      string
	Audience    string
	// ImagePullSecrets names the Secrets the pod pulls its images with.
	ImagePullSecrets []string
}

// RenderToolPod is the session's pod. It runs as the catalog's non-root user
// with no privilege escalation, no capabilities, the runtime's default
// seccomp profile, no ServiceAccount token and no Service env vars: the tool
// runs a user's code, which must reach neither the Kubernetes API nor the
// addresses of the namespace's other Services by those means.
func RenderToolPod(s ToolSessionSpec, t ResolvedTool, c ToolPodContext) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   toolSessionMetadata(s, c.Namespace),
		"spec": WithImagePullSecrets(map[string]any{
			"automountServiceAccountToken": false,
			"enableServiceLinks":           false,
			"restartPolicy":                "Always",
			"securityContext": map[string]any{
				"runAsNonRoot":   true,
				"runAsUser":      t.Entry.RunAsUser,
				"fsGroup":        t.Entry.RunAsUser,
				"seccompProfile": map[string]any{"type": "RuntimeDefault"},
			},
			"containers": toolContainers(s, t, c),
			"volumes":    toolVolumes(s, t),
		}, c.ImagePullSecrets),
	}
}

// WithImagePullSecrets sets podSpec's imagePullSecrets to the Secrets named,
// which the kubelet pulls the pod's images with, and returns podSpec. Every
// pod the agent renders goes through it. With no names it leaves the key out
// altogether, not null and not empty, so a pod rendered without pull secrets
// is the same whether the list is unset or empty: turning the setting on is
// the only thing that changes a running warehouse's or Spark cluster's config
// hash and restarts it.
func WithImagePullSecrets(podSpec map[string]any, names []string) map[string]any {
	if len(names) == 0 {
		return podSpec
	}
	refs := make([]map[string]any, 0, len(names))
	for _, n := range names {
		refs = append(refs, map[string]any{"name": n})
	}
	podSpec["imagePullSecrets"] = refs
	return podSpec
}

// toolContainers is the tool, then its identity container when it has one.
func toolContainers(s ToolSessionSpec, t ResolvedTool, c ToolPodContext) []map[string]any {
	containers := []map[string]any{toolContainer(s, t, c.GatewayDomain)}
	if t.Entry.Identity != nil {
		containers = append(containers, toolIdentityContainer(s, t, c))
	}
	return containers
}

func toolContainer(s ToolSessionSpec, t ResolvedTool, gatewayDomain string) map[string]any {
	e := t.Entry
	return map[string]any{
		"name":            toolContainerName,
		"image":           e.Image,
		"imagePullPolicy": orDefault(e.ImagePullPolicy, "IfNotPresent"),
		"args":            []string{e.OriginFlag, ToolSessionOrigin(s.ID, gatewayDomain)},
		"env":             toolEnv(t, gatewayDomain),
		"ports": []map[string]any{
			{"name": ToolSessionPortName, "containerPort": e.Port, "protocol": "TCP"},
		},
		// A one-second period lets the session report running as soon as the
		// UI answers, which is what the user is waiting on.
		"readinessProbe": map[string]any{
			"httpGet":       map[string]any{"path": e.HealthPath, "port": ToolSessionPortName},
			"periodSeconds": 1,
		},
		"resources": map[string]any{
			"requests": t.Size.Requests.render(),
			"limits":   t.Size.Limits.render(),
		},
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": false,
			"capabilities":             map[string]any{"drop": []string{"ALL"}},
			"readOnlyRootFilesystem":   e.ReadOnlyRootFilesystem,
		},
		"volumeMounts": toolVolumeMounts(t),
	}
}

// toolEnv is the trusted-proxies variable, HOME when the root filesystem is
// read-only, what the kernel needs to reach its identity container and the
// gateway, then the catalog's env last, so an entry there wins over all of
// them.
func toolEnv(t ResolvedTool, gatewayDomain string) []map[string]any {
	e := t.Entry
	env := []map[string]any{}
	if e.TrustedProxies.Env != "" {
		env = append(env, toolEnvVar(e.TrustedProxies.Env, e.TrustedProxies.Value))
	}
	if e.ReadOnlyRootFilesystem {
		env = append(env, toolEnvVar("HOME", toolHomeDir))
	}
	env = append(env, toolKernelEnv(t, gatewayDomain)...)
	return append(env, toolCatalogEnv(e)...)
}

// toolKernelEnv tells the kernel of a tool with an identity where to ask for
// request credentials, which hosts are the gateway's, and how to reach and
// trust the gateway.
func toolKernelEnv(t ResolvedTool, gatewayDomain string) []map[string]any {
	if t.Entry.Identity == nil {
		return nil
	}
	env := []map[string]any{
		toolEnvVar("ALLODIUM_KERNEL_SIGNER_URL", "http://127.0.0.1:"+strconv.Itoa(t.Entry.Identity.SignerPort)),
		toolEnvVar("ALLODIUM_GATEWAY_DOMAIN", gatewayDomain),
	}
	if t.Kernel.GatewayAddress != "" {
		env = append(env, toolEnvVar("ALLODIUM_GATEWAY_ADDRESS", t.Kernel.GatewayAddress))
	}
	if t.Kernel.GatewayCAConfigMap != "" {
		env = append(env, toolEnvVar("ALLODIUM_GATEWAY_CA_FILE", toolGatewayCADir+"/"+toolGatewayCAKey))
	}
	return env
}

// toolCatalogEnv is the catalog's env in key order, so the rendering is stable.
func toolCatalogEnv(e ToolEntry) []map[string]any {
	keys := make([]string, 0, len(e.Env))
	for k := range e.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		env = append(env, toolEnvVar(k, string(e.Env[k])))
	}
	return env
}

func toolEnvVar(name, value string) map[string]any {
	return map[string]any{"name": name, "value": value}
}

func toolVolumeMounts(t ResolvedTool) []map[string]any {
	e := t.Entry
	mounts := []map[string]any{{"name": toolWorkVolume, "mountPath": e.WorkDir}}
	if e.ReadOnlyRootFilesystem {
		mounts = append(mounts,
			map[string]any{"name": toolTmpVolume, "mountPath": toolTmpDir},
			map[string]any{"name": toolHomeVolume, "mountPath": toolHomeDir},
		)
	}
	if toolUsesGatewayCA(t) {
		mounts = append(mounts, map[string]any{"name": toolGatewayCAVolume, "mountPath": toolGatewayCADir, "readOnly": true})
	}
	return mounts
}

func toolVolumes(s ToolSessionSpec, t ResolvedTool) []map[string]any {
	vols := []map[string]any{{
		"name":                  toolWorkVolume,
		"persistentVolumeClaim": map[string]any{"claimName": ToolVolumeName(s.Tool, s.OwnerSub)},
	}}
	if t.Entry.ReadOnlyRootFilesystem {
		vols = append(vols,
			map[string]any{"name": toolTmpVolume, "emptyDir": map[string]any{}},
			map[string]any{"name": toolHomeVolume, "emptyDir": map[string]any{}},
		)
	}
	return append(vols, toolIdentityVolumes(t)...)
}

// toolIdentityVolumes is the identity container's state, held in memory so the
// key and tokens never reach a disk, and the gateway CA when one is set.
func toolIdentityVolumes(t ResolvedTool) []map[string]any {
	if t.Entry.Identity == nil {
		return nil
	}
	vols := []map[string]any{{
		"name":     toolIdentityStateVolume,
		"emptyDir": map[string]any{"medium": "Memory", "sizeLimit": toolIdentityStateSize},
	}}
	if toolUsesGatewayCA(t) {
		vols = append(vols, map[string]any{
			"name": toolGatewayCAVolume,
			"configMap": map[string]any{
				"name":  t.Kernel.GatewayCAConfigMap,
				"items": []map[string]any{{"key": toolGatewayCAKey, "path": toolGatewayCAKey}},
			},
		})
	}
	return vols
}

func toolUsesGatewayCA(t ResolvedTool) bool {
	return t.Entry.Identity != nil && t.Kernel.GatewayCAConfigMap != ""
}

// toolIdentityContainer holds the pod's DPoP key and the owner's refresh token.
// It runs as its own user and is the only container that mounts its state,
// so code in the tool can ask it for request credentials but never read the
// key or the token. Its root filesystem is read-only whatever the tool's,
// since it runs no user code that would need to write one.
func toolIdentityContainer(s ToolSessionSpec, t ResolvedTool, c ToolPodContext) map[string]any {
	e, id := t.Entry, t.Entry.Identity
	return map[string]any{
		"name":            ToolIdentityContainerName,
		"image":           e.Image,
		"imagePullPolicy": orDefault(e.ImagePullPolicy, "IfNotPresent"),
		"command":         id.Command,
		"env":             toolIdentityEnv(s, t, c),
		// The activity port is a container port so the tool NetworkPolicy can
		// admit the agent to it by name; RenderToolService leaves it off the
		// Service, so the gateway never routes the browser to it.
		"ports": []map[string]any{
			{"name": ToolIdentityPortName, "containerPort": id.Port, "protocol": "TCP"},
			{"name": ToolActivityPortName, "containerPort": id.ActivityPort, "protocol": "TCP"},
		},
		// Pod readiness waits on every container, so the session reports
		// running only once the kernel can sign in; a one-second period keeps
		// that as quick as the tool's own probe.
		"readinessProbe": map[string]any{
			"httpGet":       map[string]any{"path": toolKernelHealthPath, "port": ToolIdentityPortName},
			"periodSeconds": 1,
		},
		"resources": map[string]any{
			"requests": id.Resources.Requests.render(),
			"limits":   id.Resources.Limits.render(),
		},
		"securityContext": map[string]any{
			"runAsUser":                id.RunAsUser,
			"runAsNonRoot":             true,
			"allowPrivilegeEscalation": false,
			"capabilities":             map[string]any{"drop": []string{"ALL"}},
			"readOnlyRootFilesystem":   true,
		},
		"volumeMounts": []map[string]any{
			{"name": toolIdentityStateVolume, "mountPath": toolIdentityStateDir},
		},
	}
}

// toolIdentityEnv is everything the identity container needs to sign the
// session's owner in and keep them signed in, then what it needs to tell the
// agent the session's activity: the port to serve it on and the tool's port,
// in a fixed order.
func toolIdentityEnv(s ToolSessionSpec, t ResolvedTool, c ToolPodContext) []map[string]any {
	id := t.Entry.Identity
	return []map[string]any{
		toolEnvVar("ALLODIUM_IDENTITY_PORT", strconv.Itoa(id.Port)),
		toolEnvVar("ALLODIUM_SIGNER_PORT", strconv.Itoa(id.SignerPort)),
		toolEnvVar("ALLODIUM_IDENTITY_STATE_DIR", toolIdentityStateDir),
		toolEnvVar("ALLODIUM_OWNER_SUB", s.OwnerSub),
		toolEnvVar("ALLODIUM_TOOL_ORIGIN", ToolSessionOrigin(s.ID, c.GatewayDomain)),
		toolEnvVar("ALLODIUM_GATEWAY_DOMAIN", c.GatewayDomain),
		toolEnvVar("ALLODIUM_KERNEL_CLIENT_ID", ToolKernelClientIDPrefix+c.WorkspaceID),
		toolEnvVar("ALLODIUM_KERNEL_SCOPE", c.Audience),
		toolEnvVar("ALLODIUM_KERNEL_REDIRECT_URI", toolKernelRedirectURI(s.ID, c.GatewayDomain)),
		toolEnvVar("ALLODIUM_IDP_AUTH_ENDPOINT", toolOIDCEndpoint(c.Issuer, "auth")),
		toolEnvVar("ALLODIUM_IDP_TOKEN_ENDPOINT", toolOIDCEndpoint(c.Issuer, "token")),
		toolEnvVar("ALLODIUM_IDP_TOKEN_URL", t.Kernel.TokenURL),
		toolEnvVar("ALLODIUM_ACTIVITY_PORT", strconv.Itoa(id.ActivityPort)),
		toolEnvVar("ALLODIUM_TOOL_PORT", strconv.Itoa(t.Entry.Port)),
	}
}

// toolKernelRedirectURI is where the IdP sends a session's authorization
// code: the one callback host, which the gateway bounces to the session's
// own host.
func toolKernelRedirectURI(id, gatewayDomain string) string {
	return "https://" + ToolKernelCallbackHostLabel + "." + gatewayDomain + "/" + id
}

// toolOIDCEndpoint is one of the IdP's OpenID Connect endpoints, named by its
// last path segment. The tenant's IdP is a realm of the control plane's
// Keycloak, which serves a realm's endpoints under
// <issuer>/protocol/openid-connect/, so they follow from the issuer without
// a discovery fetch.
func toolOIDCEndpoint(issuer, endpoint string) string {
	return strings.TrimRight(issuer, "/") + "/protocol/openid-connect/" + endpoint
}

// render is the quantities that are set, as a resource list.
func (r ToolResources) render() map[string]any {
	out := map[string]any{}
	if r.CPU != "" {
		out["cpu"] = string(r.CPU)
	}
	if r.Memory != "" {
		out["memory"] = string(r.Memory)
	}
	return out
}

// RenderToolService is the session's Service, which the gateway routes
// t-<id>.<domain> to. It carries the owner's subject so the routes can be
// rendered from the Services alone. A tool with an identity also exposes the
// identity container's port, which the gateway routes the kernel's sign-in
// paths to, and never its activity port, which only the agent reads.
func RenderToolService(s ToolSessionSpec, t ResolvedTool, namespace string) map[string]any {
	ports := []map[string]any{
		{"name": ToolSessionPortName, "port": t.Entry.Port, "targetPort": ToolSessionPortName, "protocol": "TCP"},
	}
	if id := t.Entry.Identity; id != nil {
		ports = append(ports, map[string]any{"name": ToolIdentityPortName, "port": id.Port, "targetPort": ToolIdentityPortName, "protocol": "TCP"})
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   toolSessionMetadata(s, namespace),
		"spec": map[string]any{
			"type":     "ClusterIP",
			"ports":    ports,
			"selector": toolSessionSelector(s.ID),
		},
	}
}

// RenderToolVolumeClaim is the volume one user keeps for one tool. It has no
// session label or owner annotation: it outlives every session that mounts
// it.
func RenderToolVolumeClaim(s ToolSessionSpec, t ResolvedTool, namespace string) map[string]any {
	spec := map[string]any{
		"accessModes": []string{"ReadWriteOnce"},
		"resources":   map[string]any{"requests": map[string]any{"storage": t.Entry.Storage}},
	}
	if t.StorageClassName != "" {
		spec["storageClassName"] = t.StorageClassName
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata": map[string]any{
			"name":      ToolVolumeName(s.Tool, s.OwnerSub),
			"namespace": namespace,
			"labels": map[string]string{
				ToolSessionLabelApp:       ToolSessionAppValue,
				ToolSessionLabelManagedBy: ToolSessionManagedByValue,
				ToolSessionLabelTool:      s.Tool,
			},
		},
		"spec": spec,
	}
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
