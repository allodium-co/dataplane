package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"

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
)

// toolImageDigestPattern is an image reference pinned by digest. A tag can be
// moved to other content after review; a digest cannot.
var toolImageDigestPattern = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`)

// ToolCatalog is the set of tools this data plane offers, as the agent chart
// renders it into the TOOL_CATALOG env var. It is operator configuration: the
// control plane names a tool and a size and nothing else.
type ToolCatalog struct {
	// StorageClassName is the StorageClass of the per-user volumes. Empty
	// uses the cluster's default StorageClass.
	StorageClassName string `json:"storageClassName"`
	// Catalog maps a tool key, such as "marimo", to how that tool runs.
	Catalog map[string]ToolEntry `json:"catalog"`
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
	if err := entry.check(s.Tool); err != nil {
		return ResolvedTool{}, fmt.Errorf("tool %q: %w", s.Tool, err)
	}
	return ResolvedTool{Key: s.Tool, Entry: entry, Size: size, StorageClassName: c.StorageClassName}, nil
}

// check refuses an entry the pod could not be built or started from.
func (e ToolEntry) check(key string) error {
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
	return e.checkPaths()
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

// RenderToolPod is the session's pod. It runs as the catalog's non-root user
// with no privilege escalation, no capabilities, the runtime's default
// seccomp profile, no ServiceAccount token and no Service env vars: the tool
// runs a user's code, which must reach neither the Kubernetes API nor the
// addresses of the namespace's other Services by those means.
func RenderToolPod(s ToolSessionSpec, t ResolvedTool, namespace, gatewayDomain string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   toolSessionMetadata(s, namespace),
		"spec": map[string]any{
			"automountServiceAccountToken": false,
			"enableServiceLinks":           false,
			"restartPolicy":                "Always",
			"securityContext": map[string]any{
				"runAsNonRoot":   true,
				"runAsUser":      t.Entry.RunAsUser,
				"fsGroup":        t.Entry.RunAsUser,
				"seccompProfile": map[string]any{"type": "RuntimeDefault"},
			},
			"containers": []map[string]any{toolContainer(s, t, gatewayDomain)},
			"volumes":    toolVolumes(s, t),
		},
	}
}

func toolContainer(s ToolSessionSpec, t ResolvedTool, gatewayDomain string) map[string]any {
	e := t.Entry
	return map[string]any{
		"name":            toolContainerName,
		"image":           e.Image,
		"imagePullPolicy": orDefault(e.ImagePullPolicy, "IfNotPresent"),
		"args":            []string{e.OriginFlag, ToolSessionOrigin(s.ID, gatewayDomain)},
		"env":             toolEnv(e),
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
		"volumeMounts": toolVolumeMounts(e),
	}
}

// toolEnv is the trusted-proxies variable, HOME when the root filesystem is
// read-only, then the catalog's env in key order so the rendering is stable.
func toolEnv(e ToolEntry) []map[string]any {
	env := []map[string]any{}
	if e.TrustedProxies.Env != "" {
		env = append(env, map[string]any{"name": e.TrustedProxies.Env, "value": e.TrustedProxies.Value})
	}
	if e.ReadOnlyRootFilesystem {
		env = append(env, map[string]any{"name": "HOME", "value": toolHomeDir})
	}
	keys := make([]string, 0, len(e.Env))
	for k := range e.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, map[string]any{"name": k, "value": string(e.Env[k])})
	}
	return env
}

func toolVolumeMounts(e ToolEntry) []map[string]any {
	mounts := []map[string]any{{"name": toolWorkVolume, "mountPath": e.WorkDir}}
	if e.ReadOnlyRootFilesystem {
		mounts = append(mounts,
			map[string]any{"name": toolTmpVolume, "mountPath": toolTmpDir},
			map[string]any{"name": toolHomeVolume, "mountPath": toolHomeDir},
		)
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
	return vols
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
// rendered from the Services alone.
func RenderToolService(s ToolSessionSpec, t ResolvedTool, namespace string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   toolSessionMetadata(s, namespace),
		"spec": map[string]any{
			"type": "ClusterIP",
			"ports": []map[string]any{
				{"name": ToolSessionPortName, "port": t.Entry.Port, "targetPort": ToolSessionPortName, "protocol": "TCP"},
			},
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
