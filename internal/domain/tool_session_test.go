package domain

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
)

const (
	testToolSessionID = "abcdefghijklmnopqrstuvwxyz"
	testToolOwner     = "user|0123456789"
	testToolNamespace = "compute"
	testToolDomain    = "dp.example.com"
	testToolsDomain   = "dp-tools.example.net"
	testToolImage     = "ghcr.io/example/marimo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// testToolPodContext is the agent's own configuration a tool pod takes. The
// issuer ends in a slash, which the IdP endpoints must not double.
var testToolPodContext = ToolPodContext{
	Namespace:     testToolNamespace,
	GatewayDomain: testToolDomain,
	ToolsDomain:   testToolsDomain,
	WorkspaceID:   "ws-1",
	Issuer:        "https://idp.example.com/realms/acme/",
	Audience:      "allodium-dataplane",
}

// testCatalogJSON is TOOL_CATALOG as the agent chart renders it from its
// default values, with an image stamped in and a bare number where YAML
// would leave one unquoted.
const testCatalogJSON = `{
  "storageClassName": "fast",
  "catalog": {
    "marimo": {
      "image": "` + testToolImage + `",
      "imagePullPolicy": "IfNotPresent",
      "port": 2718,
      "healthPath": "/health",
      "originFlag": "--allow-origins",
      "trustedProxies": {"env": "FORWARDED_ALLOW_IPS", "value": "*"},
      "workDir": "/home/user/work",
      "runAsUser": 1000,
      "readOnlyRootFilesystem": true,
      "storage": "5Gi",
      "env": {"ZED": "last", "ALPHA": "first", "WORKERS": 2},
      "sizes": {
        "small": {"requests": {"cpu": "250m", "memory": "512Mi"}, "limits": {"memory": "2Gi"}},
        "medium": {"requests": {"cpu": 1, "memory": "2Gi"}, "limits": {"memory": "4Gi"}}
      }
    },
    "jupyter": {"image": "", "sizes": {"small": {}}}
  }
}`

func testToolCatalog(t *testing.T) ToolCatalog {
	t.Helper()
	c, err := ParseToolCatalog(testCatalogJSON)
	if err != nil {
		t.Fatalf("ParseToolCatalog: %v", err)
	}
	return c
}

func testToolSession() ToolSessionSpec {
	return ToolSessionSpec{ID: testToolSessionID, OwnerSub: testToolOwner, Tool: "marimo", Size: "small", DesiredPhase: clusterspec.PhaseRunning}
}

func resolveTest(t *testing.T, c ToolCatalog, s ToolSessionSpec) ResolvedTool {
	t.Helper()
	r, err := c.Resolve(s)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return r
}

// asJSON is obj as the API server would decode it, so assertions compare
// plain JSON values rather than the render's Go types.
func asJSON(t *testing.T, obj map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

// at walks v by map keys (string) and list indexes (int).
func at(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("at %v: %T is not an object", path, v)
			}
			v = m[k]
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				t.Fatalf("at %v: %T has no index %d", path, v, k)
			}
			v = l[k]
		}
	}
	return v
}

func TestParseToolCatalog(t *testing.T) {
	c := testToolCatalog(t)
	if c.StorageClassName != "fast" {
		t.Errorf("StorageClassName = %q, want fast", c.StorageClassName)
	}
	m := c.Catalog["marimo"]
	want := ToolEntry{
		Image: testToolImage, ImagePullPolicy: "IfNotPresent", Port: 2718, HealthPath: "/health",
		OriginFlag:     "--allow-origins",
		TrustedProxies: ToolTrustedProxies{Env: "FORWARDED_ALLOW_IPS", Value: "*"},
		WorkDir:        "/home/user/work", RunAsUser: 1000, ReadOnlyRootFilesystem: true, Storage: "5Gi",
		Env: map[string]ToolValue{"ZED": "last", "ALPHA": "first", "WORKERS": "2"},
		Sizes: map[string]ToolSize{
			"small":  {Requests: ToolResources{CPU: "250m", Memory: "512Mi"}, Limits: ToolResources{Memory: "2Gi"}},
			"medium": {Requests: ToolResources{CPU: "1", Memory: "2Gi"}, Limits: ToolResources{Memory: "4Gi"}},
		},
	}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("marimo entry = %+v\nwant %+v", m, want)
	}
}

func TestParseToolCatalog_EmptyAndInvalid(t *testing.T) {
	c, err := ParseToolCatalog("")
	if err != nil || len(c.Catalog) != 0 || c.StorageClassName != "" {
		t.Errorf("ParseToolCatalog(\"\") = %+v, %v; want an empty catalog", c, err)
	}
	for _, raw := range []string{
		"{",
		`{"catalog": []}`,
		`{"catalog": {"marimo": {"env": {"A": {"nested": true}}}}}`,
		`{"catalog": {"marimo": {"sizes": {"s": {"requests": {"cpu": [1]}}}}}}`,
	} {
		if _, err := ParseToolCatalog(raw); err == nil {
			t.Errorf("ParseToolCatalog(%s) = nil error, want one", raw)
		}
	}
}

func TestToolCatalogResolve(t *testing.T) {
	r := resolveTest(t, testToolCatalog(t), testToolSession())
	if r.Key != "marimo" || r.Entry.Image != testToolImage || r.StorageClassName != "fast" {
		t.Errorf("Resolve = %+v", r)
	}
	if r.Size.Requests.CPU != "250m" || r.Size.Limits.Memory != "2Gi" {
		t.Errorf("Resolve size = %+v, want small", r.Size)
	}
}

func TestToolCatalogResolve_Errors(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*ToolEntry)
		tool    string
		size    string
		wantErr string
	}{
		{name: "unknown tool", tool: "rstudio", wantErr: "not in this data plane's catalog"},
		{name: "empty image is not offered", tool: "jupyter", wantErr: "not offered"},
		{name: "unknown size", size: "huge", wantErr: `no size "huge"`},
		{name: "tag instead of digest", mutate: func(e *ToolEntry) { e.Image = "ghcr.io/example/marimo:1.0" }, wantErr: "not pinned by digest"},
		{name: "tag and short digest", mutate: func(e *ToolEntry) { e.Image = "ghcr.io/example/marimo@sha256:abc" }, wantErr: "not pinned by digest"},
		{name: "upper-case digest", mutate: func(e *ToolEntry) { e.Image = strings.ToUpper(testToolImage) }, wantErr: "not pinned by digest"},
		{name: "no port", mutate: func(e *ToolEntry) { e.Port = 0 }, wantErr: "port 0"},
		{name: "port too large", mutate: func(e *ToolEntry) { e.Port = 70000 }, wantErr: "port 70000"},
		{name: "root user", mutate: func(e *ToolEntry) { e.RunAsUser = 0 }, wantErr: "non-root"},
		{name: "relative health path", mutate: func(e *ToolEntry) { e.HealthPath = "health" }, wantErr: "healthPath"},
		{name: "relative work dir", mutate: func(e *ToolEntry) { e.WorkDir = "work" }, wantErr: "workDir"},
		{name: "no origin flag", mutate: func(e *ToolEntry) { e.OriginFlag = "" }, wantErr: "originFlag"},
		{name: "no storage", mutate: func(e *ToolEntry) { e.Storage = "" }, wantErr: "storage"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := testToolCatalog(t)
			if tc.mutate != nil {
				e := c.Catalog["marimo"]
				tc.mutate(&e)
				c.Catalog["marimo"] = e
			}
			s := testToolSession()
			s.Tool = orDefault(tc.tool, s.Tool)
			s.Size = orDefault(tc.size, s.Size)
			_, err := c.Resolve(s)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Resolve err = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestToolCatalogResolve_KeyTooLongForAVolumeLabel(t *testing.T) {
	c := testToolCatalog(t)
	long := strings.Repeat("a", 42)
	c.Catalog[long] = c.Catalog["marimo"]
	s := testToolSession()
	s.Tool = long
	if _, err := c.Resolve(s); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("Resolve err = %v, want a too-long key error", err)
	}
	c.Catalog[long[:41]] = c.Catalog["marimo"]
	s.Tool = long[:41]
	if _, err := c.Resolve(s); err != nil {
		t.Errorf("Resolve with a 41-character key: %v", err)
	}
}

func TestToolVolumeName(t *testing.T) {
	a1 := ToolVolumeName("marimo", "user-a")
	a2 := ToolVolumeName("marimo", "user-a")
	b := ToolVolumeName("marimo", "user-b")
	other := ToolVolumeName("jupyter", "user-a")
	if a1 != a2 {
		t.Errorf("same user and tool got %q and %q, want one volume", a1, a2)
	}
	if a1 == b {
		t.Errorf("different users share volume %q", a1)
	}
	if a1 == other {
		t.Errorf("different tools share volume %q", a1)
	}
	if !strings.HasPrefix(a1, "tool-marimo-") || len(a1) != len("tool-marimo-")+16 {
		t.Errorf("ToolVolumeName = %q, want tool-marimo-<16 hex>", a1)
	}
	if strings.Contains(a1, "user") {
		t.Errorf("volume name %q carries the subject", a1)
	}
}

// Two sessions of one user and tool mount one volume; another user's
// session mounts a different one.
func TestRenderToolPod_SharesVolumePerUserAndTool(t *testing.T) {
	c := testToolCatalog(t)
	claim := func(s ToolSessionSpec) any {
		pod := asJSON(t, RenderToolPod(s, resolveTest(t, c, s), testToolPodContext))
		return at(t, pod, "spec", "volumes", 0, "persistentVolumeClaim", "claimName")
	}
	first := testToolSession()
	second := testToolSession()
	second.ID = "zyxwvutsrqponmlkjihgfedcba"
	other := testToolSession()
	other.OwnerSub = "someone-else"

	if claim(first) != claim(second) {
		t.Errorf("sessions of one user mount %v and %v, want one volume", claim(first), claim(second))
	}
	if claim(first) == claim(other) {
		t.Errorf("sessions of two users both mount %v", claim(first))
	}
}

func TestRenderToolPod(t *testing.T) {
	s := testToolSession()
	pod := asJSON(t, RenderToolPod(s, resolveTest(t, testToolCatalog(t), s), testToolPodContext))
	volume := ToolVolumeName("marimo", testToolOwner)

	wantMeta := map[string]any{
		"name":      "t-" + testToolSessionID,
		"namespace": testToolNamespace,
		"labels": map[string]any{
			"app": "tool-session", "managed-by": "platform-agent",
			"tool-session-id": testToolSessionID, "tool": "marimo", "tool-volume": volume,
		},
		"annotations": map[string]any{"allodium.dev/tool-owner-sub": testToolOwner},
	}
	if got := at(t, pod, "metadata"); !reflect.DeepEqual(got, wantMeta) {
		t.Errorf("metadata = %v\nwant %v", got, wantMeta)
	}

	spec := at(t, pod, "spec")
	for key, want := range map[string]any{
		"automountServiceAccountToken": false,
		"enableServiceLinks":           false,
		"restartPolicy":                "Always",
		"securityContext": map[string]any{
			"runAsNonRoot":   true,
			"runAsUser":      float64(1000),
			"fsGroup":        float64(1000),
			"seccompProfile": map[string]any{"type": "RuntimeDefault"},
		},
		"volumes": []any{
			map[string]any{"name": "work", "persistentVolumeClaim": map[string]any{"claimName": volume}},
			map[string]any{"name": "tmp", "emptyDir": map[string]any{}},
			map[string]any{"name": "home", "emptyDir": map[string]any{}},
		},
	} {
		if got := at(t, spec, key); !reflect.DeepEqual(got, want) {
			t.Errorf("spec.%s = %v, want %v", key, got, want)
		}
	}

	containers := at(t, spec, "containers").([]any)
	if len(containers) != 1 {
		t.Fatalf("containers = %d, want 1", len(containers))
	}
	ctr := containers[0]
	for key, want := range map[string]any{
		"image":           testToolImage,
		"imagePullPolicy": "IfNotPresent",
		"args":            []any{"--allow-origins", "https://t-" + testToolSessionID + "." + testToolsDomain},
		"env": []any{
			map[string]any{"name": "FORWARDED_ALLOW_IPS", "value": "*"},
			map[string]any{"name": "HOME", "value": "/home/tool"},
			map[string]any{"name": "ALPHA", "value": "first"},
			map[string]any{"name": "WORKERS", "value": "2"},
			map[string]any{"name": "ZED", "value": "last"},
		},
		"ports": []any{map[string]any{"name": "http", "containerPort": float64(2718), "protocol": "TCP"}},
		"readinessProbe": map[string]any{
			"httpGet":       map[string]any{"path": "/health", "port": "http"},
			"periodSeconds": float64(1),
		},
		"resources": map[string]any{
			"requests": map[string]any{"cpu": "250m", "memory": "512Mi"},
			"limits":   map[string]any{"memory": "2Gi"},
		},
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": false,
			"capabilities":             map[string]any{"drop": []any{"ALL"}},
			"readOnlyRootFilesystem":   true,
		},
		"volumeMounts": []any{
			map[string]any{"name": "work", "mountPath": "/home/user/work"},
			map[string]any{"name": "tmp", "mountPath": "/tmp"},
			map[string]any{"name": "home", "mountPath": "/home/tool"},
		},
	} {
		if got := at(t, ctr, key); !reflect.DeepEqual(got, want) {
			t.Errorf("container %s = %v\nwant %v", key, got, want)
		}
	}
}

// A session's pod pulls its images with the agent's pull secrets, so a tool
// served from a mirror that needs credentials starts. Without any, the pod
// has no imagePullSecrets key at all.
func TestRenderToolPod_ImagePullSecrets(t *testing.T) {
	s := testToolSession()
	tool := resolveTest(t, testToolCatalog(t), s)

	c := testToolPodContext
	c.ImagePullSecrets = []string{"mirror-pull", "other-pull"}
	want := []any{map[string]any{"name": "mirror-pull"}, map[string]any{"name": "other-pull"}}
	if got := at(t, asJSON(t, RenderToolPod(s, tool, c)), "spec", "imagePullSecrets"); !reflect.DeepEqual(got, want) {
		t.Errorf("spec.imagePullSecrets = %v, want %v", got, want)
	}

	for name, names := range map[string][]string{"unset": nil, "empty": {}} {
		c := testToolPodContext
		c.ImagePullSecrets = names
		spec := at(t, asJSON(t, RenderToolPod(s, tool, c)), "spec").(map[string]any)
		if v, ok := spec["imagePullSecrets"]; ok {
			t.Errorf("%s: spec.imagePullSecrets = %v, want no key", name, v)
		}
	}
}

// A writable root filesystem needs no scratch volumes or HOME override, and
// a tool without a trusted-proxies variable gets none.
func TestRenderToolPod_WritableRootAndNoTrustedProxies(t *testing.T) {
	c := testToolCatalog(t)
	e := c.Catalog["marimo"]
	e.ReadOnlyRootFilesystem = false
	e.TrustedProxies = ToolTrustedProxies{}
	e.Env = nil
	e.ImagePullPolicy = "Always"
	c.Catalog["marimo"] = e
	s := testToolSession()
	s.Size = "medium"
	pod := asJSON(t, RenderToolPod(s, resolveTest(t, c, s), testToolPodContext))

	if got := at(t, pod, "spec", "volumes").([]any); len(got) != 1 {
		t.Errorf("volumes = %v, want the work volume alone", got)
	}
	ctr := at(t, pod, "spec", "containers", 0)
	if got := at(t, ctr, "volumeMounts").([]any); len(got) != 1 {
		t.Errorf("volumeMounts = %v, want the work volume alone", got)
	}
	if got := at(t, ctr, "env").([]any); len(got) != 0 {
		t.Errorf("env = %v, want none", got)
	}
	if got := at(t, ctr, "securityContext", "readOnlyRootFilesystem"); got != false {
		t.Errorf("readOnlyRootFilesystem = %v, want false", got)
	}
	if got := at(t, ctr, "imagePullPolicy"); got != "Always" {
		t.Errorf("imagePullPolicy = %v, want Always", got)
	}
	want := map[string]any{"requests": map[string]any{"cpu": "1", "memory": "2Gi"}, "limits": map[string]any{"memory": "4Gi"}}
	if got := at(t, ctr, "resources"); !reflect.DeepEqual(got, want) {
		t.Errorf("resources = %v, want %v", got, want)
	}
}

func TestRenderToolService(t *testing.T) {
	s := testToolSession()
	svc := asJSON(t, RenderToolService(s, resolveTest(t, testToolCatalog(t), s), testToolNamespace))
	want := map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata": map[string]any{
			"name":      "t-" + testToolSessionID,
			"namespace": testToolNamespace,
			"labels": map[string]any{
				"app": "tool-session", "managed-by": "platform-agent",
				"tool-session-id": testToolSessionID, "tool": "marimo",
				"tool-volume": ToolVolumeName("marimo", testToolOwner),
			},
			"annotations": map[string]any{"allodium.dev/tool-owner-sub": testToolOwner},
		},
		"spec": map[string]any{
			"type":     "ClusterIP",
			"ports":    []any{map[string]any{"name": "http", "port": float64(2718), "targetPort": "http", "protocol": "TCP"}},
			"selector": map[string]any{"app": "tool-session", "tool-session-id": testToolSessionID},
		},
	}
	if !reflect.DeepEqual(svc, want) {
		t.Errorf("service = %v\nwant %v", svc, want)
	}
}

func TestRenderToolVolumeClaim(t *testing.T) {
	s := testToolSession()
	c := testToolCatalog(t)
	pvc := asJSON(t, RenderToolVolumeClaim(s, resolveTest(t, c, s), testToolNamespace))
	want := map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata": map[string]any{
			"name":      ToolVolumeName("marimo", testToolOwner),
			"namespace": testToolNamespace,
			"labels":    map[string]any{"app": "tool-session", "managed-by": "platform-agent", "tool": "marimo"},
		},
		"spec": map[string]any{
			"accessModes":      []any{"ReadWriteOnce"},
			"resources":        map[string]any{"requests": map[string]any{"storage": "5Gi"}},
			"storageClassName": "fast",
		},
	}
	if !reflect.DeepEqual(pvc, want) {
		t.Errorf("pvc = %v\nwant %v", pvc, want)
	}

	c.StorageClassName = ""
	pvc = asJSON(t, RenderToolVolumeClaim(s, resolveTest(t, c, s), testToolNamespace))
	if _, set := at(t, pvc, "spec").(map[string]any)["storageClassName"]; set {
		t.Error("storageClassName is set with none configured; want the cluster default")
	}
}

// The owner's subject is only ever in the owner annotation of the pod and
// the Service, and the identity container's env when the tool has one
// (TestRenderToolPod_IdentitySubjectOnlyInIdentityEnv): never in a name or
// label, and nowhere on the volume.
func TestRenderTool_SubjectOnlyInOwnerAnnotation(t *testing.T) {
	s := testToolSession()
	r := resolveTest(t, testToolCatalog(t), s)
	for name, obj := range map[string]map[string]any{
		"pod":     RenderToolPod(s, r, testToolPodContext),
		"service": RenderToolService(s, r, testToolNamespace),
		"pvc":     RenderToolVolumeClaim(s, r, testToolNamespace),
	} {
		j := asJSON(t, obj)
		delete(at(t, j, "metadata").(map[string]any), "annotations")
		b, _ := json.Marshal(j)
		if strings.Contains(string(b), testToolOwner) {
			t.Errorf("%s carries the subject outside the owner annotation: %s", name, b)
		}
	}
}

// testIdentityCatalogJSON is TOOL_CATALOG with kernel settings and a tool
// that has an identity, as the agent chart renders them.
const testKernelTokenURL = "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token"

const testIdentityCatalogJSON = `{
  "kernel": {
    "tokenURL": "` + testKernelTokenURL + `",
    "gatewayAddress": "ingress-nginx-controller.ingress-nginx.svc.cluster.local:443",
    "gatewayCAConfigMap": "gateway-ca"
  },
  "catalog": {
    "marimo": {
      "image": "` + testToolImage + `",
      "port": 2718,
      "identity": {
        "command": ["python", "-m", "allodium_kernel.identity"],
        "port": 8091,
        "signerPort": 8092,
        "activityPort": 8093,
        "runAsUser": 1001,
        "resources": {"requests": {"cpu": "10m", "memory": "48Mi"}, "limits": {"memory": 96}}
      }
    }
  }
}`

func TestParseToolCatalog_Identity(t *testing.T) {
	c, err := ParseToolCatalog(testIdentityCatalogJSON)
	if err != nil {
		t.Fatalf("ParseToolCatalog: %v", err)
	}
	wantKernel := ToolKernel{
		TokenURL:           testKernelTokenURL,
		GatewayAddress:     "ingress-nginx-controller.ingress-nginx.svc.cluster.local:443",
		GatewayCAConfigMap: "gateway-ca",
	}
	if c.Kernel != wantKernel {
		t.Errorf("Kernel = %+v, want %+v", c.Kernel, wantKernel)
	}
	want := &ToolIdentity{
		Command: []string{"python", "-m", "allodium_kernel.identity"},
		Port:    8091, SignerPort: 8092, ActivityPort: 8093, RunAsUser: 1001,
		Resources: ToolSize{Requests: ToolResources{CPU: "10m", Memory: "48Mi"}, Limits: ToolResources{Memory: "96"}},
	}
	if got := c.Catalog["marimo"].Identity; !reflect.DeepEqual(got, want) {
		t.Errorf("Identity = %+v, want %+v", got, want)
	}
}

// testIdentityCatalog is the default test catalog with the kernel settings
// and identity of testIdentityCatalogJSON.
func testIdentityCatalog(t *testing.T) ToolCatalog {
	t.Helper()
	parsed, err := ParseToolCatalog(testIdentityCatalogJSON)
	if err != nil {
		t.Fatalf("ParseToolCatalog: %v", err)
	}
	c := testToolCatalog(t)
	c.Kernel = parsed.Kernel
	e := c.Catalog["marimo"]
	e.Identity = parsed.Catalog["marimo"].Identity
	c.Catalog["marimo"] = e
	return c
}

func TestToolCatalogResolve_Identity(t *testing.T) {
	c := testIdentityCatalog(t)
	r := resolveTest(t, c, testToolSession())
	if r.Kernel != c.Kernel {
		t.Errorf("Resolve kernel = %+v, want the catalog's %+v", r.Kernel, c.Kernel)
	}
	if r.Entry.Identity == nil || r.Entry.Identity.Port != 8091 {
		t.Errorf("Resolve identity = %+v", r.Entry.Identity)
	}
}

// Kernel settings are optional past the token URL, and are not checked at
// all for a tool without an identity, which does not use them.
func TestToolCatalogResolve_KernelOptionalParts(t *testing.T) {
	c := testIdentityCatalog(t)
	c.Kernel.GatewayAddress, c.Kernel.GatewayCAConfigMap = "", ""
	resolveTest(t, c, testToolSession())

	c = testToolCatalog(t)
	c.Kernel = ToolKernel{TokenURL: "not a url", GatewayAddress: "nope", GatewayCAConfigMap: "Not_A_Name"}
	resolveTest(t, c, testToolSession())
}

func TestToolCatalogResolve_IdentityErrors(t *testing.T) {
	cases := []struct {
		name     string
		identity func(*ToolIdentity)
		kernel   func(*ToolKernel)
		wantErr  string
	}{
		{name: "no command", identity: func(i *ToolIdentity) { i.Command = nil }, wantErr: "identity: command is required"},
		{name: "no port", identity: func(i *ToolIdentity) { i.Port = 0 }, wantErr: "identity: port 0 is out of range"},
		{name: "port too large", identity: func(i *ToolIdentity) { i.Port = 70000 }, wantErr: "identity: port 70000 is out of range"},
		{name: "no signer port", identity: func(i *ToolIdentity) { i.SignerPort = 0 }, wantErr: "identity: signerPort 0 is out of range"},
		{name: "signer port too large", identity: func(i *ToolIdentity) { i.SignerPort = 65536 }, wantErr: "identity: signerPort 65536 is out of range"},
		{name: "port is the signer port", identity: func(i *ToolIdentity) { i.SignerPort = i.Port }, wantErr: "must all differ"},
		{name: "port is the tool's", identity: func(i *ToolIdentity) { i.Port = 2718 }, wantErr: "must all differ"},
		{name: "signer port is the tool's", identity: func(i *ToolIdentity) { i.SignerPort = 2718 }, wantErr: "must all differ"},
		{name: "no activity port", identity: func(i *ToolIdentity) { i.ActivityPort = 0 }, wantErr: "identity: activityPort 0 is out of range"},
		{name: "activity port too large", identity: func(i *ToolIdentity) { i.ActivityPort = 65536 }, wantErr: "identity: activityPort 65536 is out of range"},
		{name: "activity port is the port", identity: func(i *ToolIdentity) { i.ActivityPort = i.Port }, wantErr: "must all differ"},
		{name: "activity port is the signer port", identity: func(i *ToolIdentity) { i.ActivityPort = i.SignerPort }, wantErr: "must all differ"},
		{name: "activity port is the tool's", identity: func(i *ToolIdentity) { i.ActivityPort = 2718 }, wantErr: "must all differ"},
		{name: "root user", identity: func(i *ToolIdentity) { i.RunAsUser = 0 }, wantErr: "identity: runAsUser must be a non-root UID"},
		{name: "the tool's user", identity: func(i *ToolIdentity) { i.RunAsUser = 1000 }, wantErr: "identity: runAsUser 1000 is the tool's"},
		{name: "no token URL", kernel: func(k *ToolKernel) { k.TokenURL = "" }, wantErr: `kernel: tokenURL ""`},
		{name: "relative token URL", kernel: func(k *ToolKernel) { k.TokenURL = "/token" }, wantErr: "kernel: tokenURL"},
		{name: "token URL without a host", kernel: func(k *ToolKernel) { k.TokenURL = "https:///token" }, wantErr: "kernel: tokenURL"},
		{name: "plaintext http token URL", kernel: func(k *ToolKernel) { k.TokenURL = "http://gateway-idp:9194/token" }, wantErr: "kernel: tokenURL"},
		{name: "token URL of another scheme", kernel: func(k *ToolKernel) { k.TokenURL = "ftp://issuer-jwks/oauth/token" }, wantErr: "kernel: tokenURL"},
		{name: "unparseable token URL", kernel: func(k *ToolKernel) { k.TokenURL = "https://bad host/%zz" }, wantErr: "kernel: tokenURL"},
		{name: "gateway address without a port", kernel: func(k *ToolKernel) { k.GatewayAddress = "ingress.example" }, wantErr: "kernel: gatewayAddress"},
		{name: "gateway address without a host", kernel: func(k *ToolKernel) { k.GatewayAddress = ":443" }, wantErr: "kernel: gatewayAddress"},
		{name: "gateway address with a bad port", kernel: func(k *ToolKernel) { k.GatewayAddress = "ingress.example:https" }, wantErr: "kernel: gatewayAddress"},
		{name: "gateway address with a port out of range", kernel: func(k *ToolKernel) { k.GatewayAddress = "ingress.example:0" }, wantErr: "kernel: gatewayAddress"},
		{name: "CA ConfigMap not DNS-1123", kernel: func(k *ToolKernel) { k.GatewayCAConfigMap = "Gateway_CA" }, wantErr: "kernel: gatewayCAConfigMap"},
		{name: "CA ConfigMap too long", kernel: func(k *ToolKernel) { k.GatewayCAConfigMap = strings.Repeat("a", 254) }, wantErr: "kernel: gatewayCAConfigMap"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := testIdentityCatalog(t)
			e := c.Catalog["marimo"]
			id := *e.Identity
			if tc.identity != nil {
				tc.identity(&id)
			}
			e.Identity = &id
			c.Catalog["marimo"] = e
			if tc.kernel != nil {
				tc.kernel(&c.Kernel)
			}
			_, err := c.Resolve(testToolSession())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Resolve err = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

// A 253-character ConfigMap name is the longest Kubernetes accepts.
func TestToolCatalogResolve_LongestCAConfigMap(t *testing.T) {
	c := testIdentityCatalog(t)
	c.Kernel.GatewayCAConfigMap = strings.Repeat("a", 253)
	resolveTest(t, c, testToolSession())
}

func TestRenderToolPod_Identity(t *testing.T) {
	s := testToolSession()
	pod := asJSON(t, RenderToolPod(s, resolveTest(t, testIdentityCatalog(t), s), testToolPodContext))
	volume := ToolVolumeName("marimo", testToolOwner)
	origin := "https://t-" + testToolSessionID + "." + testToolsDomain

	wantVolumes := []any{
		map[string]any{"name": "work", "persistentVolumeClaim": map[string]any{"claimName": volume}},
		map[string]any{"name": "tmp", "emptyDir": map[string]any{}},
		map[string]any{"name": "home", "emptyDir": map[string]any{}},
		map[string]any{"name": "identity-state", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "1Mi"}},
		map[string]any{"name": "gateway-ca", "configMap": map[string]any{
			"name":  "gateway-ca",
			"items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}},
		}},
	}
	if got := at(t, pod, "spec", "volumes"); !reflect.DeepEqual(got, wantVolumes) {
		t.Errorf("volumes = %v\nwant %v", got, wantVolumes)
	}
	// The pod's own user stays the tool's: only the identity container runs
	// as the identity's user.
	if got := at(t, pod, "spec", "securityContext", "runAsUser"); got != float64(1000) {
		t.Errorf("pod runAsUser = %v, want the tool's 1000", got)
	}

	containers := at(t, pod, "spec", "containers").([]any)
	if len(containers) != 2 {
		t.Fatalf("containers = %d, want the tool and its identity", len(containers))
	}
	tool := containers[0]
	for key, want := range map[string]any{
		"name": "tool",
		"env": []any{
			map[string]any{"name": "FORWARDED_ALLOW_IPS", "value": "*"},
			map[string]any{"name": "HOME", "value": "/home/tool"},
			map[string]any{"name": "ALLODIUM_KERNEL_SIGNER_URL", "value": "http://127.0.0.1:8092"},
			map[string]any{"name": "ALLODIUM_GATEWAY_DOMAIN", "value": testToolDomain},
			map[string]any{"name": "ALLODIUM_GATEWAY_ADDRESS", "value": "ingress-nginx-controller.ingress-nginx.svc.cluster.local:443"},
			map[string]any{"name": "ALLODIUM_GATEWAY_CA_FILE", "value": "/etc/allodium/gateway-ca/ca.crt"},
			map[string]any{"name": "ALPHA", "value": "first"},
			map[string]any{"name": "WORKERS", "value": "2"},
			map[string]any{"name": "ZED", "value": "last"},
		},
		"volumeMounts": []any{
			map[string]any{"name": "work", "mountPath": "/home/user/work"},
			map[string]any{"name": "tmp", "mountPath": "/tmp"},
			map[string]any{"name": "home", "mountPath": "/home/tool"},
			map[string]any{"name": "gateway-ca", "mountPath": "/etc/allodium/gateway-ca", "readOnly": true},
		},
		"ports": []any{map[string]any{"name": "http", "containerPort": float64(2718), "protocol": "TCP"}},
	} {
		if got := at(t, tool, key); !reflect.DeepEqual(got, want) {
			t.Errorf("tool container %s = %v\nwant %v", key, got, want)
		}
	}

	wantIdentity := map[string]any{
		"name":            "identity",
		"image":           testToolImage,
		"imagePullPolicy": "IfNotPresent",
		"command":         []any{"python", "-m", "allodium_kernel.identity"},
		"env": []any{
			map[string]any{"name": "ALLODIUM_IDENTITY_PORT", "value": "8091"},
			map[string]any{"name": "ALLODIUM_SIGNER_PORT", "value": "8092"},
			map[string]any{"name": "ALLODIUM_IDENTITY_STATE_DIR", "value": "/var/run/allodium/identity"},
			map[string]any{"name": "ALLODIUM_OWNER_SUB", "value": testToolOwner},
			map[string]any{"name": "ALLODIUM_TOOL_ORIGIN", "value": origin},
			map[string]any{"name": "ALLODIUM_GATEWAY_DOMAIN", "value": testToolDomain},
			map[string]any{"name": "ALLODIUM_KERNEL_CLIENT_ID", "value": "dataplane-kernel-ws-1"},
			map[string]any{"name": "ALLODIUM_KERNEL_SCOPE", "value": "allodium-dataplane"},
			map[string]any{"name": "ALLODIUM_KERNEL_REDIRECT_URI", "value": "https://tools-callback." + testToolsDomain + "/" + testToolSessionID},
			map[string]any{"name": "ALLODIUM_IDP_AUTH_ENDPOINT", "value": "https://idp.example.com/realms/acme/oauth/authorize"},
			map[string]any{"name": "ALLODIUM_IDP_TOKEN_ENDPOINT", "value": testKernelTokenURL},
			map[string]any{"name": "ALLODIUM_IDP_TOKEN_URL", "value": testKernelTokenURL},
			map[string]any{"name": "ALLODIUM_ACTIVITY_PORT", "value": "8093"},
			map[string]any{"name": "ALLODIUM_TOOL_PORT", "value": "2718"},
		},
		"ports": []any{
			map[string]any{"name": "identity", "containerPort": float64(8091), "protocol": "TCP"},
			map[string]any{"name": "activity", "containerPort": float64(8093), "protocol": "TCP"},
		},
		"readinessProbe": map[string]any{
			"httpGet":       map[string]any{"path": "/_allodium/kernel/healthz", "port": "identity"},
			"periodSeconds": float64(1),
		},
		"resources": map[string]any{
			"requests": map[string]any{"cpu": "10m", "memory": "48Mi"},
			"limits":   map[string]any{"memory": "96"},
		},
		"securityContext": map[string]any{
			"runAsUser":                float64(1001),
			"runAsNonRoot":             true,
			"allowPrivilegeEscalation": false,
			"capabilities":             map[string]any{"drop": []any{"ALL"}},
			"readOnlyRootFilesystem":   true,
		},
		"volumeMounts": []any{map[string]any{"name": "identity-state", "mountPath": "/var/run/allodium/identity"}},
	}
	if got := containers[1]; !reflect.DeepEqual(got, wantIdentity) {
		t.Errorf("identity container = %v\nwant %v", got, wantIdentity)
	}
}

// Without a gateway address or CA the kernel gets neither variable and no
// CA is mounted; the identity container's root stays read-only even when the
// tool's is writable, and the catalog's env still comes last.
func TestRenderToolPod_IdentityWithoutGatewayAddressOrCA(t *testing.T) {
	c := testIdentityCatalog(t)
	c.Kernel.GatewayAddress = ""
	c.Kernel.GatewayCAConfigMap = ""
	e := c.Catalog["marimo"]
	e.ReadOnlyRootFilesystem = false
	e.TrustedProxies = ToolTrustedProxies{}
	e.Env = map[string]ToolValue{"ALLODIUM_GATEWAY_DOMAIN": "overridden"}
	c.Catalog["marimo"] = e
	s := testToolSession()
	pod := asJSON(t, RenderToolPod(s, resolveTest(t, c, s), testToolPodContext))

	wantVolumes := []any{
		map[string]any{"name": "work", "persistentVolumeClaim": map[string]any{"claimName": ToolVolumeName("marimo", testToolOwner)}},
		map[string]any{"name": "identity-state", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "1Mi"}},
	}
	if got := at(t, pod, "spec", "volumes"); !reflect.DeepEqual(got, wantVolumes) {
		t.Errorf("volumes = %v\nwant %v", got, wantVolumes)
	}
	tool := at(t, pod, "spec", "containers", 0)
	wantEnv := []any{
		map[string]any{"name": "ALLODIUM_KERNEL_SIGNER_URL", "value": "http://127.0.0.1:8092"},
		map[string]any{"name": "ALLODIUM_GATEWAY_DOMAIN", "value": testToolDomain},
		map[string]any{"name": "ALLODIUM_GATEWAY_DOMAIN", "value": "overridden"},
	}
	if got := at(t, tool, "env"); !reflect.DeepEqual(got, wantEnv) {
		t.Errorf("tool env = %v\nwant %v", got, wantEnv)
	}
	wantMounts := []any{map[string]any{"name": "work", "mountPath": "/home/user/work"}}
	if got := at(t, tool, "volumeMounts"); !reflect.DeepEqual(got, wantMounts) {
		t.Errorf("tool volumeMounts = %v\nwant %v", got, wantMounts)
	}
	if got := at(t, pod, "spec", "containers", 1, "securityContext", "readOnlyRootFilesystem"); got != true {
		t.Errorf("identity readOnlyRootFilesystem = %v, want true", got)
	}
}

// Only the identity container mounts its state: the tool, which runs the
// user's code, cannot reach the key or the refresh token through the
// filesystem.
func TestRenderToolPod_IdentityStateOnlyInIdentity(t *testing.T) {
	s := testToolSession()
	pod := asJSON(t, RenderToolPod(s, resolveTest(t, testIdentityCatalog(t), s), testToolPodContext))
	for i, ctr := range at(t, pod, "spec", "containers").([]any) {
		name := at(t, ctr, "name")
		for _, m := range at(t, ctr, "volumeMounts").([]any) {
			mounted := at(t, m, "name") == "identity-state"
			if mounted != (name == "identity") {
				t.Errorf("container %d (%v) mounts %v", i, name, m)
			}
		}
	}
}

// With an identity the subject is also in the identity container's env,
// which signs only that user in, and still never in the tool container, a
// name or a label.
func TestRenderToolPod_IdentitySubjectOnlyInIdentityEnv(t *testing.T) {
	s := testToolSession()
	pod := asJSON(t, RenderToolPod(s, resolveTest(t, testIdentityCatalog(t), s), testToolPodContext))
	delete(at(t, pod, "metadata").(map[string]any), "annotations")
	identity := at(t, pod, "spec", "containers", 1).(map[string]any)
	env := identity["env"].([]any)
	if got := at(t, env, 3, "value"); got != testToolOwner {
		t.Fatalf("ALLODIUM_OWNER_SUB = %v, want the owner", got)
	}
	identity["env"] = append(append([]any{}, env[:3]...), env[4:]...)
	b, _ := json.Marshal(pod)
	if strings.Contains(string(b), testToolOwner) {
		t.Errorf("pod carries the subject outside the owner annotation and ALLODIUM_OWNER_SUB: %s", b)
	}
}

func TestToolIssuerAuthorizeEndpoint(t *testing.T) {
	for _, issuer := range []string{"https://login.lakehouse.example.com", "https://login.lakehouse.example.com/"} {
		if got, want := toolIssuerAuthorizeEndpoint(issuer), "https://login.lakehouse.example.com/oauth/authorize"; got != want {
			t.Errorf("toolIssuerAuthorizeEndpoint(%q) = %q, want %q", issuer, got, want)
		}
	}
}

func TestRenderToolPod_IssuerCAMountedOnlyInIdentity(t *testing.T) {
	s := testToolSession()
	ctx := testToolPodContext
	ctx.Issuer = "https://login.lakehouse.example.com"
	ctx.IssuerCASecretName = "issuer-jwks-ca"
	pod := asJSON(t, RenderToolPod(s, resolveTest(t, testIdentityCatalog(t), s), ctx))

	volumes := at(t, pod, "spec", "volumes").([]any)
	foundVol := false
	for _, v := range volumes {
		if at(t, v, "name") == "issuer-jwks-ca" {
			foundVol = true
			want := map[string]any{
				"secretName": "issuer-jwks-ca",
				"items":      []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}},
			}
			if got := at(t, v, "secret"); !reflect.DeepEqual(got, want) {
				t.Errorf("issuer-jwks-ca secret volume = %v, want %v", got, want)
			}
		}
	}
	if !foundVol {
		t.Fatal("issuer-jwks-ca volume not found")
	}

	toolMounts := at(t, pod, "spec", "containers", 0, "volumeMounts").([]any)
	for _, m := range toolMounts {
		if at(t, m, "name") == "issuer-jwks-ca" {
			t.Fatal("tool container must not mount issuer-jwks-ca")
		}
	}

	idMounts := at(t, pod, "spec", "containers", 1, "volumeMounts").([]any)
	wantMount := map[string]any{"name": "issuer-jwks-ca", "mountPath": "/etc/allodium/issuer-jwks-ca", "readOnly": true}
	mounted := false
	for _, m := range idMounts {
		if reflect.DeepEqual(m, wantMount) {
			mounted = true
		}
	}
	if !mounted {
		t.Errorf("identity volumeMounts = %v, want %v", idMounts, wantMount)
	}

	idEnv := at(t, pod, "spec", "containers", 1, "env").([]any)
	wantCAEnv := map[string]any{"name": "ALLODIUM_IDP_CA_FILE", "value": "/etc/allodium/issuer-jwks-ca/ca.crt"}
	hasCAEnv := false
	for _, e := range idEnv {
		if reflect.DeepEqual(e, wantCAEnv) {
			hasCAEnv = true
		}
	}
	if !hasCAEnv {
		t.Errorf("identity env missing %v: %v", wantCAEnv, idEnv)
	}
}

func TestRenderToolService_Identity(t *testing.T) {
	s := testToolSession()
	svc := asJSON(t, RenderToolService(s, resolveTest(t, testIdentityCatalog(t), s), testToolNamespace))
	want := []any{
		map[string]any{"name": "http", "port": float64(2718), "targetPort": "http", "protocol": "TCP"},
		map[string]any{"name": "identity", "port": float64(8091), "targetPort": "identity", "protocol": "TCP"},
	}
	if got := at(t, svc, "spec", "ports"); !reflect.DeepEqual(got, want) {
		t.Errorf("service ports = %v\nwant %v", got, want)
	}
}

// The activity port is on the pod and never on the Service, by name or by
// number: the gateway routes the browser from Services, and only the agent
// may read a session's activity.
func TestRenderToolService_NoActivityPort(t *testing.T) {
	s := testToolSession()
	r := resolveTest(t, testIdentityCatalog(t), s)
	pod := asJSON(t, RenderToolPod(s, r, testToolPodContext))
	if got := at(t, pod, "spec", "containers", 1, "ports", 1, "name"); got != ToolActivityPortName {
		t.Fatalf("identity container's second port = %v, want %q", got, ToolActivityPortName)
	}
	svc := asJSON(t, RenderToolService(s, r, testToolNamespace))
	for _, p := range at(t, svc, "spec", "ports").([]any) {
		if at(t, p, "name") == ToolActivityPortName || at(t, p, "targetPort") == ToolActivityPortName ||
			at(t, p, "port") == float64(r.Entry.Identity.ActivityPort) {
			t.Errorf("service exposes the activity port: %v", p)
		}
	}
}
