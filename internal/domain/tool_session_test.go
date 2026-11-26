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
	testToolImage     = "ghcr.io/example/marimo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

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
		pod := asJSON(t, RenderToolPod(s, resolveTest(t, c, s), testToolNamespace, testToolDomain))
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
	pod := asJSON(t, RenderToolPod(s, resolveTest(t, testToolCatalog(t), s), testToolNamespace, testToolDomain))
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
		"args":            []any{"--allow-origins", "https://t-" + testToolSessionID + "." + testToolDomain},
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
	pod := asJSON(t, RenderToolPod(s, resolveTest(t, c, s), testToolNamespace, testToolDomain))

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
// the Service: never in a name or label, and nowhere on the volume.
func TestRenderTool_SubjectOnlyInOwnerAnnotation(t *testing.T) {
	s := testToolSession()
	r := resolveTest(t, testToolCatalog(t), s)
	for name, obj := range map[string]map[string]any{
		"pod":     RenderToolPod(s, r, testToolNamespace, testToolDomain),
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
