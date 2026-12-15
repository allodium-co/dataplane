package releaseverifier

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

func buildTestChartArchive(t *testing.T, name, version string, files map[string]string) ([]byte, release.Chart) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, rel := range slices.Sorted(maps.Keys(files)) {
		content := []byte(files[rel])
		hdr := &tar.Header{
			Name: name + "/" + rel,
			Mode: 0o644,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", rel, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("write tar body %s: %v", rel, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	raw := buf.Bytes()
	return raw, release.Chart{
		Name:    name,
		Version: version,
		Digest:  release.DigestBytes(raw),
	}
}

func standardChartFiles(name, version string) map[string]string {
	return map[string]string{
		"Chart.yaml": "apiVersion: v2\nname: " + name + "\nversion: " + version + "\n",
		"values.yaml": strings.Join([]string{
			"replicas: 2",
			"image:",
			"  repository: ghcr.io/allodium/app",
			"  tag: 1.0.0",
			"config:",
			"  mode: prod",
			"  extra: base",
			"args:",
			"  - --serve",
		}, "\n") + "\n",
		"templates/deployment.yaml": strings.Join([]string{
			"{{- $existing := lookup \"v1\" \"Secret\" .Release.Namespace \"missing-secret\" }}",
			"apiVersion: apps/v1",
			"kind: Deployment",
			"metadata:",
			"  name: {{ .Release.Name }}-web",
			"  labels:",
			"    app.kubernetes.io/name: {{ .Release.Name }}",
			"  annotations:",
			"    lookup-present: {{ if $existing }}yes{{ else }}no{{ end }}",
			"spec:",
			"  replicas: {{ .Values.replicas }}",
			"  template:",
			"    spec:",
			"      containers:",
			"        - name: app",
			"          image: {{ .Values.image.repository }}:{{ .Values.image.tag }}",
			"          args:",
			"{{- range .Values.args }}",
			"            - {{ . | quote }}",
			"{{- end }}",
		}, "\n") + "\n",
		"templates/configmap.yaml": strings.Join([]string{
			"---",
			"apiVersion: v1",
			"kind: ConfigMap",
			"metadata:",
			"  name: {{ .Release.Name }}-cfg",
			"data:",
			"  mode: {{ .Values.config.mode | quote }}",
			"  extra: {{ .Values.config.extra | quote }}",
			"---",
			"apiVersion: rbac.authorization.k8s.io/v1",
			"kind: ClusterRole",
			"metadata:",
			"  name: {{ .Release.Name }}-reader",
			"rules: []",
		}, "\n") + "\n",
		"templates/secret.yaml": strings.Join([]string{
			"apiVersion: v1",
			"kind: Secret",
			"metadata:",
			"  name: {{ .Release.Name }}-secret",
			"stringData:",
			"  key: val",
		}, "\n") + "\n",
		"templates/hook-job.yaml": strings.Join([]string{
			"apiVersion: batch/v1",
			"kind: Job",
			"metadata:",
			"  name: {{ .Release.Name }}-migrate",
			"  annotations:",
			"    helm.sh/hook: pre-upgrade",
			"spec:",
			"  template:",
			"    spec:",
			"      restartPolicy: Never",
			"      containers:",
			"        - name: migrate",
			"          image: busybox",
		}, "\n") + "\n",
		"templates/NOTES.txt": "Installed {{ .Release.Name }}\n",
		"templates/tests/test-connection.yaml": strings.Join([]string{
			"apiVersion: v1",
			"kind: Pod",
			"metadata:",
			"  name: {{ .Release.Name }}-test",
			"spec:",
			"  containers:",
			"    - name: test",
			"      image: busybox",
		}, "\n") + "\n",
	}
}

func TestRenderChartArchive_DeterministicAndHermetic(t *testing.T) {
	t.Parallel()

	raw, chart := buildTestChartArchive(t, "allodium-agent", "1.2.3", standardChartFiles("allodium-agent", "1.2.3"))
	vals := map[string]any{
		"replicas": 3,
		"image":    map[string]any{"tag": "2.0.0"},
	}

	objs1, err := RenderChartArchive("agent", "agent", "allodium-platform", chart, raw, vals, "1.30.0")
	if err != nil {
		t.Fatalf("first RenderChartArchive: %v", err)
	}
	objs2, err := RenderChartArchive("agent", "agent", "allodium-platform", chart, raw, vals, "1.30.0")
	if err != nil {
		t.Fatalf("second RenderChartArchive: %v", err)
	}

	yaml1 := FormatRenderedYAML(objs1)
	yaml2 := FormatRenderedYAML(objs2)
	if yaml1 == "" || yaml1 != yaml2 {
		t.Fatalf("rendered YAML is empty or non-deterministic:\n%s\n---\n%s", yaml1, yaml2)
	}

	var gotKeys []string
	for _, o := range objs1 {
		gotKeys = append(gotKeys, o.Kind+":"+o.Namespace+"/"+o.Name)
		if o.Kind == "Job" || o.Kind == "Pod" {
			t.Errorf("hook or test template should be skipped: %+v", o)
		}
		if o.Kind == "Deployment" {
			ann := mapValue(mapValue(o.Object, "metadata"), "annotations")
			if got := stringValue(ann, "lookup-present"); got != "no" {
				t.Errorf("lookup-present = %q, want no", got)
			}
		}
	}
	wantKeys := []string{
		"ClusterRole:/agent-reader",
		"ConfigMap:allodium-platform/agent-cfg",
		"Deployment:allodium-platform/agent-web",
		"Secret:allodium-platform/agent-secret",
	}
	if !slices.Equal(gotKeys, wantKeys) {
		t.Errorf("rendered objects = %v, want %v", gotKeys, wantKeys)
	}

	if _, err := RenderChartArchive("agent", "agent", "ns", chart, raw, nil, "not-a-version"); err == nil {
		t.Fatal("expected error for invalid kubeVersion, got nil")
	}
}

func TestRenderChartArchive_TamperedDigestRefused(t *testing.T) {
	t.Parallel()

	raw, chart := buildTestChartArchive(t, "allodium-agent", "1.2.3", standardChartFiles("allodium-agent", "1.2.3"))
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0xff

	_, err := RenderChartArchive("agent", "agent", "ns", chart, tampered, nil, "")
	if !errors.Is(err, ErrChartDigestMismatch) {
		t.Fatalf("err = %v, want ErrChartDigestMismatch", err)
	}
}

func TestRenderChartArchive_InvalidArchiveTemplateAndYAML(t *testing.T) {
	t.Parallel()

	t.Run("corrupt archive fails load", func(t *testing.T) {
		t.Parallel()
		raw := []byte("not-a-gzip-archive")
		chart := release.Chart{Name: "bad", Version: "1.0.0", Digest: release.DigestBytes(raw)}
		if _, err := RenderChartArchive("bad", "bad", "ns", chart, raw, nil, ""); err == nil {
			t.Fatal("expected archive load error, got nil")
		}
	})

	t.Run("broken template fails render", func(t *testing.T) {
		t.Parallel()
		raw, chart := buildTestChartArchive(t, "badtmpl", "1.0.0", map[string]string{
			"Chart.yaml":        "apiVersion: v2\nname: badtmpl\nversion: 1.0.0\n",
			"templates/cm.yaml": "apiVersion: v1\nkind: {{ .Values.missing.nested.field }}\n",
		})
		if _, err := RenderChartArchive("badtmpl", "badtmpl", "ns", chart, raw, nil, ""); err == nil {
			t.Fatal("expected template render error, got nil")
		}
	})

	t.Run("malformed rendered YAML fails decode", func(t *testing.T) {
		t.Parallel()
		raw, chart := buildTestChartArchive(t, "badyaml", "1.0.0", map[string]string{
			"Chart.yaml":        "apiVersion: v2\nname: badyaml\nversion: 1.0.0\n",
			"templates/cm.yaml": "apiVersion: [unclosed\n",
		})
		if _, err := RenderChartArchive("badyaml", "badyaml", "ns", chart, raw, nil, ""); err == nil {
			t.Fatal("expected YAML decode error, got nil")
		}
	})

	t.Run("empty and metadata-less docs skipped safely", func(t *testing.T) {
		t.Parallel()
		raw, chart := buildTestChartArchive(t, "sparse", "1.0.0", map[string]string{
			"Chart.yaml":             "apiVersion: v2\nname: sparse\nversion: 1.0.0\n",
			"templates/empty.yaml":   "   \n",
			"templates/partial.yaml": "foo: bar\n---\napiVersion: v1\nkind: ConfigMap\n",
		})
		objs, err := RenderChartArchive("sparse", "sparse", "ns", chart, raw, nil, "")
		if err != nil {
			t.Fatalf("RenderChartArchive: %v", err)
		}
		if len(objs) != 1 || objs[0].Name != "" {
			t.Errorf("objs = %+v, want 1 object with empty name", objs)
		}
	})
}

func TestChartArchivePathAndSources(t *testing.T) {
	t.Parallel()

	t.Run("ChartArchivePath valid and invalid", func(t *testing.T) {
		t.Parallel()
		got, err := ChartArchivePath("", release.Chart{Name: "agent", Version: "1.0.0"})
		if err != nil || got != "charts/agent-1.0.0.tgz" {
			t.Fatalf("ChartArchivePath = %q, %v", got, err)
		}
		got, err = ChartArchivePath("/custom/charts/", release.Chart{Name: "agent", Version: "1.0.0"})
		if err != nil || got != "custom/charts/agent-1.0.0.tgz" {
			t.Fatalf("ChartArchivePath custom = %q, %v", got, err)
		}

		badCases := []struct {
			prefix string
			chart  release.Chart
		}{
			{"charts", release.Chart{Name: "", Version: "1.0.0"}},
			{"charts", release.Chart{Name: "agent", Version: ""}},
			{"charts", release.Chart{Name: "../escape", Version: "1.0.0"}},
			{"charts", release.Chart{Name: "a/b", Version: "1.0.0"}},
			{"charts", release.Chart{Name: "agent", Version: "1.0\\0"}},
			{"charts", release.Chart{Name: "agent\n", Version: "1.0.0"}},
			{"../bad", release.Chart{Name: "agent", Version: "1.0.0"}},
		}
		for _, tc := range badCases {
			if _, err := ChartArchivePath(tc.prefix, tc.chart); err == nil {
				t.Errorf("expected error for prefix=%q chart=%+v", tc.prefix, tc.chart)
			}
		}
	})

	t.Run("RepoChartSource", func(t *testing.T) {
		t.Parallel()
		raw, chart := buildTestChartArchive(t, "agent", "1.0.0", standardChartFiles("agent", "1.0.0"))
		repo := releasetrust.NewFSRepository(fstest.MapFS{
			"charts/agent-1.0.0.tgz": &fstest.MapFile{Data: raw},
		})
		src := NewRepoChartSource(repo, "")
		got, err := src.FetchChart(context.Background(), chart)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("FetchChart = len %d, err %v", len(got), err)
		}
		if _, err := src.FetchChart(context.Background(), release.Chart{Name: "missing", Version: "1.0.0"}); !errors.Is(err, ErrChartFetch) {
			t.Errorf("missing chart err = %v, want ErrChartFetch", err)
		}
		if _, err := src.FetchChart(context.Background(), release.Chart{Name: "../bad", Version: "1.0.0"}); !errors.Is(err, ErrChartFetch) {
			t.Errorf("bad path err = %v, want ErrChartFetch", err)
		}
		nilSrc := NewRepoChartSource(nil, "charts")
		if _, err := nilSrc.FetchChart(context.Background(), chart); !errors.Is(err, ErrChartFetch) {
			t.Errorf("nil repo err = %v, want ErrChartFetch", err)
		}
	})

	t.Run("DirChartSource", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		raw, chart := buildTestChartArchive(t, "agent", "1.0.0", standardChartFiles("agent", "1.0.0"))
		if err := os.WriteFile(filepath.Join(dir, "agent-1.0.0.tgz"), raw, 0o600); err != nil {
			t.Fatalf("write chart: %v", err)
		}
		src := NewDirChartSource(dir)
		got, err := src.FetchChart(context.Background(), chart)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("FetchChart = len %d, err %v", len(got), err)
		}
		if _, err := src.FetchChart(context.Background(), release.Chart{Name: "missing", Version: "1.0.0"}); !errors.Is(err, ErrChartFetch) {
			t.Errorf("missing file err = %v, want ErrChartFetch", err)
		}
		if _, err := src.FetchChart(context.Background(), release.Chart{Name: "../escape", Version: "1.0.0"}); !errors.Is(err, ErrChartFetch) {
			t.Errorf("traversal err = %v, want ErrChartFetch", err)
		}
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := src.FetchChart(canceledCtx, chart); err == nil {
			t.Error("expected context cancellation error, got nil")
		}
		missingDir := NewDirChartSource(filepath.Join(dir, "does-not-exist"))
		if _, err := missingDir.FetchChart(context.Background(), chart); !errors.Is(err, ErrChartFetch) {
			t.Errorf("missing dir err = %v, want ErrChartFetch", err)
		}
	})
}

type countingChartSource struct {
	inner ChartSource
	calls int
}

func (c *countingChartSource) FetchChart(ctx context.Context, chart release.Chart) ([]byte, error) {
	c.calls++
	return c.inner.FetchChart(ctx, chart)
}

func TestRenderManifest(t *testing.T) {
	t.Parallel()

	rawA, chartA := buildTestChartArchive(t, "comp-a", "1.0.0", standardChartFiles("comp-a", "1.0.0"))
	rawB, chartB := buildTestChartArchive(t, "comp-b", "2.0.0", standardChartFiles("comp-b", "2.0.0"))
	repo := releasetrust.NewFSRepository(fstest.MapFS{
		"charts/comp-a-1.0.0.tgz": &fstest.MapFile{Data: rawA},
		"charts/comp-b-2.0.0.tgz": &fstest.MapFile{Data: rawB},
	})
	src := NewRepoChartSource(repo, "")

	manifest := release.Manifest{
		Components: []release.Component{
			{Name: "images-only", Namespace: NamespaceRoleStorage},
			{Name: "comp-b", Namespace: NamespaceRoleIssuer, Chart: &chartB},
			{Name: "comp-a", Namespace: NamespaceRoleCompute, Chart: &chartA},
		},
	}
	opts := RenderOptions{
		DefaultValues: map[string]any{
			"config": map[string]any{"mode": "staging"},
			"args":   []any{"--default"},
		},
		ComponentValues: map[string]map[string]any{
			"comp-a": {
				"config": map[string]any{"extra": "override"},
			},
		},
		NamespaceMap: map[string]string{
			NamespaceRoleIssuer:  "tenant-issuer",
			NamespaceRoleStorage: "tenant-storage",
			NamespaceRoleCompute: "tenant-a",
		},
	}

	objs, err := RenderManifest(context.Background(), manifest, src, opts)
	if err != nil {
		t.Fatalf("RenderManifest: %v", err)
	}
	if len(objs) == 0 {
		t.Fatal("expected rendered objects")
	}
	var foundCompAConfig, foundCompBDeploy bool
	for _, o := range objs {
		if o.Component == "comp-a" && o.Kind == "ConfigMap" {
			foundCompAConfig = true
			if o.Namespace != "tenant-a" {
				t.Errorf("comp-a namespace = %q, want tenant-a", o.Namespace)
			}
			data := mapValue(o.Object, "data")
			if stringValue(data, "mode") != "staging" || stringValue(data, "extra") != "override" {
				t.Errorf("comp-a config data = %+v", data)
			}
		}
		if o.Component == "comp-b" && o.Kind == "Deployment" {
			foundCompBDeploy = true
			if o.Namespace != "tenant-issuer" {
				t.Errorf("comp-b namespace = %q, want tenant-issuer", o.Namespace)
			}
		}
	}
	if !foundCompAConfig || !foundCompBDeploy {
		t.Fatalf("missing expected rendered components: a=%v b=%v", foundCompAConfig, foundCompBDeploy)
	}

	if FormatRenderedYAML(nil) != "" {
		t.Error("FormatRenderedYAML(nil) should be empty")
	}

	if _, err := RenderManifest(context.Background(), manifest, nil, opts); err == nil {
		t.Fatal("expected error for nil source, got nil")
	}

	counting := &countingChartSource{inner: src}
	unmappedManifest := release.Manifest{
		Components: []release.Component{
			{Name: "comp-a", Namespace: NamespaceRoleCompute, Chart: &chartA},
			{Name: "rogue", Namespace: "kube-system", Chart: &chartB},
		},
	}
	if _, err := RenderManifest(context.Background(), unmappedManifest, counting, opts); !errors.Is(err, ErrUnmappedNamespace) {
		t.Fatalf("unmapped manifest err = %v, want ErrUnmappedNamespace", err)
	}
	if counting.calls != 0 {
		t.Errorf("FetchChart called %d times for unmapped manifest, want 0", counting.calls)
	}
	if _, err := renderManifestComponent(context.Background(), release.Component{Name: "rogue", Namespace: "kube-system", Chart: &chartA}, nil, counting, opts); !errors.Is(err, ErrUnmappedNamespace) {
		t.Fatalf("renderManifestComponent unmapped err = %v, want ErrUnmappedNamespace", err)
	}
	if counting.calls != 0 {
		t.Errorf("FetchChart called %d times for unmapped component, want 0", counting.calls)
	}

	badChart := chartA
	badChart.Digest = release.DigestBytes([]byte("wrong"))
	badManifest := release.Manifest{
		Components: []release.Component{{Name: "comp-a", Namespace: NamespaceRoleCompute, Chart: &badChart}},
	}
	if _, err := RenderManifest(context.Background(), badManifest, src, opts); !errors.Is(err, ErrChartDigestMismatch) {
		t.Errorf("bad digest err = %v, want ErrChartDigestMismatch", err)
	}

	missingManifest := release.Manifest{
		Components: []release.Component{{Name: "missing", Namespace: NamespaceRoleCompute, Chart: &release.Chart{Name: "missing", Version: "1.0.0"}}},
	}
	if _, err := RenderManifest(context.Background(), missingManifest, src, opts); !errors.Is(err, ErrChartFetch) {
		t.Errorf("missing chart err = %v, want ErrChartFetch", err)
	}
}
