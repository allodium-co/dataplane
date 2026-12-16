package releaseverifier

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
)

const (
	defaultChartPrefix        = "charts"
	defaultFirstPartyRegistry = "ghcr.io/allodium-co/dataplane"
	maxChartBytes             = 16 << 20
)

var (
	ErrChartDigestMismatch = errors.New("chart archive digest does not match manifest")
	ErrChartFetch          = errors.New("fetch chart archive")

	errInvalidChartPath    = errors.New("invalid chart path")
	errChartDirUnavailable = errors.New("chart directory unavailable")
)

type ChartSource interface {
	FetchChart(ctx context.Context, chart release.Chart) ([]byte, error)
}

type RepoChartSource struct {
	repo   releasetrust.Repository
	prefix string
}

func NewRepoChartSource(repo releasetrust.Repository, prefix string) *RepoChartSource {
	clean := strings.Trim(prefix, "/")
	if clean == "" {
		clean = defaultChartPrefix
	}
	return &RepoChartSource{
		repo:   repo,
		prefix: clean,
	}
}

func (s *RepoChartSource) FetchChart(ctx context.Context, chart release.Chart) ([]byte, error) {
	if s.repo == nil {
		return nil, fmt.Errorf("%w: repository is nil", ErrChartFetch)
	}
	relPath, err := ChartArchivePath(s.prefix, chart)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChartFetch, err)
	}
	raw, err := s.repo.Fetch(ctx, relPath, maxChartBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrChartFetch, relPath, err)
	}
	return raw, nil
}

type DirChartSource struct {
	dir string
}

func NewDirChartSource(dir string) *DirChartSource {
	return &DirChartSource{dir: dir}
}

func (s *DirChartSource) FetchChart(ctx context.Context, chart release.Chart) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	filename, err := chartArchiveFilename(chart)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChartFetch, err)
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrChartFetch, errChartDirUnavailable, err)
	}
	defer func() { _ = root.Close() }()
	return readRootBounded(root, filename, maxChartBytes)
}

func readRootBounded(root *os.Root, filename string, limit int64) ([]byte, error) {
	f, err := root.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrChartFetch, filename, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrChartFetch, filename, err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%w: %w: %s exceeds %d bytes", ErrChartFetch, releasetrust.ErrResponseTooLarge, filename, limit)
	}
	return raw, nil
}

func ChartArchivePath(prefix string, chart release.Chart) (string, error) {
	filename, err := chartArchiveFilename(chart)
	if err != nil {
		return "", err
	}
	cleanPrefix := strings.Trim(prefix, "/")
	if cleanPrefix == "" {
		cleanPrefix = defaultChartPrefix
	}
	if !validChartPrefix(cleanPrefix) {
		return "", fmt.Errorf("%w: invalid chart prefix %q", errInvalidChartPath, prefix)
	}
	return cleanPrefix + "/" + filename, nil
}

func chartArchiveFilename(chart release.Chart) (string, error) {
	if !validChartPathSegment(chart.Name) {
		return "", fmt.Errorf("%w: invalid chart name %q", errInvalidChartPath, chart.Name)
	}
	if !validChartPathSegment(chart.Version) {
		return "", fmt.Errorf("%w: invalid chart version %q", errInvalidChartPath, chart.Version)
	}
	return chart.Name + "-" + chart.Version + ".tgz", nil
}

func validChartPrefix(prefix string) bool {
	for _, seg := range strings.Split(prefix, "/") {
		if !validChartPathSegment(seg) {
			return false
		}
	}
	return true
}

func validChartPathSegment(s string) bool {
	if s == "" || s == "." || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
		return false
	}
	return strings.IndexFunc(s, isControlOrSpace) < 0
}

func isControlOrSpace(r rune) bool {
	return unicode.IsControl(r) || unicode.IsSpace(r)
}

type RenderedObject struct {
	Component  string
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	Object     map[string]any
	RawYAML    string
}

type RenderOptions struct {
	DefaultValues   map[string]any
	ComponentValues map[string]map[string]any
	InstallConfig   *installconfig.Config
	ImageRegistry   string
	NamespaceMap    map[string]string
	KubeVersion     string
}

func VerifyChartBytes(chart release.Chart, raw []byte) error {
	got := release.DigestBytes(raw)
	if got != chart.Digest {
		return fmt.Errorf("%w: %s@%s got %s, manifest requires %s", ErrChartDigestMismatch, chart.Name, chart.Version, got, chart.Digest)
	}
	return nil
}

func RenderChartArchive(
	componentName, releaseName, namespace string,
	chart release.Chart,
	raw []byte,
	vals map[string]any,
	kubeVersion string,
) ([]RenderedObject, error) {
	if err := VerifyChartBytes(chart, raw); err != nil {
		return nil, err
	}
	rendered, err := renderArchiveFiles(releaseName, namespace, raw, vals, kubeVersion)
	if err != nil {
		return nil, err
	}
	return parseRenderedFiles(componentName, namespace, rendered)
}

func renderArchiveFiles(
	releaseName, namespace string,
	raw []byte,
	vals map[string]any,
	kubeVersion string,
) (map[string]string, error) {
	ch, err := loader.LoadArchive(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("load chart archive: %w", err)
	}
	coalesced, err := prepareChartValues(ch, vals)
	if err != nil {
		return nil, err
	}
	caps, err := staticCapabilities(kubeVersion)
	if err != nil {
		return nil, err
	}
	renderVals, err := chartutil.ToRenderValues(ch, coalesced, chartutil.ReleaseOptions{
		Name:      releaseName,
		Namespace: namespace,
		IsInstall: true,
	}, caps)
	if err != nil {
		return nil, fmt.Errorf("build render values: %w", err)
	}
	var eng engine.Engine
	files, err := eng.Render(ch, renderVals)
	if err != nil {
		return nil, fmt.Errorf("render chart templates: %w", err)
	}
	return files, nil
}

func prepareChartValues(ch *chart.Chart, vals map[string]any) (chartutil.Values, error) {
	inputVals := mergeMaps(nil, vals)
	if err := chartutil.ProcessDependenciesWithMerge(ch, inputVals); err != nil {
		return nil, fmt.Errorf("process chart dependencies: %w", err)
	}
	coalesced, err := chartutil.CoalesceValues(ch, inputVals)
	if err != nil {
		return nil, fmt.Errorf("coalesce chart values: %w", err)
	}
	if err := chartutil.ValidateAgainstSchema(ch, coalesced); err != nil {
		return nil, fmt.Errorf("validate chart values: %w", err)
	}
	return coalesced, nil
}

func staticCapabilities(kubeVersion string) (*chartutil.Capabilities, error) {
	caps := chartutil.DefaultCapabilities.Copy()
	if kubeVersion == "" {
		return caps, nil
	}
	kv, err := chartutil.ParseKubeVersion(kubeVersion)
	if err != nil {
		return nil, fmt.Errorf("parse kubernetes version %q: %w", kubeVersion, err)
	}
	caps.KubeVersion = *kv
	return caps, nil
}

func parseRenderedFiles(componentName, namespace string, files map[string]string) ([]RenderedObject, error) {
	var objects []RenderedObject
	for _, key := range slices.Sorted(maps.Keys(files)) {
		content := files[key]
		if shouldSkipTemplate(key, content) {
			continue
		}
		parsed, err := decodeYAMLDocuments(componentName, namespace, key, content)
		if err != nil {
			return nil, err
		}
		objects = append(objects, parsed...)
	}
	sortRenderedObjects(objects)
	return objects, nil
}

func shouldSkipTemplate(name, content string) bool {
	if strings.TrimSpace(content) == "" {
		return true
	}
	if strings.HasSuffix(name, "NOTES.txt") {
		return true
	}
	return strings.Contains(name, "/tests/")
}

func decodeYAMLDocuments(componentName, namespace, templateName, content string) ([]RenderedObject, error) {
	dec := yaml.NewDecoder(strings.NewReader(content))
	var out []RenderedObject
	for {
		var doc any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", templateName, err)
		}
		obj, ok, err := buildRenderedObject(componentName, namespace, doc)
		if err != nil {
			return nil, fmt.Errorf("normalize %s: %w", templateName, err)
		}
		if ok {
			out = append(out, obj)
		}
	}
}

func buildRenderedObject(componentName, defaultNamespace string, doc any) (RenderedObject, bool, error) {
	obj, ok, err := normalizeDocument(doc)
	if err != nil || !ok {
		return RenderedObject{}, false, err
	}
	apiVersion := stringValue(obj, "apiVersion")
	kind := stringValue(obj, "kind")
	if apiVersion == "" || kind == "" || isHelmHook(obj) {
		return RenderedObject{}, false, nil
	}
	ns, name := resolveObjectMeta(obj, kind, defaultNamespace)
	rawYAML, err := yaml.Marshal(obj)
	if err != nil {
		return RenderedObject{}, false, err
	}
	return RenderedObject{
		Component:  componentName,
		APIVersion: apiVersion,
		Kind:       kind,
		Namespace:  ns,
		Name:       name,
		Object:     obj,
		RawYAML:    strings.TrimSpace(string(rawYAML)),
	}, true, nil
}

func normalizeDocument(doc any) (map[string]any, bool, error) {
	m, ok := doc.(map[string]any)
	if !ok || len(m) == 0 {
		return nil, false, nil
	}
	rawJSON, err := json.Marshal(m)
	if err != nil {
		return nil, false, err
	}
	var out map[string]any
	if err := json.Unmarshal(rawJSON, &out); err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func isHelmHook(obj map[string]any) bool {
	meta := mapValue(obj, "metadata")
	ann := mapValue(meta, "annotations")
	return stringValue(ann, "helm.sh/hook") != ""
}

func resolveObjectMeta(obj map[string]any, kind, defaultNamespace string) (string, string) {
	meta := mapValue(obj, "metadata")
	if meta == nil {
		return "", ""
	}
	name := stringValue(meta, "name")
	ns := stringValue(meta, "namespace")
	if ns == "" && defaultNamespace != "" && !isClusterScopedKind(kind) {
		ns = defaultNamespace
		meta["namespace"] = ns
	}
	return ns, name
}

var clusterScopedKinds = map[string]bool{
	"ClusterRole":                      true,
	"ClusterRoleBinding":               true,
	"CustomResourceDefinition":         true,
	"IngressClass":                     true,
	"MutatingWebhookConfiguration":     true,
	"Namespace":                        true,
	"PersistentVolume":                 true,
	"PriorityClass":                    true,
	"StorageClass":                     true,
	"ValidatingAdmissionPolicy":        true,
	"ValidatingAdmissionPolicyBinding": true,
	"ValidatingWebhookConfiguration":   true,
}

func isClusterScopedKind(kind string) bool {
	return clusterScopedKinds[kind]
}

func RenderManifest(
	ctx context.Context,
	manifest release.Manifest,
	source ChartSource,
	opts RenderOptions,
) ([]RenderedObject, error) {
	if source == nil {
		return nil, errors.New("chart source is required")
	}
	if err := ValidateManifestNamespaces(manifest, opts.NamespaceMap); err != nil {
		return nil, err
	}
	manifestImages := BuildManifestImages(manifest, opts.ImageRegistry)
	var all []RenderedObject
	for _, comp := range manifest.Components {
		if comp.Chart == nil {
			continue
		}
		objs, err := renderManifestComponent(ctx, comp, manifestImages, source, opts)
		if err != nil {
			return nil, err
		}
		all = append(all, objs...)
	}
	sortRenderedObjects(all)
	return all, nil
}

func BuildManifestImages(manifest release.Manifest, firstPartyRegistry string) map[string]any {
	registry := strings.TrimRight(strings.TrimSpace(firstPartyRegistry), "/")
	if registry == "" {
		registry = defaultFirstPartyRegistry
	}
	out := make(map[string]any)
	for _, comp := range manifest.Components {
		for _, img := range comp.Images {
			repo := manifestImageRepo(img, registry)
			digest := string(img.Digest)
			out[img.Name] = map[string]any{
				"ref":        repo + "@" + digest,
				"repository": repo,
				"digest":     digest,
			}
		}
	}
	return out
}

func manifestImageRepo(img release.Image, firstPartyRegistry string) string {
	if img.Origin == release.OriginThirdParty && img.Upstream != "" {
		return stripImageTag(img.Upstream)
	}
	return firstPartyRegistry + "/" + img.Name
}

func stripImageTag(ref string) string {
	if idx := strings.Index(ref, "@"); idx >= 0 {
		ref = ref[:idx]
	}
	lastSlash := strings.LastIndex(ref, "/")
	if colon := strings.LastIndex(ref, ":"); colon > lastSlash {
		return ref[:colon]
	}
	return ref
}

func renderManifestComponent(
	ctx context.Context,
	comp release.Component,
	manifestImages map[string]any,
	source ChartSource,
	opts RenderOptions,
) ([]RenderedObject, error) {
	ns, err := ResolveComponentNamespace(comp.Namespace, opts.NamespaceMap)
	if err != nil {
		return nil, fmt.Errorf("component %s: %w", comp.Name, err)
	}
	raw, err := source.FetchChart(ctx, *comp.Chart)
	if err != nil {
		return nil, fmt.Errorf("component %s: %w", comp.Name, err)
	}
	vals, err := buildComponentRenderValues(comp.Name, manifestImages, opts)
	if err != nil {
		return nil, fmt.Errorf("component %s: %w", comp.Name, err)
	}
	releaseName := cmp.Or(comp.Chart.Name, comp.Name)
	objs, err := RenderChartArchive(comp.Name, releaseName, ns, *comp.Chart, raw, vals, opts.KubeVersion)
	if err != nil {
		return nil, fmt.Errorf("component %s: %w", comp.Name, err)
	}
	return objs, nil
}

func buildComponentRenderValues(
	componentName string,
	manifestImages map[string]any,
	opts RenderOptions,
) (map[string]any, error) {
	vals := mergeMaps(opts.DefaultValues, opts.ComponentValues[componentName])
	if opts.InstallConfig != nil {
		installVals, err := opts.InstallConfig.ToRenderValues()
		if err != nil {
			return nil, err
		}
		vals = mergeMaps(vals, installVals)
	}
	if len(manifestImages) > 0 {
		vals = applyManifestImages(vals, manifestImages)
	}
	return vals, nil
}

func applyManifestImages(vals, manifestImages map[string]any) map[string]any {
	out := mergeMaps(vals, nil)
	out["images"] = mergeMaps(manifestImages, nil)
	global := mergeMaps(mapValue(out, "global"), nil)
	global["images"] = mergeMaps(manifestImages, nil)
	out["global"] = global
	return out
}

func mergeMaps(base, override map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(override))
	for k, v := range base {
		out[k] = cloneValue(v)
	}
	for k, v := range override {
		if overMap, ok := v.(map[string]any); ok {
			if baseMap, ok := out[k].(map[string]any); ok {
				out[k] = mergeMaps(baseMap, overMap)
				continue
			}
		}
		out[k] = cloneValue(v)
	}
	return out
}

func cloneValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return mergeMaps(typed, nil)
	case []any:
		cp := make([]any, len(typed))
		for i, elem := range typed {
			cp[i] = cloneValue(elem)
		}
		return cp
	default:
		return v
	}
}

func sortRenderedObjects(objects []RenderedObject) {
	slices.SortFunc(objects, func(a, b RenderedObject) int {
		return cmp.Or(
			cmp.Compare(a.Component, b.Component),
			cmp.Compare(a.Namespace, b.Namespace),
			cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.APIVersion, b.APIVersion),
		)
	})
}

func FormatRenderedYAML(objects []RenderedObject) string {
	parts := make([]string, 0, len(objects))
	for _, obj := range objects {
		if trimmed := strings.TrimSpace(obj.RawYAML); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "\n---\n") + "\n"
}

func mapValue(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	sub, _ := m[key].(map[string]any)
	return sub
}

func stringValue(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
