package releasemanifest

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const DefaultFirstPartyRegistry = "ghcr.io/allodium-co/dataplane"

var (
	digestRefPattern = regexp.MustCompile(`^([^@\s]+)@(sha256:[0-9a-f]{64})$`)

	firstPartyImages = []string{"allodium-agent", "spark-connect", "marimo", "query-log", "issuer"}

	thirdPartyImages = map[string]string{
		"alpine/curl":                          "alpine-curl",
		"apache/polaris":                       "polaris",
		"apache/polaris-admin-tool":            "polaris-admin-tool",
		"busybox":                              "busybox",
		"envoyproxy/envoy":                     "envoy",
		"openpolicyagent/opa":                  "trino-opa",
		"otel/opentelemetry-collector-contrib": "otel-collector",
		"postgres":                             "postgres",
		"trinodb/trino":                        "trino",
		"valkey/valkey":                        "valkey",
	}
)

type ImageUse struct {
	Where string
	Ref   string
}

type NamedImage struct {
	Name       string
	Repository string
	Digest     release.Digest
	Origin     release.ImageOrigin
}

func (n NamedImage) Ref() string {
	return n.Repository + "@" + string(n.Digest)
}

func ClassifyImage(ref, firstPartyRegistry string) (NamedImage, error) {
	m := digestRefPattern.FindStringSubmatch(ref)
	if m == nil {
		return NamedImage{}, fmt.Errorf("image %q is not pinned by digest (want repository@sha256:<64 hex>)", ref)
	}
	repo, digest := m[1], release.Digest(m[2])
	if name, ok := strings.CutPrefix(repo, firstPartyRegistry+"/"); ok && slices.Contains(firstPartyImages, name) {
		return NamedImage{Name: name, Repository: repo, Digest: digest, Origin: release.OriginFirstParty}, nil
	}
	if name, ok := thirdPartyImages[repo]; ok {
		return NamedImage{Name: name, Repository: repo, Digest: digest, Origin: release.OriginThirdParty}, nil
	}
	return NamedImage{}, fmt.Errorf("image %q is neither a first-party image under %s nor a known third-party image", ref, firstPartyRegistry)
}

func CollectImages(objects []releaseverifier.RenderedObject, builtIn map[string]string) []ImageUse {
	var uses []ImageUse
	for _, obj := range objects {
		where := obj.Kind + "/" + obj.Name
		walkPodSpecs(obj.Object, func(spec map[string]any) {
			uses = append(uses, podSpecImages(where, spec, builtIn)...)
		})
	}
	return uses
}

func walkPodSpecs(node any, visit func(map[string]any)) {
	switch v := node.(type) {
	case map[string]any:
		if isPodSpec(v) {
			visit(v)
		}
		for _, child := range v {
			walkPodSpecs(child, visit)
		}
	case []any:
		for _, child := range v {
			walkPodSpecs(child, visit)
		}
	}
}

func isPodSpec(m map[string]any) bool {
	for _, key := range containerKeys {
		if _, ok := m[key].([]any); ok {
			return true
		}
	}
	return false
}

var containerKeys = []string{"initContainers", "containers", "ephemeralContainers"}

func podSpecImages(where string, spec map[string]any, builtIn map[string]string) []ImageUse {
	var uses []ImageUse
	for _, key := range containerKeys {
		list, _ := spec[key].([]any)
		for _, item := range list {
			c, _ := item.(map[string]any)
			uses = append(uses, containerImages(where, c, builtIn)...)
		}
	}
	return uses
}

func containerImages(where string, c map[string]any, builtIn map[string]string) []ImageUse {
	cw := fmt.Sprintf("%s container %v", where, c["name"])
	uses := []ImageUse{{Where: cw, Ref: stringField(c, "image")}}
	env, _ := c["env"].([]any)
	for _, item := range env {
		e, _ := item.(map[string]any)
		uses = append(uses, envImages(cw, e, builtIn)...)
	}
	return uses
}

func envImages(where string, e map[string]any, builtIn map[string]string) []ImageUse {
	name := stringField(e, "name")
	value := stringField(e, "value")
	switch {
	case name == "TOOL_CATALOG":
		return catalogImages(where, value)
	case !strings.HasSuffix(name, "_IMAGE"):
		return nil
	case value == "" && builtIn[name] != "":
		return []ImageUse{{Where: where + " env " + name + " (agent built-in default)", Ref: builtIn[name]}}
	default:
		return []ImageUse{{Where: where + " env " + name, Ref: value}}
	}
}

func catalogImages(where, raw string) []ImageUse {
	var catalog struct {
		Catalog map[string]struct {
			Image string `json:"image"`
		} `json:"catalog"`
	}
	if err := json.Unmarshal([]byte(raw), &catalog); err != nil {
		return []ImageUse{{Where: where + " env TOOL_CATALOG", Ref: "<invalid JSON>"}}
	}
	var uses []ImageUse
	for _, tool := range sortedKeys(catalog.Catalog) {
		if img := catalog.Catalog[tool].Image; img != "" {
			uses = append(uses, ImageUse{Where: where + " env TOOL_CATALOG ." + tool, Ref: img})
		}
	}
	return uses
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
