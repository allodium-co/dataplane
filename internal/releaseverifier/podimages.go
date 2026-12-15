package releaseverifier

import (
	"github.com/allodium-co/contract/release"
)

type PodTemplate struct {
	Namespace string
	Component string
	Images    []string
}

var podTemplatePaths = map[resourceKey][]string{
	{apiVersion: "apps/v1", kind: "Deployment"}:  {"spec", "template"},
	{apiVersion: "apps/v1", kind: "StatefulSet"}: {"spec", "template"},
	{apiVersion: "apps/v1", kind: "DaemonSet"}:   {"spec", "template"},
	{apiVersion: "batch/v1", kind: "Job"}:        {"spec", "template"},
	{apiVersion: "batch/v1", kind: "CronJob"}:    {"spec", "jobTemplate", "spec", "template"},
}

func RenderedPodTemplate(obj RenderedObject) (PodTemplate, bool) {
	path, ok := podTemplatePaths[resourceKey{apiVersion: obj.APIVersion, kind: obj.Kind}]
	if !ok {
		return PodTemplate{}, false
	}
	template := nestedMap(obj.Object, path...)
	if template == nil {
		return PodTemplate{}, false
	}
	return PodTemplate{
		Namespace: obj.Namespace,
		Component: PodComponent(stringEntries(nestedMap(template, "metadata", "labels"))),
		Images:    podSpecImages(mapValue(template, "spec")),
	}, true
}

func nestedMap(m map[string]any, path ...string) map[string]any {
	for _, key := range path {
		m = mapValue(m, key)
	}
	return m
}

func stringEntries(m map[string]any) map[string]string {
	out := make(map[string]string, len(m))
	for k := range m {
		out[k] = stringValue(m, k)
	}
	return out
}

func podSpecImages(podSpec map[string]any) []string {
	var images []string
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		containers, _ := podSpec[field].([]any)
		for _, container := range containers {
			spec, _ := container.(map[string]any)
			if image := stringValue(spec, "image"); image != "" {
				images = append(images, image)
			}
		}
	}
	return images
}

func ManifestDigests(manifest release.Manifest) map[string]bool {
	digests := make(map[string]bool)
	for _, comp := range manifest.Components {
		for _, img := range comp.Images {
			if digest, ok := ExtractImageIDDigest(string(img.Digest)); ok {
				digests[digest] = true
			}
		}
	}
	return digests
}

func mergeRenderedPodDigests(allow map[string][]string, rendered []RenderedObject, manifest release.Manifest) {
	listed := ManifestDigests(manifest)
	for _, obj := range rendered {
		if template, ok := RenderedPodTemplate(obj); ok {
			mergePodTemplateDigests(allow, template, listed)
		}
	}
}

func mergePodTemplateDigests(allow map[string][]string, template PodTemplate, listed map[string]bool) {
	key := AllowListKey(template.Namespace, template.Component)
	for _, image := range template.Images {
		if digest, ok := ExtractImageDigest(image); ok && listed[digest] {
			allow[key] = addUniqueDigest(allow[key], digest)
		}
	}
}
