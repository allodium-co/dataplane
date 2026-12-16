package releaseapplier

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const podTemplateHashLabel = "pod-template-hash"

type runningContainer struct {
	allowListKey string
	name         string
	image        string
}

func (c runningContainer) problem() string {
	digest, pinned := releaseverifier.ExtractImageDigest(c.image)
	if !pinned {
		return fmt.Sprintf("container %s runs %s, which is not pinned by a digest; pin it and allow the digest in updater_extra_allowed_digests", c.name, c.image)
	}
	return fmt.Sprintf("container %s runs %s, which no signed release lists for it; updater_extra_allowed_digests can allow it", c.name, digest)
}

func (c runningContainer) isInVerifiedRelease(allow releaseverifier.ImageAllowListSpec) bool {
	digest, pinned := releaseverifier.ExtractImageDigest(c.image)
	return pinned && (slices.Contains(allow.Verified[c.allowListKey], digest) || slices.Contains(allow.Extra, digest))
}

func (s *session) listPods(ctx context.Context) (map[string][]map[string]any, error) {
	out := make(map[string][]map[string]any)
	for _, namespace := range slices.Compact(slices.Clone(s.platformNamespaces)) {
		pods, err := s.deps.Cluster.ListPods(ctx, namespace)
		if errors.Is(err, errListForbidden) {
			return nil, blocked(ReasonNotAdoptable, "the applier may not list pods in %s: it needs the right \"list\" on \"pods\" there to check the images that run", namespace)
		}
		if err != nil {
			return nil, err
		}
		out[namespace] = pods
	}
	return out, nil
}

func (s *session) imageProblems(ctx context.Context, obj releaseverifier.RenderedObject, live map[string]any, pods []map[string]any) ([]string, error) {
	foreign := containersNotOfTheRelease(obj, live, pods)
	if len(foreign) == 0 {
		return nil, nil
	}
	allow, _, err := s.deps.AllowList.Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("read image allow-list: %w", err)
	}
	var problems []string
	for _, container := range foreign {
		if problem := container.problem(); !container.isInVerifiedRelease(allow) && !slices.Contains(problems, problem) {
			problems = append(problems, problem)
		}
	}
	return problems, nil
}

func containersNotOfTheRelease(obj releaseverifier.RenderedObject, live map[string]any, pods []map[string]any) []runningContainer {
	rendered, _ := releaseverifier.RenderedPodTemplate(obj)
	released := make(map[string]bool, len(rendered.Images))
	for _, image := range rendered.Images {
		digest, _ := releaseverifier.ExtractImageDigest(image)
		released[digest] = true
	}
	return slices.DeleteFunc(runningContainers(renderedKey(obj), live, pods), func(container runningContainer) bool {
		digest, pinned := releaseverifier.ExtractImageDigest(container.image)
		return pinned && released[digest]
	})
}

func runningContainers(key objectKey, live map[string]any, pods []map[string]any) []runningContainer {
	out := containersOf(key.namespace, podTemplate(key, live))
	for _, pod := range pods {
		if isActive(pod) && isPodOf(pod, key, live) {
			out = append(out, containersOf(key.namespace, pod)...)
		}
	}
	return out
}

func podTemplate(key objectKey, live map[string]any) map[string]any {
	if key.resource() == cronJobType {
		return child(live, "spec", "jobTemplate", "spec", "template")
	}
	return child(live, "spec", "template")
}

func containersOf(namespace string, pod map[string]any) []runningContainer {
	labels := make(map[string]string)
	for label := range child(pod, "metadata", "labels") {
		labels[label] = text(pod, "metadata", "labels", label)
	}
	key := releaseverifier.AllowListKey(namespace, releaseverifier.PodComponent(labels))
	var out []runningContainer
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		for _, container := range items(pod, "spec", field) {
			out = append(out, runningContainer{allowListKey: key, name: text(container, "name"), image: text(container, "image")})
		}
	}
	return out
}

func isActive(pod map[string]any) bool {
	phase := text(pod, "status", "phase")
	return phase != "Succeeded" && phase != "Failed" && text(pod, "metadata", "deletionTimestamp") == ""
}

func isPodOf(pod map[string]any, key objectKey, live map[string]any) bool {
	owner := controllerOf(pod)
	switch key.resource() {
	case statefulSetType:
		return text(owner, "kind") == statefulSetType.kind && text(owner, "uid") == text(live, "metadata", "uid")
	case deploymentType:
		return isReplicaSetOf(owner, key.name, text(pod, "metadata", "labels", podTemplateHashLabel)) && isSelected(pod, live)
	default:
		return false
	}
}

func controllerOf(pod map[string]any) map[string]any {
	for _, owner := range items(pod, "metadata", "ownerReferences") {
		if controls, _ := owner["controller"].(bool); controls {
			return owner
		}
	}
	return nil
}

func isReplicaSetOf(owner map[string]any, deployment, templateHash string) bool {
	return templateHash != "" &&
		text(owner, "apiVersion") == deploymentType.apiVersion &&
		text(owner, "kind") == "ReplicaSet" &&
		text(owner, "name") == deployment+"-"+templateHash
}

func isSelected(pod, live map[string]any) bool {
	labels := child(pod, "metadata", "labels")
	for label, value := range child(live, "spec", "selector", "matchLabels") {
		if labels[label] != value {
			return false
		}
	}
	return true
}
