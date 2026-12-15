package releaseapplier

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const maxNamedObjects = 3

var embeddedDigestPattern = regexp.MustCompile(`@(sha256:[0-9A-Za-z]+)`)

type plannedRelease struct {
	verifiedRelease
	objects []releaseverifier.RenderedObject
}

func (s *session) render(ctx context.Context, manifest release.Manifest) ([]releaseverifier.RenderedObject, error) {
	opts := s.cfg.Render
	facts := s.facts.Config
	opts.InstallConfig = &facts
	objects, err := releaseverifier.RenderManifest(ctx, manifest, s.deps.Charts, opts)
	if err != nil {
		return nil, blocked(renderRefusalReason(err), "render release %s: %v", manifest.Version, err)
	}
	return objects, nil
}

func renderRefusalReason(err error) string {
	switch {
	case errors.Is(err, releaseverifier.ErrUnmappedNamespace):
		return string(releasetrust.ReasonUnmappedNamespace)
	case errors.Is(err, releaseverifier.ErrChartDigestMismatch):
		return string(releasetrust.ReasonTampered)
	case errors.Is(err, releaseverifier.ErrChartFetch):
		return string(releasetrust.ReasonRepositoryUnavailable)
	default:
		return ReasonRenderFailed
	}
}

func (s *session) preflight(ctx context.Context, plan plannedRelease) error {
	if err := s.checkObjects(plan); err != nil {
		return err
	}
	if err := checkStepCoverage(plan.manifest, plan.objects); err != nil {
		return err
	}
	if err := s.checkImages(ctx, plan); err != nil {
		return err
	}
	return s.checkAdopted(ctx, plan.objects)
}

func (s *session) checkObjects(plan plannedRelease) error {
	if len(plan.objects) == 0 {
		return blocked(ReasonObjectRefused, "release %s renders no objects", plan.manifest.Version)
	}
	namespaces, err := s.componentNamespaces(plan.manifest)
	if err != nil {
		return err
	}
	seen := make(map[objectKey]struct{}, len(plan.objects))
	for _, obj := range plan.objects {
		key := renderedKey(obj)
		if problem := s.objectProblem(obj, namespaces[obj.Component]); problem != "" {
			return blocked(ReasonObjectRefused, "%s (component %s): %s", key, obj.Component, problem)
		}
		if _, duplicate := seen[key]; duplicate {
			return blocked(ReasonObjectRefused, "%s is rendered more than once", key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func (s *session) componentNamespaces(manifest release.Manifest) (map[string]string, error) {
	out := make(map[string]string, len(manifest.Components))
	for _, comp := range manifest.Components {
		ns, err := releaseverifier.ResolveComponentNamespace(comp.Namespace, s.cfg.Render.NamespaceMap)
		if err != nil {
			return nil, blocked(string(releasetrust.ReasonUnmappedNamespace), "component %s: %v", comp.Name, err)
		}
		out[comp.Name] = ns
	}
	return out, nil
}

func (s *session) objectProblem(obj releaseverifier.RenderedObject, wantNamespace string) string {
	switch {
	case !isWritable(obj.APIVersion, obj.Kind):
		return fmt.Sprintf("kind %s %s may not be written by the applier", obj.APIVersion, obj.Kind)
	case obj.Name == "":
		return "object has no name"
	case obj.Namespace == s.cfg.Namespace:
		return "object targets the updater namespace"
	case wantNamespace == "" || obj.Namespace != wantNamespace:
		return fmt.Sprintf("object is outside its component's namespace %q", wantNamespace)
	case obj.Name == s.cfg.InstallConfigName || obj.Name == installconfig.ConfigMapName:
		return "the name is reserved for the install facts"
	default:
		return ""
	}
}

type componentJob struct {
	component string
	job       string
}

func checkStepCoverage(manifest release.Manifest, objects []releaseverifier.RenderedObject) error {
	jobSteps := make(map[componentJob]int)
	applied := make(map[string]bool)
	for _, step := range manifest.Steps {
		switch step.Kind {
		case release.StepJob:
			jobSteps[componentJob{component: step.Component, job: step.Job}]++
		case release.StepApply:
			applied[step.Component] = true
		}
	}
	if err := checkRenderedCovered(objects, jobSteps, applied); err != nil {
		return err
	}
	return checkMigrationsRendered(manifest.Migrations, objects)
}

func checkRenderedCovered(objects []releaseverifier.RenderedObject, jobSteps map[componentJob]int, applied map[string]bool) error {
	for _, obj := range objects {
		if !applied[obj.Component] {
			return blocked(ReasonObjectRefused, "%s: component %s has no apply step", renderedKey(obj), obj.Component)
		}
		if obj.Kind != jobType.kind {
			continue
		}
		if count := jobSteps[componentJob{component: obj.Component, job: obj.Name}]; count != 1 {
			return blocked(ReasonObjectRefused, "%s is named by %d job steps, want exactly 1", renderedKey(obj), count)
		}
	}
	return nil
}

func checkMigrationsRendered(migrations []release.Migration, objects []releaseverifier.RenderedObject) error {
	for _, migration := range migrations {
		if _, found := findJob(objects, migration.Component, migration.Job); !found {
			return blocked(ReasonObjectRefused, "migration %s names Job %s, which component %s does not render", migration.ID, migration.Job, migration.Component)
		}
	}
	return nil
}

func findJob(objects []releaseverifier.RenderedObject, component, name string) (releaseverifier.RenderedObject, bool) {
	i := slices.IndexFunc(objects, func(obj releaseverifier.RenderedObject) bool {
		return obj.Kind == jobType.kind && obj.Component == component && obj.Name == name
	})
	if i < 0 {
		return releaseverifier.RenderedObject{}, false
	}
	return objects[i], true
}

type imagePolicy struct {
	manifest map[string]bool
	allow    releaseverifier.ImageAllowListSpec
}

func (s *session) checkImages(ctx context.Context, plan plannedRelease) error {
	policy := imagePolicy{manifest: releaseverifier.ManifestDigests(plan.manifest)}
	for _, obj := range plan.objects {
		if problem := policy.referenceProblem(obj); problem != "" {
			return blocked(ReasonObjectRefused, "%s: %s", renderedKey(obj), problem)
		}
	}
	allow, _, err := s.deps.AllowList.Get(ctx)
	if err != nil {
		return fmt.Errorf("read image allow-list: %w", err)
	}
	policy.allow = allow
	for _, obj := range plan.objects {
		if problem := policy.allowListProblem(obj); problem != "" {
			return blocked(ReasonImageNotAllowed, "%s: %s", renderedKey(obj), problem)
		}
	}
	return nil
}

func (p imagePolicy) referenceProblem(obj releaseverifier.RenderedObject) string {
	if unlisted := p.firstUnlistedReference(obj.Object); unlisted != "" {
		return fmt.Sprintf("image digest %s is not listed in the release manifest", unlisted)
	}
	if !runsPods(renderedKey(obj)) {
		return ""
	}
	template, _ := releaseverifier.RenderedPodTemplate(obj)
	if len(template.Images) == 0 {
		return "pod template has no containers"
	}
	for _, image := range append(podSpecReferences(obj.Object), template.Images...) {
		if _, pinned := releaseverifier.ExtractImageDigest(image); !pinned {
			return fmt.Sprintf("image %q is not pinned by a sha256 digest", image)
		}
	}
	return ""
}

func runsPods(key objectKey) bool {
	return slices.Contains([]resourceType{deploymentType, statefulSetType, jobType, cronJobType}, key.resource())
}

func podSpecReferences(value any) []string {
	var references []string
	switch typed := value.(type) {
	case []any:
		for _, entry := range typed {
			references = append(references, podSpecReferences(entry)...)
		}
	case map[string]any:
		references = append(references, ownReferences(typed)...)
		for _, entry := range typed {
			references = append(references, podSpecReferences(entry)...)
		}
	}
	return references
}

func ownReferences(podSpec map[string]any) []string {
	var references []string
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		for _, container := range items(podSpec, field) {
			references = append(references, text(container, "image"))
		}
	}
	for _, volume := range items(podSpec, "volumes") {
		if _, isImage := volume["image"]; isImage {
			references = append(references, text(volume, "image", "reference"))
		}
	}
	return references
}

func (p imagePolicy) firstUnlistedReference(value any) string {
	switch typed := value.(type) {
	case string:
		return p.unlistedInString(typed)
	case []any:
		for _, entry := range typed {
			if unlisted := p.firstUnlistedReference(entry); unlisted != "" {
				return unlisted
			}
		}
	case map[string]any:
		for key, entry := range typed {
			if unlisted := p.unlistedInString(key) + p.firstUnlistedReference(entry); unlisted != "" {
				return unlisted
			}
		}
	}
	return ""
}

func (p imagePolicy) unlistedInString(value string) string {
	for _, match := range embeddedDigestPattern.FindAllStringSubmatch(value, -1) {
		if !p.manifest[match[1]] {
			return match[1]
		}
	}
	return ""
}

func (p imagePolicy) allowListProblem(obj releaseverifier.RenderedObject) string {
	template, _ := releaseverifier.RenderedPodTemplate(obj)
	key := releaseverifier.AllowListKey(template.Namespace, template.Component)
	for _, image := range template.Images {
		digest, _ := releaseverifier.ExtractImageDigest(image)
		if !slices.Contains(p.allow.Components[key], digest) && !slices.Contains(p.allow.Extra, digest) {
			return fmt.Sprintf("image %s is not in the allow-list for %s", image, key)
		}
	}
	return ""
}

func (s *session) checkAdopted(ctx context.Context, objects []releaseverifier.RenderedObject) error {
	known := inventoryKeys(s.state.Status.Inventory)
	var foreign []string
	for _, obj := range objects {
		key := renderedKey(obj)
		live, found, err := s.getLive(ctx, key)
		if err != nil {
			return err
		}
		_, inInventory := known[key]
		if found && !isAdopted(live, inInventory) {
			foreign = append(foreign, key.String())
		}
	}
	if len(foreign) == 0 {
		return nil
	}
	named := strings.Join(foreign[:min(len(foreign), maxNamedObjects)], ", ")
	return blocked(ReasonNotAdopted, "%d existing object(s) are not managed by the updater: %s", len(foreign), named)
}

func isAdopted(live map[string]any, inInventory bool) bool {
	if isHelmOwned(live) {
		return inInventory && isUpdaterOwned(live)
	}
	return inInventory || isUpdaterOwned(live)
}
