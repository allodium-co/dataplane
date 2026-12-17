package releaseapplier

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	maxNamedFields           = 3
	takeOverAttempts         = 5
	shortestTruncatedJobName = 62
	headlessClusterIP        = "None"
	beingDeleted             = "is being deleted"
)

var helmRevisionSuffix = regexp.MustCompile(`-r([0-9]+)$`)

type helmRelease struct {
	name      string
	namespace string
}

func (r helmRelease) owns(live map[string]any) bool {
	return r.name != "" &&
		text(live, "metadata", "annotations", helmReleaseAnnotation) == r.name &&
		text(live, "metadata", "annotations", helmNamespaceAnnotation) == r.namespace
}

func (s *session) helmReleases(manifest release.Manifest) (map[string]helmRelease, error) {
	namespaces, err := s.componentNamespaces(manifest)
	if err != nil {
		return nil, err
	}
	out := make(map[string]helmRelease, len(manifest.Components))
	for _, comp := range manifest.Components {
		if comp.Chart != nil {
			out[comp.Name] = helmRelease{name: cmp.Or(comp.Chart.Name, comp.Name), namespace: namespaces[comp.Name]}
		}
	}
	return out, nil
}

func (s *session) checkAdoption(ctx context.Context, plan *plannedRelease) error {
	releases, err := s.helmReleases(plan.manifest)
	if err != nil {
		return err
	}
	live, err := s.readRendered(ctx, plan.objects)
	if err != nil {
		return err
	}
	plan.helmReleases = releases
	plan.adopting = s.state.Status.Applied == nil && plan.isInstalledByHelm(live)
	if err := s.checkOwned(*plan, live); err != nil || !plan.adopting {
		return err
	}
	return s.checkNothingDiffers(ctx, *plan, live)
}

func (s *session) readRendered(ctx context.Context, objects []releaseverifier.RenderedObject) (map[objectKey]map[string]any, error) {
	out := make(map[objectKey]map[string]any, len(objects))
	for _, obj := range objects {
		key := renderedKey(obj)
		live, found, err := s.getLive(ctx, key)
		if err != nil {
			return nil, err
		}
		if found {
			out[key] = live
		}
	}
	return out, nil
}

func (p plannedRelease) isInstalledByHelm(live map[objectKey]map[string]any) bool {
	return slices.ContainsFunc(p.objects, func(obj releaseverifier.RenderedObject) bool {
		return p.helmReleases[obj.Component].owns(live[renderedKey(obj)])
	})
}

func (p plannedRelease) ownsDuringAdoption(obj releaseverifier.RenderedObject, live map[string]any) bool {
	return p.helmReleases[obj.Component].owns(live) || (isUpdaterOwned(live) && !isHelmOwned(live))
}

func isManaged(key objectKey, live map[string]any, inInventory bool) bool {
	claimIsNeverLabelled := key.resource() == claimType && inInventory
	return claimIsNeverLabelled || isAdopted(live, inInventory)
}

func (s *session) checkOwned(plan plannedRelease, live map[objectKey]map[string]any) error {
	known := inventoryKeys(s.state.Status.Inventory)
	var foreign []string
	for _, obj := range plan.objects {
		key := renderedKey(obj)
		object, found := live[key]
		if !found {
			continue
		}
		_, inInventory := known[key]
		owned := isManaged(key, object, inInventory)
		if plan.adopting {
			owned = plan.ownsDuringAdoption(obj, object)
		}
		if !owned {
			foreign = append(foreign, key.String())
		}
	}
	return notAdopted(foreign)
}

func notAdopted(foreign []string) error {
	if len(foreign) == 0 {
		return nil
	}
	named := strings.Join(foreign[:min(len(foreign), maxNamedObjects)], ", ")
	return blocked(ReasonNotAdopted, "%d existing object(s) are not managed by the updater: %s", len(foreign), named)
}

type adoptionProblem struct {
	object  objectKey
	details []string
}

func (p adoptionProblem) String() string {
	return fmt.Sprintf("%s (%s)", p.object, nameAFew(p.details))
}

func nameAFew(details []string) string {
	named := strings.Join(details[:min(len(details), maxNamedFields)], ", ")
	if hidden := len(details) - maxNamedFields; hidden > 0 {
		named += fmt.Sprintf(" and %d more", hidden)
	}
	return named
}

func notAdoptable(version string, problems []adoptionProblem) error {
	if len(problems) == 0 {
		return nil
	}
	named := make([]string, 0, len(problems))
	for _, problem := range problems {
		named = append(named, problem.String())
	}
	return blocked(ReasonNotAdoptable, "release %s cannot take over what runs: %d object(s) stand in the way: %s", version, len(problems), strings.Join(named, ", "))
}

func (s *session) checkNothingDiffers(ctx context.Context, plan plannedRelease, live map[objectKey]map[string]any) error {
	installed, err := s.readInstalled(ctx, live)
	if err != nil {
		return err
	}
	var problems []adoptionProblem
	for _, obj := range plan.objects {
		problem, err := s.installedProblem(ctx, obj, plan.helmReleases[obj.Component], installed)
		if err != nil {
			return err
		}
		if len(problem.details) > 0 {
			problems = append(problems, problem)
		}
	}
	leftovers, err := s.helmLeftovers(ctx, plan)
	if err != nil {
		return err
	}
	return notAdoptable(plan.manifest.Version, append(problems, leftovers...))
}

type installedPlatform struct {
	live map[objectKey]map[string]any
	jobs map[string][]map[string]any
	pods map[string][]map[string]any
}

func (s *session) readInstalled(ctx context.Context, live map[objectKey]map[string]any) (installedPlatform, error) {
	jobs, err := s.listJobs(ctx)
	if err != nil {
		return installedPlatform{}, err
	}
	pods, err := s.listPods(ctx)
	return installedPlatform{live: live, jobs: jobs, pods: pods}, err
}

func (s *session) installedProblem(ctx context.Context, obj releaseverifier.RenderedObject, owner helmRelease, installed installedPlatform) (adoptionProblem, error) {
	live := installed.live[renderedKey(obj)]
	if obj.Kind != jobType.kind {
		return s.objectDifference(ctx, obj, live, installed.pods[obj.Namespace])
	}
	if problem := jobProblem(obj, owner, installed.jobs[obj.Namespace]); len(problem.details) > 0 || live == nil {
		return problem, nil
	}
	return s.jobTakeOverProblem(ctx, obj, live)
}

func (s *session) jobTakeOverProblem(ctx context.Context, obj releaseverifier.RenderedObject, live map[string]any) (adoptionProblem, error) {
	details, err := s.policyProblems(ctx, obj, live)
	return adoptionProblem{object: renderedKey(obj), details: details}, err
}

func (s *session) objectDifference(ctx context.Context, obj releaseverifier.RenderedObject, live map[string]any, pods []map[string]any) (adoptionProblem, error) {
	problem := adoptionProblem{object: renderedKey(obj)}
	if gone := disappearance(live); gone != "" {
		problem.details = []string{gone}
		return problem, nil
	}
	created, err := s.probe(ctx, obj)
	if err != nil {
		return problem, err
	}
	if problem.details, err = contentProblems(obj, created, live); err != nil {
		return problem, err
	}
	if len(problem.details) == 0 {
		if problem.details, err = s.controlProblems(ctx, obj, created, live); err != nil {
			return problem, err
		}
	}
	images, err := s.imageProblems(ctx, obj, live, pods)
	problem.details = append(problem.details, images...)
	return problem, err
}

func disappearance(live map[string]any) string {
	switch {
	case live == nil:
		return "missing"
	case text(live, "metadata", "deletionTimestamp") != "":
		return beingDeleted
	default:
		return ""
	}
}

func (s *session) probe(ctx context.Context, obj releaseverifier.RenderedObject) (map[string]any, error) {
	payload, err := writePayload(obj.Object)
	if err != nil {
		return nil, err
	}
	return s.deps.Cluster.Probe(ctx, renderedKey(obj), payload)
}

func contentProblems(obj releaseverifier.RenderedObject, created, live map[string]any) ([]string, error) {
	expected := maps.Clone(created)
	expected["metadata"] = obj.Object["metadata"]
	details, err := differingFields(obj, expected, live)
	if unfinished := unfinishedRollout(renderedKey(obj), live); err == nil && len(details) == 0 && unfinished != "" {
		details = []string{unfinished}
	}
	return details, err
}

func (s *session) controlProblems(ctx context.Context, obj releaseverifier.RenderedObject, created, live map[string]any) ([]string, error) {
	applierNeverWritesIt := renderedKey(obj).resource() == claimType
	if applierNeverWritesIt {
		return nil, nil
	}
	gaps, err := ownershipGaps(obj.Object, created, live)
	if err != nil {
		return nil, err
	}
	changes, err := s.policyProblems(ctx, obj, live)
	return append(gaps, changes...), err
}

func differingFields(obj releaseverifier.RenderedObject, expected, live map[string]any) ([]string, error) {
	expected, err := cloneObject(expected)
	if err != nil {
		return nil, err
	}
	if live, err = cloneObject(live); err != nil {
		return nil, err
	}
	dropHarmlessDifferences(obj, expected, live)
	diffs := releaseverifier.DiffObjectFields(expected, live)
	if renderedKey(obj).resource() != claimType {
		keepOnlyContent(expected)
		keepOnlyContent(live)
		diffs = append(diffs, releaseverifier.DiffObjectFields(live, expected)...)
		if len(diffs) == 0 && !reflect.DeepEqual(live, expected) {
			return []string{"the order of a list"}, nil
		}
	}
	var paths []string
	for _, diff := range diffs {
		paths = append(paths, diff.Path)
	}
	slices.Sort(paths)
	return slices.Compact(paths), nil
}

func keepOnlyContent(object map[string]any) {
	delete(object, "metadata")
	delete(object, "status")
}

func dropHarmlessDifferences(obj releaseverifier.RenderedObject, expected, live map[string]any) {
	if replicasHeldByScaler(live) {
		delete(child(expected, "spec"), "replicas")
		delete(child(live, "spec"), "replicas")
	}
	switch renderedKey(obj).resource() {
	case serviceType:
		dropAllocatedAddress(expected)
		dropAllocatedAddress(live)
	case claimType:
		if text(obj.Object, "spec", "storageClassName") == "" {
			delete(child(expected, "spec"), "storageClassName")
		}
	}
	for _, mark := range restartMarks {
		if text(expected, "spec", "template", "metadata", "annotations", mark) == "" {
			dropRestartMark(live, mark)
		}
	}
}

func dropAllocatedAddress(service map[string]any) {
	if text(service, "spec", "clusterIP") == headlessClusterIP {
		return
	}
	delete(child(service, "spec"), "clusterIP")
	delete(child(service, "spec"), "clusterIPs")
}

func dropRestartMark(workload map[string]any, mark string) {
	meta := child(workload, "spec", "template", "metadata")
	annotations := child(meta, "annotations")
	if _, restarted := annotations[mark]; !restarted {
		return
	}
	delete(annotations, mark)
	if len(annotations) == 0 {
		delete(meta, "annotations")
	}
}

func unfinishedRollout(key objectKey, live map[string]any) string {
	if !isScalable(key) {
		return ""
	}
	progress := rolloutProgress(key, live)
	if progress.stalled != "" {
		return "its last rollout failed"
	}
	return strings.TrimPrefix(progress.waiting, key.String()+" ")
}

func (s *session) listJobs(ctx context.Context) (map[string][]map[string]any, error) {
	out := make(map[string][]map[string]any)
	for _, namespace := range s.platformNamespaces {
		jobs, err := s.deps.Cluster.List(ctx, jobType, namespace)
		if err != nil {
			return nil, err
		}
		out[namespace] = jobs
	}
	return out, nil
}

func jobProblem(obj releaseverifier.RenderedObject, owner helmRelease, jobs []map[string]any) adoptionProblem {
	problem := adoptionProblem{object: renderedKey(obj)}
	newest, found := newestRun(obj.Name, owner, jobs)
	if !found {
		if _, expires := child(obj.Object, "spec")["ttlSecondsAfterFinished"]; !expires {
			problem.details = []string{"missing"}
		}
		return problem
	}
	problem.object.name = text(newest, "metadata", "name")
	if disappearance(newest) == beingDeleted {
		problem.details = []string{beingDeleted}
		return problem
	}
	switch state, _ := readJobState(newest); state {
	case jobRunning:
		problem.details = []string{"is still running"}
	case jobFailed:
		problem.details = []string{"failed"}
	}
	return problem
}

func newestRun(rendered string, owner helmRelease, jobs []map[string]any) (map[string]any, bool) {
	var runs []map[string]any
	for _, job := range jobs {
		if owner.owns(job) && isRunOf(text(job, "metadata", "name"), rendered) {
			runs = append(runs, job)
		}
	}
	if len(runs) == 0 {
		return nil, false
	}
	return slices.MaxFunc(runs, func(a, b map[string]any) int {
		return cmp.Or(
			cmp.Compare(text(a, "metadata", "creationTimestamp"), text(b, "metadata", "creationTimestamp")),
			cmp.Compare(helmRevision(a), helmRevision(b)),
		)
	}), true
}

func helmRevision(job map[string]any) int {
	match := helmRevisionSuffix.FindStringSubmatch(text(job, "metadata", "name"))
	if match == nil {
		return 1
	}
	revision, _ := strconv.Atoi(match[1])
	return revision
}

func isRunOf(live, rendered string) bool {
	base := helmRevisionSuffix.ReplaceAllString(live, "")
	if base == rendered {
		return true
	}
	return len(live) >= shortestTruncatedJobName && len(base) < len(rendered) && isCutFromTheMiddle(base, rendered)
}

func isCutFromTheMiddle(short, long string) bool {
	common := 0
	for common < len(short) && short[common] == long[common] {
		common++
	}
	return strings.HasSuffix(long, short[common:])
}

func (s *session) helmLeftovers(ctx context.Context, plan plannedRelease) ([]adoptionProblem, error) {
	rendered := inventoryKeys(inventoryOf(plan.objects))
	var leftovers []adoptionProblem
	for _, namespace := range slices.Compact(slices.Clone(s.platformNamespaces)) {
		for _, resource := range resourcesOutlivingTheirStep() {
			objects, err := s.deps.Cluster.List(ctx, resource, namespace)
			if err != nil {
				return nil, err
			}
			for _, live := range objects {
				key := objectKey{apiVersion: resource.apiVersion, kind: resource.kind, namespace: namespace, name: text(live, "metadata", "name")}
				if _, kept := rendered[key]; !kept && plan.isHelmInstalled(namespace, live) {
					leftovers = append(leftovers, adoptionProblem{object: key, details: []string{"is installed by Helm but not rendered by the release"}})
				}
			}
		}
	}
	return leftovers, nil
}

func resourcesOutlivingTheirStep() []resourceType {
	resources := slices.SortedFunc(maps.Keys(writablePlurals), func(a, b resourceType) int { return cmp.Compare(a.kind, b.kind) })
	return slices.DeleteFunc(resources, func(resource resourceType) bool { return resource == jobType })
}

func (p plannedRelease) isHelmInstalled(namespace string, live map[string]any) bool {
	for _, owner := range p.helmReleases {
		if owner.namespace == namespace && owner.owns(live) {
			return true
		}
	}
	return false
}

func (s *session) adopt(ctx context.Context, plan plannedRelease) error {
	for _, obj := range plan.objects {
		applierNeverWritesIt := renderedKey(obj).resource() == claimType
		if applierNeverWritesIt {
			continue
		}
		if err := s.renewIfDue(ctx); err != nil {
			return err
		}
		if err := s.takeOver(ctx, plan, obj); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) takeOver(ctx context.Context, plan plannedRelease, obj releaseverifier.RenderedObject) error {
	var err error
	for range takeOverAttempts {
		err = s.tryTakeOver(ctx, plan, obj)
		if !isConflict(err) && !isRefusedWith(err, http.StatusNotFound) {
			return err
		}
	}
	return err
}

func (s *session) tryTakeOver(ctx context.Context, plan plannedRelease, obj releaseverifier.RenderedObject) error {
	key := renderedKey(obj)
	live, found, err := s.getLive(ctx, key)
	if err != nil {
		return err
	}
	if !found && obj.Kind == jobType.kind {
		return nil
	}
	if claimed, err := isClaimed(obj.Object, live); claimed || err != nil {
		return err
	}
	if err := s.checkStillAdoptable(ctx, plan, obj, live); err != nil {
		return err
	}
	patch, err := takeOverPatch(obj.Object, live)
	if err != nil {
		return fmt.Errorf("take over %s: %w", key, err)
	}
	return s.deps.Cluster.Patch(ctx, key, append(patch, markTakenOver(key, live, plan)...))
}

func markTakenOver(key objectKey, live map[string]any, plan plannedRelease) []patchOperation {
	if !isScalable(key) {
		return nil
	}
	return addAnnotation(live, NoReturnAnnotation, plan.marker())
}

func (s *session) checkStillAdoptable(ctx context.Context, plan plannedRelease, obj releaseverifier.RenderedObject, live map[string]any) error {
	if live != nil && !plan.ownsDuringAdoption(obj, live) {
		return notAdopted([]string{renderedKey(obj).String()})
	}
	problem, err := s.takeOverProblem(ctx, obj, live)
	if err != nil || len(problem.details) == 0 {
		return err
	}
	return notAdoptable(plan.manifest.Version, []adoptionProblem{problem})
}

func (s *session) takeOverProblem(ctx context.Context, obj releaseverifier.RenderedObject, live map[string]any) (adoptionProblem, error) {
	if obj.Kind == jobType.kind {
		return s.jobTakeOverProblem(ctx, obj, live)
	}
	return s.objectDifference(ctx, obj, live, nil)
}
