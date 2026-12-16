package releaseapplier

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/allodium-co/dataplane/internal/podhealth"
)

const (
	deploymentRevisionAnnotation = "deployment.kubernetes.io/revision"
	statefulSetRevisionLabel     = "controller-revision-hash"
	failedCreateReason           = "FailedCreate"
)

var imagePullReasons = []string{
	"ErrImagePull",
	"ImagePullBackOff",
	"ErrImageNeverPull",
	"RegistryUnavailable",
	"ImageInspectError",
	"SignatureValidationFailed",
}

type diagnosis struct {
	crashLooping bool
	blocked      string
	blockedUID   string
	detail       string
	podsSeen     bool
}

type listKey struct {
	resource  resourceType
	namespace string
}

type clusterView struct {
	cluster      Cluster
	now          time.Time
	refusedSince time.Time
	objects      *memoReader
	lists        map[listKey][]map[string]any
}

func (s *session) newClusterView() *clusterView {
	return &clusterView{
		cluster:      s.deps.Cluster,
		now:          s.cfg.Now(),
		refusedSince: s.refusalsCountSince(),
		objects:      &memoReader{cluster: s.deps.Cluster, objects: make(map[objectKey]memoEntry)},
		lists:        make(map[listKey][]map[string]any),
	}
}

func (s *session) refusalsCountSince() time.Time {
	op := s.state.Status.Operation
	since := op.StepStartedAt
	controllerMayRetryLessOftenThanWePoll := op.BlockedReason != ""
	if controllerMayRetryLessOftenThanWePoll {
		since = op.StartedAt
	}
	started, _ := parseTime(since)
	return started
}

func (v *clusterView) get(ctx context.Context, key objectKey) (map[string]any, bool, error) {
	live, found, err := v.objects.GetObject(ctx, key.apiVersion, key.kind, key.namespace, key.name)
	if err != nil {
		return nil, false, fmt.Errorf("read live object: %w", err)
	}
	return live, found, nil
}

func (v *clusterView) list(ctx context.Context, resource resourceType, namespace string) ([]map[string]any, error) {
	key := listKey{resource: resource, namespace: namespace}
	if listed, ok := v.lists[key]; ok {
		return listed, nil
	}
	listed, err := v.cluster.List(ctx, resource, namespace)
	if err != nil {
		return nil, err
	}
	v.lists[key] = listed
	return listed, nil
}

func (v *clusterView) diagnose(ctx context.Context, key objectKey, live map[string]any) (diagnosis, error) {
	pods, err := v.currentPods(ctx, key, live)
	if err != nil {
		return diagnosis{}, err
	}
	refusal, err := v.refusal(ctx, key, live)
	if err != nil {
		return diagnosis{}, err
	}
	result, err := classify(pods, refusal, v.now)
	if result.blocked != "" {
		result.blockedUID = text(live, "metadata", "uid")
	}
	return result, err
}

func (v *clusterView) currentPods(ctx context.Context, key objectKey, live map[string]any) ([]map[string]any, error) {
	if isScalable(key) && hasUnobservedChange(live) {
		return nil, nil
	}
	owner := live
	if key.resource() == deploymentType {
		current, err := v.currentReplicaSet(ctx, key.namespace, live)
		if err != nil {
			return nil, err
		}
		owner = current
	}
	pods, err := v.ownedBy(ctx, podType, key.namespace, owner)
	if err != nil {
		return nil, err
	}
	pods = slices.DeleteFunc(pods, isBeingDeleted)
	if key.resource() == statefulSetType {
		pods = slices.DeleteFunc(pods, func(pod map[string]any) bool {
			return text(pod, "metadata", "labels", statefulSetRevisionLabel) != text(live, "status", "updateRevision")
		})
	}
	return pods, nil
}

func (v *clusterView) currentReplicaSet(ctx context.Context, namespace string, deployment map[string]any) (map[string]any, error) {
	revision := text(deployment, "metadata", "annotations", deploymentRevisionAnnotation)
	if revision == "" || hasUnobservedChange(deployment) {
		return nil, nil
	}
	replicaSets, err := v.ownedBy(ctx, replicaSetType, namespace, deployment)
	if err != nil {
		return nil, err
	}
	for _, replicaSet := range replicaSets {
		if text(replicaSet, "metadata", "annotations", deploymentRevisionAnnotation) == revision {
			return replicaSet, nil
		}
	}
	return nil, nil
}

func (v *clusterView) ownedBy(ctx context.Context, resource resourceType, namespace string, owner map[string]any) ([]map[string]any, error) {
	uid := text(owner, "metadata", "uid")
	if uid == "" {
		return nil, nil
	}
	listed, err := v.list(ctx, resource, namespace)
	if err != nil {
		return nil, err
	}
	var owned []map[string]any
	for _, object := range listed {
		if slices.ContainsFunc(items(object, "metadata", "ownerReferences"), func(reference map[string]any) bool { return text(reference, "uid") == uid }) {
			owned = append(owned, object)
		}
	}
	return owned, nil
}

func isBeingDeleted(object map[string]any) bool {
	return text(object, "metadata", "deletionTimestamp") != ""
}

func (v *clusterView) refusal(ctx context.Context, key objectKey, live map[string]any) (string, error) {
	if key.resource() == deploymentType {
		replicaSet, err := v.currentReplicaSet(ctx, key.namespace, live)
		return text(conditionThatHolds(replicaSet, "ReplicaFailure", failedCreateReason), "message"), err
	}
	lacking, err := v.lacksPods(ctx, key, live)
	if err != nil || !lacking {
		return "", err
	}
	return v.latestRefusalEvent(ctx, key.namespace, text(live, "metadata", "uid"))
}

func (v *clusterView) lacksPods(ctx context.Context, key objectKey, live map[string]any) (bool, error) {
	pods, err := v.ownedBy(ctx, podType, key.namespace, live)
	if err != nil {
		return false, err
	}
	if key.resource() == jobType {
		return len(pods) == 0, nil
	}
	pods = slices.DeleteFunc(pods, isBeingDeleted)
	return int64(len(pods)) < wantedReplicas(live), nil
}

func (v *clusterView) latestRefusalEvent(ctx context.Context, namespace, uid string) (string, error) {
	events, err := v.cluster.ListEvents(ctx, namespace, uid, failedCreateReason)
	if err != nil {
		return "", err
	}
	var message string
	latest := v.refusedSince
	for _, event := range events {
		if seen := lastSeen(event); !seen.Before(latest) {
			latest, message = seen, text(event, "message")
		}
	}
	return message, nil
}

func lastSeen(event map[string]any) time.Time {
	for _, raw := range []string{text(event, "lastTimestamp"), text(event, "eventTime"), text(event, "series", "lastObservedTime")} {
		if seen, ok := parseTime(raw); ok {
			return seen
		}
	}
	return time.Time{}
}

func classify(pods []map[string]any, refusal string, now time.Time) (diagnosis, error) {
	statuses, err := decodePods(pods)
	if err != nil {
		return diagnosis{}, err
	}
	result := diagnosis{podsSeen: len(pods) > 0}
	if pod, container, found := podhealth.WorstCrashLoop(statuses, now); found {
		result.crashLooping, result.detail = true, crashDetail(pod, container)
		return result, nil
	}
	result.blocked, result.detail = obstacle(pods, refusal)
	if reason := podhealth.PendingReason(statuses); result.blocked == "" && reason != "" {
		result.detail = "its pods wait: " + reason
	}
	return result, nil
}

func decodePods(pods []map[string]any) ([]podhealth.Pod, error) {
	raw, err := json.Marshal(pods)
	if err != nil {
		return nil, fmt.Errorf("encode pods: %w", err)
	}
	var out []podhealth.Pod
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode pods: %w", err)
	}
	return out, nil
}

func crashDetail(pod podhealth.Pod, container podhealth.ContainerStatus) string {
	return fmt.Sprintf("container %s of pod %s keeps crashing: %s", container.Name, pod.Metadata.Name, container.CrashSummary())
}

func obstacle(pods []map[string]any, refusal string) (reason, detail string) {
	if refusal != "" {
		return ReasonPodsRefused, "the API server refuses its pods: " + refusal
	}
	for _, pod := range pods {
		condition, found := findCondition(pod, "PodScheduled")
		if found && text(condition, "status") == "False" && text(condition, "reason") == podhealth.ReasonUnschedulable {
			return ReasonUnschedulable, fmt.Sprintf("pod %s cannot be scheduled: %s", text(pod, "metadata", "name"), text(condition, "message"))
		}
	}
	for _, pod := range pods {
		if detail := failedPull(pod); detail != "" {
			return ReasonImagePullFailed, detail
		}
	}
	return "", ""
}

func failedPull(pod map[string]any) string {
	for _, container := range slices.Concat(items(pod, "status", "initContainerStatuses"), items(pod, "status", "containerStatuses")) {
		reason := text(container, "state", "waiting", "reason")
		if slices.Contains(imagePullReasons, reason) {
			return fmt.Sprintf("container %s of pod %s cannot pull its image: %s", text(container, "name"), text(pod, "metadata", "name"),
				joinDetails(reason, text(container, "state", "waiting", "message")))
		}
	}
	return ""
}
