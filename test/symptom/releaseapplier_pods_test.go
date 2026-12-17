package symptom

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/allodium-co/dataplane/internal/releaseapplier"
)

const (
	revisionKey       = "deployment.kubernetes.io/revision"
	stillStartingTime = 100 * time.Millisecond
)

var replicaSetResource = kubeResource{"ReplicaSet", "/apis/apps/v1", "replicasets"}

type podFate struct {
	name      string
	condition map[string]any
	container map[string]any
	refusal   string
	ready     bool
}

func onNode(container map[string]any) podFate {
	return podFate{condition: map[string]any{"type": "PodScheduled", "status": "True"}, container: container}
}

func waitingContainer(reason, message string) map[string]any {
	return map[string]any{"waiting": map[string]any{"reason": reason, "message": message}}
}

func runningContainer() map[string]any {
	return map[string]any{"state": map[string]any{"running": map[string]any{"startedAt": time.Now().UTC().Format(time.RFC3339)}}}
}

func becomesReady() podFate {
	fate := onNode(runningContainer())
	fate.name, fate.ready = "becomes ready", true
	return fate
}

func neverReady() podFate {
	fate := onNode(runningContainer())
	fate.name = "never ready"
	return fate
}

func crashLoops() podFate {
	now := time.Now().UTC().Format(time.RFC3339)
	fate := onNode(map[string]any{
		"restartCount": 5,
		"state":        waitingContainer("CrashLoopBackOff", "back-off 2m40s restarting failed container"),
		"lastState":    map[string]any{"terminated": map[string]any{"reason": "Error", "exitCode": 3, "startedAt": now, "finishedAt": now}},
	})
	fate.name = "crash-loops"
	return fate
}

func imagePullFails() podFate {
	fate := onNode(map[string]any{"state": waitingContainer("ImagePullBackOff", "Back-off pulling image: 403 Forbidden")})
	fate.name = "image pull fails"
	return fate
}

func cannotBeScheduled() podFate {
	return podFate{name: "cannot be scheduled", condition: map[string]any{
		"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": "0/3 nodes are available: 3 Insufficient memory.",
	}}
}

func isRefused() podFate {
	return podFate{name: "refused", refusal: `pods "web" is forbidden: exceeded quota: compute`}
}

func (k *fakeKubelet) setPodFate(workload string, fate podFate) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.podFates[workload] = fate
}

func (k *fakeKubelet) forgetPodFate(workload string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.podFates, workload)
}

func ofRelease(workload, version string) string {
	return workload + "@" + version
}

func (k *fakeKubelet) podFate(workload kubeObject) (podFate, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	name := workload.Metadata.Name
	if version, versioned := strings.CutPrefix(workload.Metadata.Labels["helm.sh/chart"], "app-"); versioned {
		name = ofRelease(name, version)
	}
	fate, chosen := k.podFates[name]
	return fate, chosen
}

func (k *fakeKubelet) createOnce(ctx context.Context, resource kubeResource, ns string, object map[string]any) error {
	raw, err := json.Marshal(object)
	if err != nil {
		return err
	}
	body, st, err := k.cluster.admin.PostWithResponse(ctx, resource.collection(ns), raw)
	if err != nil || (st != http.StatusCreated && st != http.StatusConflict) {
		return fmt.Errorf("create %s in %s: HTTP %d, %w: %s", resource.kind, ns, st, err, body)
	}
	return nil
}

func controlledBy(kind, apiVersion string, owner kubeObject) []any {
	return []any{map[string]any{"apiVersion": apiVersion, "kind": kind, "name": owner.Metadata.Name, "uid": owner.Metadata.UID, "controller": true}}
}

func (k *fakeKubelet) playDeployment(ctx context.Context, deployment kubeObject, fate podFate) error {
	revision := strconv.FormatInt(deployment.Metadata.Generation, 10)
	key := deployment.Metadata.UID + "@" + revision
	if k.hasPlayed(key, fate) {
		return nil
	}
	delete(k.running, deployment.Metadata.UID)
	if exists, err := k.startRevision(ctx, deployment, revision); err != nil || !exists {
		return err
	}
	ns, name := deployment.Metadata.Namespace, deployment.Metadata.Name+"-"+revision
	replicaSet, _ := k.cluster.find(replicaSetResource, ns, name)
	if err := k.playPod(ctx, controlledBy("ReplicaSet", "apps/v1", replicaSet), ns, name+"-0", fate); err != nil {
		return err
	}
	if err := k.patchStatus(ctx, replicaSetResource, replicaSet, map[string]any{"replicas": 1, "conditions": refusalConditions(fate)}); err != nil {
		return err
	}
	starting := key + "/starting"
	if _, seen := k.firstSeen[starting]; !seen {
		k.firstSeen[starting] = time.Now()
	}
	if fate.ready && time.Since(k.firstSeen[starting]) < stillStartingTime {
		return k.patchStatus(ctx, deploymentResource, deployment, deploymentStatus(deployment, false))
	}
	delete(k.firstSeen, starting)
	if err := k.patchStatus(ctx, deploymentResource, deployment, deploymentStatus(deployment, fate.ready)); err != nil {
		return err
	}
	k.markPlayed(key, fate)
	return nil
}

func (k *fakeKubelet) hasPlayed(key string, fate podFate) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.played[key] == fate.name
}

func (k *fakeKubelet) markPlayed(key string, fate podFate) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.played[key] = fate.name
}

func (k *fakeKubelet) anyPlayed(fate podFate) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Contains(slices.Collect(maps.Values(k.played)), fate.name)
}

func deploymentStatus(deployment kubeObject, ready bool) map[string]any {
	replicas := deployment.Spec.Replicas
	status := map[string]any{
		"observedGeneration": deployment.Metadata.Generation,
		"replicas":           replicas,
		"updatedReplicas":    replicas,
		"readyReplicas":      0,
		"availableReplicas":  0,
	}
	if ready {
		maps.Copy(status, map[string]any{"readyReplicas": replicas, "availableReplicas": replicas, "conditions": []any{
			map[string]any{"type": "Progressing", "status": "True", "reason": "NewReplicaSetAvailable"},
		}})
	}
	return status
}

func refusalConditions(fate podFate) []any {
	if fate.refusal == "" {
		return []any{}
	}
	return []any{map[string]any{"type": "ReplicaFailure", "status": "True", "reason": "FailedCreate", "message": fate.refusal}}
}

func (k *fakeKubelet) startRevision(ctx context.Context, deployment kubeObject, revision string) (exists bool, err error) {
	ns, name := deployment.Metadata.Namespace, deployment.Metadata.Name
	body, st, err := k.cluster.admin.Get(ctx, deploymentResource.item(ns, name))
	if err == nil && st == http.StatusNotFound {
		return false, nil
	}
	if err != nil || st != http.StatusOK {
		return false, fmt.Errorf("get Deployment %s: HTTP %d, %w", name, st, err)
	}
	var live map[string]any
	if err := json.Unmarshal(body, &live); err != nil {
		return false, err
	}
	annotations := map[string]any{revisionKey: revision}
	if err := k.createOnce(ctx, replicaSetResource, ns, map[string]any{
		"apiVersion": "apps/v1", "kind": "ReplicaSet",
		"metadata": map[string]any{"name": name + "-" + revision, "annotations": annotations, "ownerReferences": controlledBy("Deployment", "apps/v1", deployment)},
		"spec":     map[string]any{"replicas": 1, "selector": at(live, "spec", "selector"), "template": at(live, "spec", "template")},
	}); err != nil {
		return false, err
	}
	raw, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": annotations}})
	if err != nil {
		return false, err
	}
	err = k.cluster.admin.Patch(ctx, deploymentResource.item(ns, name)+"/status", raw)
	if isGone(err) {
		return false, nil
	}
	return err == nil, err
}

func (k *fakeKubelet) playPod(ctx context.Context, owner []any, ns, name string, fate podFate) error {
	if fate.refusal != "" {
		return nil
	}
	if err := k.createOnce(ctx, podResource, ns, map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "ownerReferences": owner},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "main", "image": appImage(appDigest)}}},
	}); err != nil {
		return err
	}
	status := map[string]any{"conditions": []any{fate.condition}}
	if fate.container != nil {
		container := map[string]any{"name": "main", "image": appImage(appDigest), "imageID": "", "ready": fate.ready, "restartCount": 0}
		maps.Copy(container, fate.container)
		status["containerStatuses"] = []any{container}
	}
	raw, err := json.Marshal(map[string]any{"status": status})
	if err != nil {
		return err
	}
	return k.cluster.admin.Patch(ctx, podResource.item(ns, name)+"/status", raw)
}

func (k *fakeKubelet) playJob(ctx context.Context, job kubeObject, fate podFate) error {
	if len(job.Status.Conditions) > 0 || k.hasPlayed(job.Metadata.UID, fate) {
		return nil
	}
	k.markPlayed(job.Metadata.UID, fate)
	if fate.refusal != "" {
		return k.recordRefusal(ctx, job, fate.refusal)
	}
	return k.playPod(ctx, controlledBy("Job", "batch/v1", job), job.Metadata.Namespace, podOfJob(job), fate)
}

func podOfJob(job kubeObject) string {
	return job.Metadata.Name + "-" + job.Metadata.UID[:8]
}

func (k *fakeKubelet) endPodsOfDeletedJobs(ctx context.Context, ns string) error {
	raw, st, err := k.cluster.admin.Get(ctx, podResource.collection(ns))
	if err != nil || st != http.StatusOK {
		return fmt.Errorf("list pods in %s: HTTP %d, %w", ns, st, err)
	}
	var pods struct {
		Items []struct {
			Metadata struct {
				Name            string `json:"name"`
				OwnerReferences []struct {
					Kind string `json:"kind"`
					Name string `json:"name"`
					UID  string `json:"uid"`
				} `json:"ownerReferences"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &pods); err != nil {
		return err
	}
	for _, pod := range pods.Items {
		if len(pod.Metadata.OwnerReferences) == 0 || pod.Metadata.OwnerReferences[0].Kind != "Job" {
			continue
		}
		owner := pod.Metadata.OwnerReferences[0]
		if job, exists := k.cluster.find(jobResource, ns, owner.Name); exists && job.Metadata.UID == owner.UID {
			continue
		}
		ending := owner.UID + "/ending"
		if _, seen := k.firstSeen[ending]; !seen {
			k.firstSeen[ending] = time.Now()
		}
		if time.Since(k.firstSeen[ending]) < k.podGrace {
			continue
		}
		if err := k.cluster.admin.Delete(ctx, podResource.item(ns, pod.Metadata.Name)); err != nil {
			return err
		}
	}
	return nil
}

func (k *fakeKubelet) recordRefusal(ctx context.Context, job kubeObject, message string) error {
	now := k.now().Format(time.RFC3339)
	events := kubeResource{"Event", "/api/v1", "events"}
	return k.createOnce(ctx, events, job.Metadata.Namespace, map[string]any{
		"apiVersion": "v1", "kind": "Event", "metadata": map[string]any{"generateName": "job-controller-"},
		"involvedObject": map[string]any{"apiVersion": "batch/v1", "kind": "Job", "name": job.Metadata.Name, "namespace": job.Metadata.Namespace, "uid": job.Metadata.UID},
		"reason":         "FailedCreate", "message": "Error creating: " + message, "type": "Warning",
		"firstTimestamp": now, "lastTimestamp": now, "count": 1, "source": map[string]any{"component": "job-controller"},
	})
}

func (h *applierHarness) passProgressDeadlineOfWeb() {
	h.t.Helper()
	now := h.clock.Now().Format(time.RFC3339)
	h.patch(deploymentResource.item(h.computeNS, "web")+"/status", `{"status":{"conditions":[{"type":"Progressing","status":"False",
		"reason":"ProgressDeadlineExceeded","message":"ReplicaSet has timed out progressing.","lastUpdateTime":"`+now+`","lastTransitionTime":"`+now+`"}]}}`)
}

func (h *applierHarness) passActiveDeadlineOfMigrate() {
	h.t.Helper()
	job := h.get(jobResource, h.computeNS, "migrate")
	h.remove(podResource.item(h.computeNS, podOfJob(job)))
	now := h.clock.Now().Format(time.RFC3339)
	condition := func(kind string) string {
		return `{"type":"` + kind + `","status":"True","reason":"DeadlineExceeded","message":"Job was active longer than specified deadline","lastTransitionTime":"` + now + `","lastProbeTime":"` + now + `"}`
	}
	h.patch(jobResource.item(h.computeNS, "migrate")+"/status", `{"status":{"startTime":"`+now+`","conditions":[`+condition("FailureTarget")+`,`+condition("Failed")+`]}}`)
}

func (h *applierHarness) tickWhile(during func(ctx context.Context)) releaseapplier.PlatformStatus {
	h.t.Helper()
	h.withKubelet(func(ctx context.Context) {
		ended := make(chan error, 1)
		go func() {
			_, err := h.applier.Tick(ctx)
			ended <- err
		}()
		during(ctx)
		if err := <-ended; err != nil {
			h.t.Errorf("applier Tick: %v", err)
		}
	})
	return h.status()
}

func (h *applierHarness) waitForStep(name string) {
	h.t.Helper()
	eventually(h.t, "step "+name, func(context.Context) bool {
		state, found := h.findState()
		return found && state.Status.Operation != nil && state.Status.Operation.StepName == name
	})
}

func (h *applierHarness) outcomeEvents() map[string]int {
	h.t.Helper()
	var list struct {
		Items []struct {
			Type           string `json:"type"`
			Reason         string `json:"reason"`
			InvolvedObject struct {
				Kind string `json:"kind"`
			} `json:"involvedObject"`
		} `json:"items"`
	}
	raw, st, err := h.admin.Get(timeout(h.t, 15*time.Second), "/api/v1/namespaces/"+h.updaterNS+"/events")
	if err != nil || st != http.StatusOK {
		h.t.Fatalf("list events: HTTP %d, %v", st, err)
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		h.t.Fatal(err)
	}
	counted := map[string]int{}
	for _, event := range list.Items {
		if event.InvolvedObject.Kind == releaseapplier.PlatformStateKind {
			counted[event.Type+" "+event.Reason]++
		}
	}
	return counted
}

func (h *applierHarness) wantOutcomeEvents(want map[string]int) {
	h.t.Helper()
	if got := h.outcomeEvents(); !maps.Equal(got, want) {
		h.t.Errorf("events on the PlatformState = %v, want %v", got, want)
	}
}

func (h *applierHarness) clusterSpecPath() string {
	return "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + h.computeNS + "/clusterspecs"
}

func (h *applierHarness) createWarehouse(id, phase string) {
	h.t.Helper()
	h.create(h.clusterSpecPath(), map[string]any{
		"apiVersion": "lakehouse.allodium.dev/v1alpha1", "kind": "ClusterSpec",
		"metadata": map[string]any{"name": "default"},
		"spec":     map[string]any{"warehouses": []any{map[string]any{"id": id, "name": "analytics"}}},
	})
	h.agentReports(id, phase)
}

func (h *applierHarness) agentReports(id, phase string) {
	h.t.Helper()
	raw, err := json.Marshal(map[string]any{"status": map[string]any{
		"lastReconcileTime": h.clock.Now().Format(time.RFC3339),
		"warehouses":        []any{map[string]any{"id": id, "name": "analytics", "phase": phase}},
	}})
	if err != nil {
		h.t.Fatal(err)
	}
	h.patch(h.clusterSpecPath()+"/default/status", string(raw))
}
