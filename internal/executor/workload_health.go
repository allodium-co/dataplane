package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

// This file reads why a workload's pods are not ready: a container that keeps
// crashing, or a Deployment that gave up on its rollout. It knows nothing of
// any engine; the caller names the pods it reads through a workloadRole.
//
// Every message is built only from fields Kubernetes itself sets: restart
// counts, exit codes, and the kubelet's and scheduler's reasons. The structs
// below deliberately decode no message field of a container state or pod
// condition, since those can carry text the container wrote, and a status
// crosses to the control plane, which only ever receives observed state.

// crashLoopRestarts is how many restarts of one container make a workload an
// error rather than starting. restartCount only grows for the life of a pod,
// so once reached the status stays error while the container makes its next
// attempt instead of flapping back to starting; and three lets a one-off
// crash at startup, such as a dependency not yet reachable, recover on its
// own first.
const crashLoopRestarts = 3

// workloadRole names the pods of one role in a workload, for messages.
type workloadRole struct {
	// subject is how a message names the pods, such as "the Trino coordinator".
	subject string
	// mainContainer is the container subject stands for. A message names any
	// other container, and this one too when the pod runs more than one.
	mainContainer string
}

// workloadDeployment is the part of a Deployment its phase is read from.
type workloadDeployment struct {
	Spec struct {
		ProgressDeadlineSeconds *int `json:"progressDeadlineSeconds"`
	} `json:"spec"`
	Status struct {
		ReadyReplicas int                 `json:"readyReplicas"`
		Conditions    []workloadCondition `json:"conditions"`
	} `json:"status"`
}

// workloadCondition is a pod or Deployment condition, without its message.
type workloadCondition struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// workloadContainerStatus is a container's status, without any message.
type workloadContainerStatus struct {
	Name         string `json:"name"`
	RestartCount int    `json:"restartCount"`
	State        struct {
		Waiting *struct {
			Reason string `json:"reason"`
		} `json:"waiting"`
	} `json:"state"`
	LastState struct {
		Terminated *struct {
			Reason   string `json:"reason"`
			ExitCode int    `json:"exitCode"`
		} `json:"terminated"`
	} `json:"lastState"`
}

// workloadPod is the part of a pod its health is read from.
type workloadPod struct {
	Metadata struct {
		DeletionTimestamp *string `json:"deletionTimestamp"`
	} `json:"metadata"`
	Status struct {
		Conditions            []workloadCondition       `json:"conditions"`
		InitContainerStatuses []workloadContainerStatus `json:"initContainerStatuses"`
		ContainerStatuses     []workloadContainerStatus `json:"containerStatuses"`
	} `json:"status"`
}

// containers is every container status of the pod, init containers first, in
// the order the kubelet starts them.
func (p workloadPod) containers() []workloadContainerStatus {
	return append(append([]workloadContainerStatus(nil), p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
}

// listWorkloadPods lists the pods matching selector in the agent's namespace,
// leaving out any being deleted: a terminating pod is on its way out and says
// nothing about the pod replacing it.
func (e *Executor) listWorkloadPods(ctx context.Context, selector string) ([]workloadPod, error) {
	body, status, err := e.k8s.Get(ctx, e.namespacePath("pods")+"?labelSelector="+selector)
	if err != nil {
		return nil, fmt.Errorf("list pods %s: %w", selector, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list pods %s: HTTP %d", selector, status)
	}
	var list struct {
		Items []workloadPod `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode pods %s: %w", selector, err)
	}
	live := make([]workloadPod, 0, len(list.Items))
	for _, p := range list.Items {
		if p.Metadata.DeletionTimestamp == nil {
			live = append(live, p)
		}
	}
	return live, nil
}

// unreadyWorkloadPhase is the phase of a workload whose Deployment has no
// ready replica: error when a container keeps crashing or the rollout passed
// its progress deadline, with a message saying which, and starting otherwise.
// A crash loop is reported first, because its exit reason says more than the
// deadline does once a crash-looping rollout has also run out of time.
func unreadyWorkloadPhase(role workloadRole, dep workloadDeployment, pods []workloadPod) (domain.Phase, string) {
	if msg, ok := crashLoopMessage(role, pods); ok {
		return clusterspec.PhaseError, msg
	}
	if progressDeadlineExceeded(dep) {
		return clusterspec.PhaseError, deadlineMessage(role, dep, pods)
	}
	return clusterspec.PhaseStarting, ""
}

// crashLoopMessage describes the container with the most restarts, and
// reports false when none has reached crashLoopRestarts.
func crashLoopMessage(role workloadRole, pods []workloadPod) (string, bool) {
	p, c, ok := mostRestarted(pods)
	if !ok || c.RestartCount < crashLoopRestarts {
		return "", false
	}
	return role.subject + " keeps crashing: " + containerLabel(role, p, c.Name) +
		fmt.Sprintf("restarted %d times", c.RestartCount) + lastExit(c), true
}

// mostRestarted is the container with the highest restart count across pods,
// and its pod; false when the pods report no container at all.
func mostRestarted(pods []workloadPod) (workloadPod, workloadContainerStatus, bool) {
	var (
		bestPod workloadPod
		best    workloadContainerStatus
		found   bool
	)
	for _, p := range pods {
		for _, c := range p.containers() {
			if !found || c.RestartCount > best.RestartCount {
				bestPod, best, found = p, c, true
			}
		}
	}
	return bestPod, best, found
}

// containerLabel is "container <name> " when the message must name the
// container, and empty when the role's subject already says which it is.
func containerLabel(role workloadRole, p workloadPod, name string) string {
	if name == role.mainContainer && len(p.containers()) == 1 {
		return ""
	}
	return "container " + name + " "
}

// lastExit describes how the container's previous run ended, or is empty
// when the kubelet recorded no termination.
func lastExit(c workloadContainerStatus) string {
	t := c.LastState.Terminated
	if t == nil {
		return ""
	}
	if t.Reason == "" {
		return fmt.Sprintf(", last exit code %d", t.ExitCode)
	}
	return fmt.Sprintf(", last exit %s (exit code %d)", t.Reason, t.ExitCode)
}

// progressDeadlineExceeded reports whether the Deployment controller gave up
// waiting for the rollout to make progress.
func progressDeadlineExceeded(dep workloadDeployment) bool {
	for _, c := range dep.Status.Conditions {
		if c.Type == "Progressing" {
			return c.Status == "False" && c.Reason == "ProgressDeadlineExceeded"
		}
	}
	return false
}

// deadlineMessage says the rollout ran out of time, quoting the deadline and
// the first reason the pods give for not running, when there are any.
func deadlineMessage(role workloadRole, dep workloadDeployment, pods []workloadPod) string {
	deadline := "its progress deadline"
	if s := dep.Spec.ProgressDeadlineSeconds; s != nil {
		deadline = fmt.Sprintf("its %ds progress deadline", *s)
	}
	msg := role.subject + " did not become ready within " + deadline
	if reason := pendingReason(pods); reason != "" {
		msg += " (" + reason + ")"
	}
	return msg
}

// pendingReason is the first reason a container is waiting, such as
// ImagePullBackOff, else the reason a pod is not scheduled, such as
// Unschedulable, else empty.
func pendingReason(pods []workloadPod) string {
	for _, p := range pods {
		for _, c := range p.containers() {
			if c.State.Waiting != nil && c.State.Waiting.Reason != "" {
				return c.State.Waiting.Reason
			}
		}
	}
	for _, p := range pods {
		if reason := unscheduledReason(p); reason != "" {
			return reason
		}
	}
	return ""
}

// unscheduledReason is the scheduler's reason for not placing the pod, or
// empty when it is placed or gave none.
func unscheduledReason(p workloadPod) string {
	for _, c := range p.Status.Conditions {
		if c.Type == "PodScheduled" && c.Status == "False" {
			return c.Reason
		}
	}
	return ""
}
