package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

// This file reads why a workload's pods are not ready: a container that keeps
// crashing, or a Deployment that gave up on its rollout. It knows nothing of
// any engine; the caller names the pods it reads through a workloadRole.
//
// Every message is built only from fields Kubernetes itself sets: restart
// counts, exit codes, and the kubelet's and scheduler's reasons. Telling a
// crash loop apart also reads the kubelet's container start and finish times.
// The structs below deliberately decode no message field of a container state
// or pod condition, since those can carry text the container wrote, and a
// status crosses to the control plane, which only ever receives observed
// state.

// A container is crash-looping when it has restarted crashLoopRestarts times,
// its last run ended within crashLoopWindow of starting, and it is not
// running now for longer than crashLoopWindow. restartCount only grows for
// the life of a pod, so on its own it would count a coordinator killed three
// times over weeks as crashing the moment it is briefly unready; the window
// tells those apart.
const (
	// crashLoopRestarts lets a one-off crash at startup, such as a dependency
	// not yet reachable, recover on its own before it is reported.
	crashLoopRestarts = 3
	// crashLoopWindow is the kubelet's own: a container that ran this long
	// has its restart back-off reset, so the kubelet itself stops treating it
	// as crash-looping. In a real crash loop every attempt is shorter, whether
	// the container is waiting or running at the moment, so the status stays
	// error between attempts instead of flapping back to starting.
	crashLoopWindow = 10 * time.Minute
)

// neverStarted is the start time the kubelet records for a container that
// failed to start at all (StartError): the Unix epoch.
var neverStarted = time.Unix(0, 0)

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
		Running *containerRunning `json:"running"`
	} `json:"state"`
	LastState struct {
		Terminated *containerTerminated `json:"terminated"`
	} `json:"lastState"`
}

// containerRunning is a running container's state; the kubelet sets its start
// time.
type containerRunning struct {
	StartedAt time.Time `json:"startedAt"`
}

// containerTerminated is how a container's run ended, without its message;
// the kubelet sets every field.
type containerTerminated struct {
	Reason     string    `json:"reason"`
	ExitCode   int       `json:"exitCode"`
	StartedAt  time.Time `json:"startedAt"`
	FinishedAt time.Time `json:"finishedAt"`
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
// deadline does once a crash-looping rollout has also run out of time. now is
// compared with the kubelet's container timestamps.
func unreadyWorkloadPhase(role workloadRole, dep workloadDeployment, pods []workloadPod, now time.Time) (domain.Phase, string) {
	if msg, ok := crashLoopMessage(role, pods, now); ok {
		return clusterspec.PhaseError, msg
	}
	if progressDeadlineExceeded(dep) {
		return clusterspec.PhaseError, deadlineMessage(role, dep, pods)
	}
	return clusterspec.PhaseStarting, ""
}

// crashLoopMessage describes the crash-looping container with the most
// restarts, and reports false when no container is crash-looping.
func crashLoopMessage(role workloadRole, pods []workloadPod, now time.Time) (string, bool) {
	p, c, ok := worstCrashLoop(pods, now)
	if !ok {
		return "", false
	}
	return role.subject + " keeps crashing: " + containerLabel(role, p, c.Name) +
		fmt.Sprintf("restarted %d times", c.RestartCount) + lastExit(*c.LastState.Terminated), true
}

// worstCrashLoop is the crash-looping container with the highest restart
// count across pods, and its pod. Only crash-looping containers compete, so a
// long-healthy container with many old restarts cannot hide one that is
// crash-looping beside it.
func worstCrashLoop(pods []workloadPod, now time.Time) (workloadPod, workloadContainerStatus, bool) {
	var (
		bestPod workloadPod
		best    workloadContainerStatus
		found   bool
	)
	for _, p := range pods {
		for _, c := range p.containers() {
			if crashLooping(c, now) && (!found || c.RestartCount > best.RestartCount) {
				bestPod, best, found = p, c, true
			}
		}
	}
	return bestPod, best, found
}

// crashLooping reports whether the container has restarted often enough, its
// last run was short, and it is not in a long run now. A container with no
// recorded termination is not, whatever its restart count.
func crashLooping(c workloadContainerStatus, now time.Time) bool {
	return c.RestartCount >= crashLoopRestarts &&
		shortRun(c.LastState.Terminated) &&
		!longRunning(c.State.Running, now)
}

// shortRun reports whether a run ended within crashLoopWindow of starting. A
// run that never started, recorded with a start at the epoch, is short.
func shortRun(t *containerTerminated) bool {
	if t == nil {
		return false
	}
	if !t.StartedAt.After(neverStarted) {
		return true
	}
	return t.FinishedAt.Sub(t.StartedAt) < crashLoopWindow
}

// longRunning reports whether the container has been running for at least
// crashLoopWindow.
func longRunning(r *containerRunning, now time.Time) bool {
	return r != nil && now.Sub(r.StartedAt) >= crashLoopWindow
}

// containerLabel is "container <name> " when the message must name the
// container, and empty when the role's subject already says which it is.
func containerLabel(role workloadRole, p workloadPod, name string) string {
	if name == role.mainContainer && len(p.containers()) == 1 {
		return ""
	}
	return "container " + name + " "
}

// lastExit describes how the container's previous run ended.
func lastExit(t containerTerminated) string {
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
