package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/podhealth"
)

// This file reads why a workload's pods are not ready: a container that keeps
// crashing, or a Deployment that gave up on its rollout. It knows nothing of
// any engine; the caller names the pods it reads through a workloadRole.
//
// Every message is built only from fields Kubernetes itself sets: restart
// counts, exit codes, and the kubelet's and scheduler's reasons. Telling a
// crash loop apart also reads the kubelet's container start and finish times.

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
		ReadyReplicas int                   `json:"readyReplicas"`
		Conditions    []podhealth.Condition `json:"conditions"`
	} `json:"status"`
}

// listWorkloadPods lists the pods matching selector in the agent's namespace,
// leaving out any being deleted: a terminating pod is on its way out and says
// nothing about the pod replacing it.
func (e *Executor) listWorkloadPods(ctx context.Context, selector string) ([]podhealth.Pod, error) {
	body, status, err := e.k8s.Get(ctx, e.namespacePath("pods")+"?labelSelector="+selector)
	if err != nil {
		return nil, fmt.Errorf("list pods %s: %w", selector, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list pods %s: HTTP %d", selector, status)
	}
	var list struct {
		Items []podhealth.Pod `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode pods %s: %w", selector, err)
	}
	live := make([]podhealth.Pod, 0, len(list.Items))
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
func unreadyWorkloadPhase(role workloadRole, dep workloadDeployment, pods []podhealth.Pod, now time.Time) (domain.Phase, string) {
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
func crashLoopMessage(role workloadRole, pods []podhealth.Pod, now time.Time) (string, bool) {
	p, c, ok := podhealth.WorstCrashLoop(pods, now)
	if !ok {
		return "", false
	}
	return role.subject + " keeps crashing: " + containerLabel(role, p, c.Name) + c.CrashSummary(), true
}

// containerLabel is "container <name> " when the message must name the
// container, and empty when the role's subject already says which it is.
func containerLabel(role workloadRole, p podhealth.Pod, name string) string {
	if name == role.mainContainer && len(p.Containers()) == 1 {
		return ""
	}
	return "container " + name + " "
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
func deadlineMessage(role workloadRole, dep workloadDeployment, pods []podhealth.Pod) string {
	deadline := "its progress deadline"
	if s := dep.Spec.ProgressDeadlineSeconds; s != nil {
		deadline = fmt.Sprintf("its %ds progress deadline", *s)
	}
	msg := role.subject + " did not become ready within " + deadline
	if reason := podhealth.PendingReason(pods); reason != "" {
		msg += " (" + reason + ")"
	}
	return msg
}
