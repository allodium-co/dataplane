package podhealth

import (
	"cmp"
	"fmt"
	"slices"
	"time"
)

const (
	CrashLoopRestarts = 3
	CrashLoopWindow   = 10 * time.Minute

	ReasonUnschedulable = "Unschedulable"
)

var startOfARunThatNeverStarted = time.Unix(0, 0)

type Pod struct {
	Metadata struct {
		Name              string  `json:"name"`
		DeletionTimestamp *string `json:"deletionTimestamp"`
	} `json:"metadata"`
	Status struct {
		Conditions            []Condition       `json:"conditions"`
		InitContainerStatuses []ContainerStatus `json:"initContainerStatuses"`
		ContainerStatuses     []ContainerStatus `json:"containerStatuses"`
	} `json:"status"`
}

type Condition struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type ContainerStatus struct {
	Name         string `json:"name"`
	RestartCount int    `json:"restartCount"`
	State        struct {
		Waiting    *Waiting    `json:"waiting"`
		Running    *Running    `json:"running"`
		Terminated *Terminated `json:"terminated"`
	} `json:"state"`
	LastState struct {
		Terminated *Terminated `json:"terminated"`
	} `json:"lastState"`
}

type Waiting struct {
	Reason string `json:"reason"`
}

type Running struct {
	StartedAt time.Time `json:"startedAt"`
}

type Terminated struct {
	Reason     string    `json:"reason"`
	ExitCode   int       `json:"exitCode"`
	StartedAt  time.Time `json:"startedAt"`
	FinishedAt time.Time `json:"finishedAt"`
}

func (p Pod) Containers() []ContainerStatus {
	return slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses)
}

func (c ContainerStatus) CrashLooping(now time.Time) bool {
	return c.RestartCount >= CrashLoopRestarts &&
		!c.State.Terminated.succeeded() &&
		c.latestEndedRun().shortRun() &&
		!c.State.Running.longRunning(now)
}

func (c ContainerStatus) latestEndedRun() *Terminated {
	return cmp.Or(c.State.Terminated, c.LastState.Terminated)
}

func (c ContainerStatus) CrashSummary() string {
	summary := fmt.Sprintf("restarted %d times", c.RestartCount)
	ended := c.latestEndedRun()
	if ended == nil {
		return summary
	}
	return summary + ended.lastExit()
}

func (t *Terminated) lastExit() string {
	if t.Reason == "" {
		return fmt.Sprintf(", last exit code %d", t.ExitCode)
	}
	return fmt.Sprintf(", last exit %s (exit code %d)", t.Reason, t.ExitCode)
}

func (t *Terminated) succeeded() bool {
	return t != nil && t.ExitCode == 0
}

func (t *Terminated) shortRun() bool {
	if t == nil {
		return false
	}
	if !t.StartedAt.After(startOfARunThatNeverStarted) {
		return true
	}
	return t.FinishedAt.Sub(t.StartedAt) < CrashLoopWindow
}

func (r *Running) longRunning(now time.Time) bool {
	return r != nil && now.Sub(r.StartedAt) >= CrashLoopWindow
}

func WorstCrashLoop(pods []Pod, now time.Time) (Pod, ContainerStatus, bool) {
	return mostRestarted(pods, func(c ContainerStatus) bool { return c.CrashLooping(now) })
}

func WorstCrashLoopBetweenRuns(pods []Pod, now time.Time) (Pod, ContainerStatus, bool) {
	return mostRestarted(pods, func(c ContainerStatus) bool { return c.State.Running == nil && c.CrashLooping(now) })
}

func mostRestarted(pods []Pod, counts func(ContainerStatus) bool) (Pod, ContainerStatus, bool) {
	var (
		worstPod Pod
		worst    ContainerStatus
		found    bool
	)
	for _, pod := range pods {
		for _, container := range pod.Containers() {
			if counts(container) && (!found || container.RestartCount > worst.RestartCount) {
				worstPod, worst, found = pod, container, true
			}
		}
	}
	return worstPod, worst, found
}

func PendingReason(pods []Pod) string {
	for _, pod := range pods {
		if reason := waitingReason(pod); reason != "" {
			return reason
		}
	}
	for _, pod := range pods {
		if reason := UnscheduledReason(pod); reason != "" {
			return reason
		}
	}
	return ""
}

func waitingReason(pod Pod) string {
	for _, container := range pod.Containers() {
		if container.State.Waiting != nil && container.State.Waiting.Reason != "" {
			return container.State.Waiting.Reason
		}
	}
	return ""
}

func UnscheduledReason(pod Pod) string {
	for _, condition := range pod.Status.Conditions {
		if condition.Type == "PodScheduled" && condition.Status == "False" {
			return condition.Reason
		}
	}
	return ""
}
