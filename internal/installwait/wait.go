package installwait

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/allodium-co/dataplane/internal/releaseapplier"
)

var ErrStateNeverRead = errors.New("the platform state could not be read even once")

type StateReader interface {
	Get(ctx context.Context) (releaseapplier.PlatformState, bool, error)
}

type Waiter struct {
	State    StateReader
	Now      func() time.Time
	Sleep    func(ctx context.Context, d time.Duration) error
	Report   func(line string)
	Timeout  time.Duration
	Interval time.Duration
	Settle   time.Duration
}

type condition struct {
	phase  releaseapplier.Phase
	reason string
}

type observation struct {
	status    releaseapplier.PlatformStatus
	since     time.Time
	everRead  bool
	readError error
	reported  string
}

func (w Waiter) Wait(ctx context.Context) (string, error) {
	var seen observation
	deadline := w.Now().Add(w.Timeout)
	for {
		state, _, err := w.State.Get(ctx)
		if ctx.Err() != nil {
			return "", fmt.Errorf("stopped before the install had a verdict: %w", ctx.Err())
		}
		now := w.Now()
		seen.record(state.Status, err, now)
		w.reportChange(&seen)
		if verdict := w.verdict(seen, now); verdict != "" {
			return verdict, nil
		}
		remaining := deadline.Sub(now)
		if remaining <= 0 {
			return w.timedOut(seen)
		}
		if err := w.Sleep(ctx, min(w.Interval, remaining)); err != nil {
			return "", fmt.Errorf("stopped before the install had a verdict: %w", err)
		}
	}
}

func (o *observation) record(status releaseapplier.PlatformStatus, err error, now time.Time) {
	o.readError = err
	if err != nil {
		return
	}
	if !o.everRead || conditionOf(status) != conditionOf(o.status) {
		o.since = now
	}
	o.everRead = true
	o.status = status
}

func conditionOf(status releaseapplier.PlatformStatus) condition {
	return condition{phase: status.Phase, reason: status.Reason}
}

func (w Waiter) reportChange(seen *observation) {
	line := describe(seen.status)
	if seen.readError != nil {
		line = "cannot read the platform state, trying again: " + onOneLine(seen.readError.Error())
	}
	if line != seen.reported {
		seen.reported = line
		w.Report(line)
	}
}

func (w Waiter) verdict(seen observation, now time.Time) string {
	if seen.readError != nil {
		return ""
	}
	if applied := seen.status.Applied; applied != nil {
		return "installed: release " + applied.Version
	}
	if held := now.Sub(seen.since); stopped(seen.status.Phase) && held >= w.Settle {
		return fmt.Sprintf("not installed, unchanged for %s: %s", held.Round(time.Second), describe(seen.status))
	}
	return ""
}

func stopped(phase releaseapplier.Phase) bool {
	return phase == releaseapplier.PhaseBlocked || phase == releaseapplier.PhaseFailed
}

func (w Waiter) timedOut(seen observation) (string, error) {
	if !seen.everRead {
		return "", fmt.Errorf("%w in %s: %w", ErrStateNeverRead, w.Timeout, seen.readError)
	}
	verdict := fmt.Sprintf("not installed, timed out after %s: %s", w.Timeout, describe(seen.status))
	if seen.readError != nil {
		verdict += " (the last read failed: " + onOneLine(seen.readError.Error()) + ")"
	}
	return verdict, nil
}

func describe(status releaseapplier.PlatformStatus) string {
	if status.Phase == "" {
		return "the release applier has not reported a state yet"
	}
	line := string(status.Phase)
	if status.Reason != "" {
		line += " (" + status.Reason + ")"
	}
	if message := onOneLine(status.Message); message != "" {
		line += ": " + message
	}
	return line
}

func onOneLine(text string) string {
	return strings.Join(strings.Fields(text), " ")
}
