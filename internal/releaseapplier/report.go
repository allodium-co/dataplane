package releaseapplier

import (
	"context"
	"fmt"
	"log/slog"
)

const (
	ReleaseAppliedEventReason = "ReleaseApplied"
	ReleaseFailedEventReason  = "ReleaseFailed"
	ReleaseBlockedEventReason = "ReleaseBlocked"

	ReleaseRolledBackEventReason = "ReleaseRolledBack"
	RollbackFailedEventReason    = "RollbackFailed"
	RollbackHaltedEventReason    = "RollbackHalted"

	normalEvent  = "Normal"
	warningEvent = "Warning"
)

type reportedOutcome struct {
	phase  Phase
	reason string
	target Target
}

func outcomeIn(status PlatformStatus) reportedOutcome {
	result := reportedOutcome{phase: status.Phase, reason: status.Reason}
	if status.Target != nil {
		result.target = *status.Target
	}
	return result
}

func (a *Applier) reportedBefore(persisted PlatformStatus) reportedOutcome {
	if persisted.Phase != PhaseApplying {
		return outcomeIn(persisted)
	}
	if a.lastReported != nil {
		return *a.lastReported
	}
	if op := persisted.Operation; op != nil && op.BlockedReason != "" {
		return reportedOutcome{phase: PhaseBlocked, reason: op.BlockedReason, target: Target{Version: op.Version, Digest: op.Digest}}
	}
	return outcomeIn(persisted)
}

func (a *Applier) reportSettled(ctx context.Context, before reportedOutcome, kind outcomeKind, status PlatformStatus) {
	current := outcomeIn(status)
	a.lastReported = &current
	if current == before {
		return
	}
	switch kind {
	case kindRolledBack:
	case kindRollbackHalted:
		a.report(ctx, outcomeRollbackHalted, current.reason, warningEvent, RollbackHaltedEventReason, status.Message)
	case kindRollbackFailed:
		a.report(ctx, outcomeRollbackFailed, current.reason, warningEvent, RollbackFailedEventReason, status.Message)
	default:
		a.reportByPhase(ctx, current, status.Message)
	}
}

func (a *Applier) reportByPhase(ctx context.Context, current reportedOutcome, message string) {
	switch current.phase {
	case PhaseFailed:
		a.report(ctx, outcomeFailed, current.reason, warningEvent, ReleaseFailedEventReason, describeOutcome(current, "failed", message))
	case PhaseBlocked:
		a.report(ctx, outcomeBlocked, current.reason, warningEvent, ReleaseBlockedEventReason, describeOutcome(current, "is blocked", message))
	}
}

func describeOutcome(current reportedOutcome, verb, message string) string {
	subject := "the updater"
	if current.target.Version != "" {
		subject = "release " + current.target.Version
	}
	return fmt.Sprintf("%s %s (%s): %s", subject, verb, current.reason, message)
}

func (a *Applier) reportApplied(ctx context.Context, op Operation, rollback *Rollback) {
	if op.Trigger == TriggerRollback {
		a.report(ctx, outcomeRolledBack, "", warningEvent, ReleaseRolledBackEventReason, truncateMessage(rollback.describe(op.Version)))
		return
	}
	a.report(ctx, outcomeApplied, "", normalEvent, ReleaseAppliedEventReason, fmt.Sprintf("release %s is applied (%s)", op.Version, op.Trigger))
}

func (a *Applier) report(ctx context.Context, outcome, reason, eventType, eventReason, message string) {
	a.metrics.outcomes.WithLabelValues(outcome, reason).Inc()
	if a.deps.Events == nil {
		return
	}
	if err := a.deps.Events.Record(ctx, eventType, eventReason, PlatformStateObjectName, message); err != nil {
		slog.Warn("release applier could not record an event", "event", eventReason, "err", err)
	}
}
