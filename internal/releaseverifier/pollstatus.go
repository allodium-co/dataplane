package releaseverifier

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	ConditionPollSucceeded = "PollSucceeded"
	ReasonPollFailed       = "poll_failed"
	ReasonPollCompleted    = "poll_completed"

	pollFailedEventReason     = "PollFailed"
	pollFailureRecordDeadline = 15 * time.Second
)

type pollHistory struct {
	recalled      bool
	lastSuccessAt string
}

func (v *Verifier) PollOnce(ctx context.Context) (Release, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	v.recallLastSuccess(ctx)
	rel, err := v.poll(ctx)
	if err == nil {
		v.polls = pollHistory{recalled: true, lastSuccessAt: formatOptionalRFC3339(v.cfg.Now())}
		return rel, nil
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		v.recordPollFailure(ctx, err)
	}
	return rel, err
}

func (v *Verifier) recallLastSuccess(ctx context.Context) {
	if v.polls.recalled || v.store == nil {
		return
	}
	items, err := v.store.List(ctx)
	if err != nil {
		return
	}
	v.polls = pollHistory{recalled: true, lastSuccessAt: storedLastSuccess(items, string(v.cfg.Channel))}
}

func storedLastSuccess(items []Release, channel string) string {
	feedName := FeedStatusObjectName(channel)
	newest := time.Time{}
	for _, item := range items {
		if item.Metadata.Name == feedName && len(item.Status.Conditions) > 0 {
			return item.Status.LastSuccessAt
		}
		if checkedAt := perReleaseCheckTime(item, channel); checkedAt.After(newest) {
			newest = checkedAt
		}
	}
	return formatOptionalRFC3339(newest)
}

func perReleaseCheckTime(item Release, channel string) time.Time {
	if !strings.HasPrefix(item.Metadata.Name, releaseObjectPrefix) || item.Spec.Channel != channel {
		return time.Time{}
	}
	checkedAt, err := time.Parse(time.RFC3339, item.Status.LastCheckedAt)
	if err != nil {
		return time.Time{}
	}
	return checkedAt
}

func (v *Verifier) recordPollFailure(ctx context.Context, pollErr error) {
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pollFailureRecordDeadline)
	defer cancel()
	now := v.cfg.Now().UTC()
	rel := v.buildRefusedRelease(ReasonPollFailed, true, pollErr.Error(), nil, now)
	rel.Status.Checks = nil
	rel.Status.LastSuccessAt = v.polls.lastSuccessAt
	v.metrics.ObserveRefused(ReasonPollFailed, true)
	_, _ = v.saveRelease(recordCtx, v.withPollCondition(recordCtx, rel, Condition{
		Type:               ConditionPollSucceeded,
		Status:             ConditionFalse,
		Reason:             ReasonPollFailed,
		Message:            pollErr.Error(),
		LastTransitionTime: now.Format(time.RFC3339),
	}))
	if v.events != nil {
		_ = v.events.Record(recordCtx, "Warning", pollFailedEventReason, rel.Metadata.Name, pollErr.Error())
	}
}

func (v *Verifier) withCompletedPoll(ctx context.Context, rel Release, now time.Time) Release {
	rel.Status.LastSuccessAt = now.Format(time.RFC3339)
	return v.withPollCondition(ctx, rel, Condition{
		Type:               ConditionPollSucceeded,
		Status:             ConditionTrue,
		Reason:             ReasonPollCompleted,
		LastTransitionTime: now.Format(time.RFC3339),
	})
}

func (v *Verifier) withPollCondition(ctx context.Context, rel Release, cond Condition) Release {
	if v.store != nil {
		if previous, found, err := v.store.Get(ctx, rel.Metadata.Name); err == nil && found {
			cond = keepTransitionTime(previous.Status.Conditions, cond)
		}
	}
	rel.Status.Conditions = []Condition{cond}
	return rel
}

func keepTransitionTime(previous []Condition, cond Condition) Condition {
	i := slices.IndexFunc(previous, func(p Condition) bool {
		return p.Type == cond.Type && p.Status == cond.Status
	})
	if i >= 0 {
		cond.LastTransitionTime = previous[i].LastTransitionTime
	}
	return cond
}
