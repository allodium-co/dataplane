package releaseapplier

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"github.com/allodium-co/dataplane/internal/installconfig"
)

type session struct {
	*Applier
	state PlatformState
	saved PlatformStatus
	facts installconfig.Facts

	renewedAt time.Time
	feedRead  bool
}

func (a *Applier) openSession(ctx context.Context) (*session, bool, error) {
	state, found, err := a.deps.State.Get(ctx)
	s := &session{Applier: a, state: state}
	if err != nil {
		return s, false, err
	}
	if !found {
		if s.state, err = a.deps.State.Create(ctx); err != nil {
			return s, false, err
		}
	}
	now := a.cfg.Now()
	if lockHeldByOther(s.state.Status.Lock, a.cfg.Holder, now) {
		return s, false, nil
	}
	if s.state.Status.Phase == "" {
		s.state.Status.Phase = PhaseIdle
	}
	s.state.Status.LastCheckedAt = formatTime(now)
	if err := s.persist(ctx); err != nil {
		return s, false, err
	}
	return s, true, nil
}

func lockHeldByOther(lock *Lock, holder string, now time.Time) bool {
	if lock == nil || lock.Holder == "" || lock.Holder == holder {
		return false
	}
	renewed, ok := parseTime(lock.RenewedAt)
	return ok && now.Sub(renewed).Abs() < lockTTL
}

func (s *session) persist(ctx context.Context) error {
	now := s.cfg.Now()
	s.state.Status.Lock = &Lock{Holder: s.cfg.Holder, RenewedAt: formatTime(now)}
	next, err := s.deps.State.ReplaceStatus(ctx, s.state)
	if err != nil {
		return err
	}
	s.state = next
	s.saved = next.Status
	s.renewedAt = now
	s.metrics.observePhase(next.Status.Phase)
	return nil
}

func (s *session) persistIfChanged(ctx context.Context) error {
	if reflect.DeepEqual(s.state.Status, s.saved) {
		return nil
	}
	return s.persist(ctx)
}

func (s *session) renewIfDue(ctx context.Context) error {
	if s.cfg.Now().Sub(s.renewedAt) < s.cfg.LockRenewInterval {
		return nil
	}
	return s.persist(ctx)
}

func (s *session) pause(ctx context.Context) error {
	timer := time.NewTimer(s.cfg.StepPollInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return s.renewIfDue(ctx)
	}
}

func (s *session) getLive(ctx context.Context, key objectKey) (map[string]any, bool, error) {
	live, found, err := s.deps.Cluster.GetObject(ctx, key.apiVersion, key.kind, key.namespace, key.name)
	if err != nil {
		return nil, false, fmt.Errorf("read live object: %w", err)
	}
	return live, found, nil
}
