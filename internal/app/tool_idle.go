package app

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

// toolIdleState is what the reconciler remembers between passes to stop
// idle tool sessions. Reconcile passes run one at a time on the Run
// goroutine, so it needs no lock.
type toolIdleState struct {
	// seeded is set once stopped has been filled from the status the
	// previous agent wrote.
	seeded bool
	// lastActive is the latest activity seen for each running session. The
	// gateway keeps its times in memory, so a gateway restart forgets them;
	// a time seen once keeps counting here.
	lastActive map[string]time.Time
	// stopped is every session this agent, or the one before it, stopped
	// for idleness. Its ID is spent: it is never started again, whatever
	// the desired state says, until the control plane drops it from the
	// spec.
	stopped map[string]struct{}
}

func newToolIdleState() toolIdleState {
	return toolIdleState{lastActive: map[string]time.Time{}, stopped: map[string]struct{}{}}
}

// toolActivity is one pass's reading of tool session activity. A session
// without an entry, or any session when err is set, has no reading.
type toolActivity struct {
	sessions map[string]domain.ToolSessionActivity
	err      error
}

func (a toolActivity) of(id string) (domain.ToolSessionActivity, bool) {
	if a.err != nil {
		return domain.ToolSessionActivity{}, false
	}
	s, ok := a.sessions[id]
	return s, ok && !s.StartedAt.IsZero()
}

// seedIdleToolSessions fills the spent session IDs, once, from the status
// the previous agent wrote, so a session stopped for idleness stays stopped
// across an agent restart while the control plane still asks for it. It
// reports false when that status cannot be read: the pass must then not
// run, because the status it would write replaces the tool sessions'
// statuses and so would erase the very record a retry needs to read. It
// reads the object the pass has just read, so the next pass is likely to
// succeed.
func (r *Reconciler) seedIdleToolSessions(ctx context.Context) bool {
	if r.idle.seeded {
		return true
	}
	observed, err := r.store.ObservedStatus(ctx)
	if err != nil {
		slog.Warn("reconciler: cannot read the previous status for tool sessions stopped as idle; skipping this pass", "err", err)
		return false
	}
	for _, s := range observed.ToolSessions {
		if s.Reason == clusterspec.ToolSessionReasonIdle {
			r.idle.stopped[s.ID] = struct{}{}
		}
	}
	r.idle.seeded = true
	return true
}

// pruneIdleToolSessions forgets every session the spec no longer has. The
// control plane drops a session once it has seen it stopped, and an ID is
// never reused, so nothing is lost.
func (r *Reconciler) pruneIdleToolSessions(desired []domain.ToolSessionSpec) {
	keep := make(map[string]struct{}, len(desired))
	for _, s := range desired {
		keep[s.ID] = struct{}{}
	}
	for id := range r.idle.stopped {
		if _, ok := keep[id]; !ok {
			delete(r.idle.stopped, id)
		}
	}
	for id := range r.idle.lastActive {
		if _, ok := keep[id]; !ok {
			delete(r.idle.lastActive, id)
		}
	}
}

// readToolActivity reads activity once for the pass, and only when a
// session could be stopped for idleness in it: one that exists and is
// wanted running and not already stopped as idle.
func (r *Reconciler) readToolActivity(ctx context.Context, desired []domain.ToolSessionSpec, existing []string) toolActivity {
	if len(existing) == 0 || !r.anyToolSessionToWatch(desired) {
		return toolActivity{}
	}
	sessions, err := r.workload.ToolSessionActivity(ctx)
	if err != nil {
		slog.Warn("reconciler: cannot read tool session activity, stopping no session as idle this pass", "err", err)
	}
	return toolActivity{sessions: sessions, err: err}
}

func (r *Reconciler) anyToolSessionToWatch(desired []domain.ToolSessionSpec) bool {
	for _, s := range desired {
		if _, spent := r.idle.stopped[s.ID]; !spent && s.DesiredPhase != clusterspec.PhaseStopped {
			return true
		}
	}
	return false
}

// toolSessionIdle reports whether a running session has gone its idle
// timeout without use: since the latest of its start, any activity seen for
// it, and this agent's own start, since activity read before then is gone. A busy session counts as in use now. Activity reported after now
// counts as now: a reading from the future, whether clock skew or a forged
// answer, keeps a session no longer than use now would. A session with no
// reading is never idle, since a check that cannot see a session must not
// stop it.
func (r *Reconciler) toolSessionIdle(s domain.ToolSessionSpec, activity toolActivity) bool {
	a, ok := activity.of(s.ID)
	if !ok {
		return false
	}
	now := r.now()
	last := latestTime(r.idle.lastActive[s.ID], earliestTime(a.LastActive, now))
	if a.Busy {
		last = now
	}
	r.idle.lastActive[s.ID] = last
	return now.Sub(latestTime(latestTime(last, a.StartedAt), r.startedAt)) >= s.IdleTimeout()
}

// stopIdleToolSession spends the session's ID, then stops it.
func (r *Reconciler) stopIdleToolSession(ctx context.Context, s domain.ToolSessionSpec) domain.ToolSessionStatus {
	slog.Info("reconciler: stopping idle tool session", "id", s.ID, "idle_timeout", s.IdleTimeout())
	r.idle.stopped[s.ID] = struct{}{}
	delete(r.idle.lastActive, s.ID)
	return r.keepIdleToolSessionStopped(ctx, s)
}

// keepIdleToolSessionStopped stops a spent session on every pass, so a pod
// that reappeared, or a stop that failed, is dealt with, and reports it
// stopped as idle. A failed stop is reported as an error that still carries
// the idle reason, because the status is what reseeds the spent IDs after
// an agent restart. The message is a fixed template, never anything the
// session did.
func (r *Reconciler) keepIdleToolSessionStopped(ctx context.Context, s domain.ToolSessionSpec) domain.ToolSessionStatus {
	if err := r.workload.EnsureToolSessionStopped(ctx, s.ID); err != nil {
		return domain.ToolSessionStatus{ID: s.ID, Phase: clusterspec.PhaseError, Message: err.Error(), Reason: clusterspec.ToolSessionReasonIdle}
	}
	return domain.ToolSessionStatus{
		ID:      s.ID,
		Phase:   clusterspec.PhaseStopped,
		Message: fmt.Sprintf("stopped after %d minutes idle", int(s.IdleTimeout()/time.Minute)),
		Reason:  clusterspec.ToolSessionReasonIdle,
	}
}

func (r *Reconciler) idleToolSessionSpent(id string) bool {
	_, spent := r.idle.stopped[id]
	return spent
}

func earliestTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func latestTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
