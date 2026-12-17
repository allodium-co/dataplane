package installwait

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/releaseapplier"
)

type read struct {
	status releaseapplier.PlatformStatus
	absent bool
	err    error
}

type script struct {
	reads  []read
	calls  int
	now    time.Time
	start  time.Time
	lines  []string
	onRead func(call int)
}

func (s *script) Get(context.Context) (releaseapplier.PlatformState, bool, error) {
	next := s.reads[min(s.calls, len(s.reads)-1)]
	s.calls++
	if s.onRead != nil {
		s.onRead(s.calls)
	}
	return releaseapplier.PlatformState{Status: next.status}, !next.absent && next.err == nil, next.err
}

func (s *script) sleep(ctx context.Context, d time.Duration) error {
	s.now = s.now.Add(d)
	return ctx.Err()
}

func (s *script) wait(ctx context.Context) (string, error) {
	s.start = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	s.now = s.start
	return Waiter{
		State:    s,
		Now:      func() time.Time { return s.now },
		Sleep:    s.sleep,
		Report:   func(line string) { s.lines = append(s.lines, line) },
		Timeout:  10 * time.Second,
		Interval: time.Second,
		Settle:   3 * time.Second,
	}.Wait(ctx)
}

func in(phase releaseapplier.Phase, reason, message string) read {
	return read{status: releaseapplier.PlatformStatus{Phase: phase, Reason: reason, Message: message}}
}

func afterAnInstall(r read) read {
	r.status.Applied = &releaseapplier.AppliedRelease{Version: "1.0.0"}
	return r
}

func TestWait(t *testing.T) {
	t.Parallel()
	var (
		absent   = read{absent: true}
		broken   = read{err: errors.New("connection\nrefused")}
		created  = in("", "", "")
		idle     = in(releaseapplier.PhaseIdle, "Waiting", "waiting for release 1.0.0")
		applying = in(releaseapplier.PhaseApplying, "", "")
		blocked  = in(releaseapplier.PhaseBlocked, "NoFeed", "the feed\n is unreachable")
		failed   = in(releaseapplier.PhaseFailed, "NoFeed", "the feed is unreachable")
		refused  = in(releaseapplier.PhaseBlocked, "Revoked", "release 1.0.0 is revoked")
	)
	cases := map[string]struct {
		reads   []read
		verdict string
		took    time.Duration
	}{
		"nothing, then applying, then applied": {
			[]read{absent, created, applying, afterAnInstall(in(releaseapplier.PhaseIdle, "", ""))},
			"installed: release 1.0.0", 3 * time.Second,
		},
		"a reason that holds": {
			[]read{blocked}, "not installed, unchanged for 3s: Blocked (NoFeed): the feed is unreachable", 3 * time.Second,
		},
		"a failure that holds": {
			[]read{applying, failed}, "not installed, unchanged for 3s: Failed (NoFeed): the feed is unreachable", 4 * time.Second,
		},
		"blocked, then applying": {
			[]read{blocked, blocked, applying, applying, applying, afterAnInstall(idle)}, "installed: release 1.0.0", 5 * time.Second,
		},
		"another reason starts the settle time over": {
			[]read{blocked, blocked, blocked, refused}, "not installed, unchanged for 3s: Blocked (Revoked): release 1.0.0 is revoked", 6 * time.Second,
		},
		"another phase starts the settle time over": {
			[]read{blocked, blocked, blocked, failed}, "not installed, unchanged for 3s: Failed (NoFeed): the feed is unreachable", 6 * time.Second,
		},
		"another message does not": {
			[]read{in(releaseapplier.PhaseBlocked, "NoFeed", "first"), blocked}, "not installed, unchanged for 3s: Blocked (NoFeed): the feed is unreachable", 3 * time.Second,
		},
		"a later release is blocked": {
			[]read{afterAnInstall(refused)}, "installed: release 1.0.0", 0,
		},
		"a later release failed": {
			[]read{afterAnInstall(failed)}, "installed: release 1.0.0", 0,
		},
		"idle until the timeout": {
			[]read{idle}, "not installed, timed out after 10s: Idle (Waiting): waiting for release 1.0.0", 10 * time.Second,
		},
		"nothing until the timeout": {
			[]read{absent}, "not installed, timed out after 10s: the release applier has not reported a state yet", 10 * time.Second,
		},
		"read errors before the state": {
			[]read{broken, broken, afterAnInstall(idle)}, "installed: release 1.0.0", 2 * time.Second,
		},
		"no verdict without a read that confirms it": {
			[]read{blocked, broken, broken, broken, broken, blocked}, "not installed, unchanged for 5s: Blocked (NoFeed): the feed is unreachable", 5 * time.Second,
		},
		"read errors after the state": {
			[]read{idle, broken}, "not installed, timed out after 10s: Idle (Waiting): waiting for release 1.0.0 (the last read failed: connection refused)", 10 * time.Second,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &script{reads: tc.reads}
			verdict, err := s.wait(t.Context())
			if err != nil || verdict != tc.verdict {
				t.Errorf("verdict = %q, %v, want %q", verdict, err, tc.verdict)
			}
			if took := s.now.Sub(s.start); took != tc.took {
				t.Errorf("returned after %s, want %s", took, tc.took)
			}
		})
	}
}

func TestWaitFailsOnlyWhenTheStateWasNeverRead(t *testing.T) {
	t.Parallel()
	cause := errors.New("forbidden")
	s := &script{reads: []read{{err: cause}}}
	if verdict, err := s.wait(t.Context()); verdict != "" || !errors.Is(err, ErrStateNeverRead) || !errors.Is(err, cause) {
		t.Errorf("verdict = %q, %v, want %v and %v", verdict, err, ErrStateNeverRead, cause)
	}
}

func TestWaitStopsWithItsContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	s := &script{reads: []read{in(releaseapplier.PhaseApplying, "", "")}, onRead: func(call int) {
		if call == 2 {
			cancel()
		}
	}}
	if verdict, err := s.wait(ctx); verdict != "" || !errors.Is(err, context.Canceled) || s.calls != 2 {
		t.Errorf("verdict = %q, %v after %d reads, want it cancelled after 2", verdict, err, s.calls)
	}

	interrupted := &script{reads: []read{in(releaseapplier.PhaseApplying, "", "")}}
	w := Waiter{
		State: interrupted, Now: time.Now, Report: func(string) {}, Timeout: time.Hour, Interval: time.Hour, Settle: time.Hour,
		Sleep: func(context.Context, time.Duration) error { return context.Canceled },
	}
	if verdict, err := w.Wait(t.Context()); verdict != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("interrupted while sleeping: verdict = %q, %v", verdict, err)
	}
}

func TestWaitReportsEachChangeOnce(t *testing.T) {
	t.Parallel()
	first, second := in(releaseapplier.PhaseBlocked, "NoFeed", "first"), in(releaseapplier.PhaseBlocked, "NoFeed", "second")
	s := &script{reads: []read{{absent: true}, {absent: true}, {err: errors.New("refused")}, first, first, second, second}}
	if _, err := s.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"the release applier has not reported a state yet",
		"cannot read the platform state, trying again: refused",
		"Blocked (NoFeed): first",
		"Blocked (NoFeed): second",
	}
	if !slices.Equal(s.lines, want) {
		t.Errorf("lines =\n%s\nwant\n%s", strings.Join(s.lines, "\n"), strings.Join(want, "\n"))
	}
}
