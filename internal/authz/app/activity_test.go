package app

import (
	"fmt"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

// --- the recorder ---

func TestActivityRecorderKeepsTheLatestTime(t *testing.T) {
	r := NewActivityRecorder(time.Hour, 10)
	r.Record("s1", now.Add(2*time.Minute))
	r.Record("s1", now) // a slower replica's or request's earlier time
	r.Record("s2", now.Add(time.Minute))

	got := r.Snapshot(now.Add(3 * time.Minute))
	want := map[string]int64{"s1": now.Add(2 * time.Minute).Unix(), "s2": now.Add(time.Minute).Unix()}
	if !maps.Equal(got, want) {
		t.Fatalf("snapshot = %v, want %v", got, want)
	}
}

func TestActivityRecorderEmptySnapshotIsNotNil(t *testing.T) {
	got := NewActivityRecorder(time.Hour, 10).Snapshot(now)
	if got == nil || len(got) != 0 {
		t.Fatalf("snapshot = %#v, want an empty map", got)
	}
}

// An entry is kept for the whole retention and dropped after it, so the
// recorder forgets sessions nobody can still be timing.
func TestActivityRecorderRetention(t *testing.T) {
	r := NewActivityRecorder(ToolActivityRetention, 10)
	r.Record("s1", now)

	if got := r.Snapshot(now.Add(ToolActivityRetention)); got["s1"] != now.Unix() {
		t.Fatalf("snapshot at the retention = %v, want s1 kept", got)
	}
	if got := r.Snapshot(now.Add(ToolActivityRetention + time.Second)); len(got) != 0 {
		t.Fatalf("snapshot past the retention = %v, want s1 dropped", got)
	}
	if len(r.last) != 0 {
		t.Fatalf("entries = %v, want the expired one removed, not only hidden", r.last)
	}
}

// The agent's longest idle timeout must fit inside the retention, or a
// session idle that long would read as never used.
func TestToolActivityRetentionOutlastsTheLongestIdleTimeout(t *testing.T) {
	const longestIdleTimeout = 480 * time.Minute
	if ToolActivityRetention <= longestIdleTimeout {
		t.Fatalf("retention %s does not outlast the longest idle timeout %s", ToolActivityRetention, longestIdleTimeout)
	}
}

func TestActivityRecorderCap(t *testing.T) {
	tests := []struct {
		name    string
		records []struct {
			id string
			at time.Duration
		}
		want map[string]time.Duration
	}{
		{
			name: "full: the oldest goes",
			records: []struct {
				id string
				at time.Duration
			}{{"a", 0}, {"b", time.Minute}, {"c", 2 * time.Minute}, {"d", 3 * time.Minute}},
			want: map[string]time.Duration{"b": time.Minute, "c": 2 * time.Minute, "d": 3 * time.Minute},
		},
		{
			name: "full: expired entries go first, only they",
			records: []struct {
				id string
				at time.Duration
			}{{"b", 50 * time.Minute}, {"a", 0}, {"c", 55 * time.Minute}, {"d", 90 * time.Minute}},
			want: map[string]time.Duration{"b": 50 * time.Minute, "c": 55 * time.Minute, "d": 90 * time.Minute},
		},
		{
			name: "full: a known session evicts nothing",
			records: []struct {
				id string
				at time.Duration
			}{{"a", 0}, {"b", time.Minute}, {"c", 2 * time.Minute}, {"a", 3 * time.Minute}},
			want: map[string]time.Duration{"a": 3 * time.Minute, "b": time.Minute, "c": 2 * time.Minute},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := NewActivityRecorder(time.Hour, 3)
			var last time.Duration
			for _, rec := range tc.records {
				r.Record(rec.id, now.Add(rec.at))
				last = max(last, rec.at)
			}
			want := map[string]int64{}
			for id, at := range tc.want {
				want[id] = now.Add(at).Unix()
			}
			if len(r.last) != 3 {
				t.Fatalf("entries = %v, want the cap of 3", r.last)
			}
			if got := r.Snapshot(now.Add(last)); !maps.Equal(got, want) {
				t.Fatalf("snapshot = %v, want %v", got, want)
			}
		})
	}
}

// Check runs on many goroutines at once, and the agent reads meanwhile.
// Run with -race to see a missing lock; without it, the counts still show
// no update was lost.
func TestActivityRecorderIsSafeForConcurrentUse(t *testing.T) {
	const writers, sessions, rounds = 8, 50, 20
	r := NewActivityRecorder(time.Hour, toolActivityMaxEntries)
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for i := range rounds {
				for s := range sessions {
					r.Record(fmt.Sprintf("s%d", s), now.Add(time.Duration(w*rounds+i)*time.Second))
				}
				_ = r.Snapshot(now)
			}
		})
	}
	wg.Wait()

	got := r.Snapshot(now)
	if len(got) != sessions {
		t.Fatalf("sessions = %d, want %d", len(got), sessions)
	}
	latest := now.Add(time.Duration(writers*rounds-1) * time.Second).Unix()
	for id, at := range got {
		if at != latest {
			t.Fatalf("%s = %d, want the latest time %d", id, at, latest)
		}
	}
}

// --- the checker's hook ---

func TestToolActivityStartsEmpty(t *testing.T) {
	r := newToolRig(t)
	if got := r.checker.ToolActivity(); got == nil || len(got) != 0 {
		t.Fatalf("activity = %#v, want an empty map", got)
	}
}

// The redirect that completes a sign-in is the first activity: the user
// just opened the tool.
func TestToolActivityRecordsTheSignIn(t *testing.T) {
	r := newToolRig(t)
	r.signIn(t)

	if got, want := r.checker.ToolActivity(), map[string]int64{toolSID: now.Unix()}; !maps.Equal(got, want) {
		t.Fatalf("activity = %v, want %v", got, want)
	}
}

// Every request the cookie admits is activity, at the checker's clock, on
// the tool host and on the identity host alike.
func TestToolActivityRecordsAllowedRequests(t *testing.T) {
	r := newToolRig(t)
	toolCookie := r.signIn(t)
	identityCookie := r.signInOn(t, identityRoute("/"))

	r.clock.t = now.Add(10 * time.Minute)
	if d := r.checker.Check(t.Context(), toolReq(withCookie(toolCookie))); !d.Allow {
		t.Fatalf("tool host request = %+v, want allowed", d)
	}
	if got := r.checker.ToolActivity()[toolSID]; got != r.clock.t.Unix() {
		t.Fatalf("activity after a tool host request = %d, want %d", got, r.clock.t.Unix())
	}

	r.clock.t = now.Add(20 * time.Minute)
	d := r.checker.Check(t.Context(), toolReq(func(q *domain.Request) {
		identityRoute("/api/status")(q)
		withCookie(identityCookie)(q)
	}))
	if !d.Allow {
		t.Fatalf("identity host request = %+v, want allowed", d)
	}
	if got := r.checker.ToolActivity()[toolSID]; got != r.clock.t.Unix() {
		t.Fatalf("activity after an identity host request = %d, want %d", got, r.clock.t.Unix())
	}
}

// The workspace reading the kernel status with the owner's token is the
// user at the tool, as much as a cookie request is.
func TestToolActivityRecordsTheKernelStatus(t *testing.T) {
	r := newToolRig(t)
	if d := r.checker.Check(t.Context(), kernelStatusRead{}.build(t)); !d.Allow {
		t.Fatalf("kernel status = %+v, want allowed", d)
	}
	if got, want := r.checker.ToolActivity(), map[string]int64{toolSID: now.Unix()}; !maps.Equal(got, want) {
		t.Fatalf("activity = %v, want %v", got, want)
	}
}

// A refusal is never activity: anyone can send one, so counting it would
// let a stranger keep someone's session from idling out.
func TestToolActivityIgnoresRefusals(t *testing.T) {
	r := newToolRig(t)
	cookie := r.signIn(t)
	r.clock.t = now.Add(10 * time.Minute)

	refused := map[string]domain.Request{
		"no cookie":               toolReq(nil),
		"unknown cookie":          toolReq(withCookie("nope")),
		"unknown code":            toolReq(func(q *domain.Request) { q.Path = "/?__allodium_code=nope" }),
		"another's host":          toolReq(func(q *domain.Request) { withCookie(cookie)(q); q.Host = "t-s2.dp.example.com" }),
		"framed, no cookie":       toolReq(func(q *domain.Request) { q.SecFetchDest = "iframe" }),
		"kernel status, no token": kernelStatusRead{req: func(q *domain.Request) { q.Authorization, q.DPoP = "", "" }}.build(t),
	}
	for name, req := range refused {
		if d := r.checker.Check(t.Context(), req); d.Allow || d.Reason == domain.ReasonToolSignedIn {
			t.Fatalf("%s: decision = %+v, want a refusal", name, d)
		}
	}
	if got, want := r.checker.ToolActivity(), map[string]int64{toolSID: now.Unix()}; !maps.Equal(got, want) {
		t.Fatalf("activity = %v, want only the sign-in's %v", got, want)
	}
}
