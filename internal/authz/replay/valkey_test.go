package replay

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

const (
	prefix = "authz:dpop:"
	ttl    = 2 * time.Minute
	// warming is the window a store refuses claims for after it finds the
	// warm marker missing: ttl plus the margin.
	warming = ttl + 5*time.Second
	owner   = "0wner"
)

func newStore(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	mr.RequireAuth("s3cret")
	s := New(mr.Addr(), "s3cret", prefix, plaintext)
	t.Cleanup(func() { _ = s.Close() })
	return s, mr
}

// newWarmStore is a store whose warming window, opened by the first Arm,
// has passed.
func newWarmStore(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	s, mr := newStore(t)
	if _, err := s.Arm(t.Context(), ttl); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(warming)
	return s, mr
}

func claim(t *testing.T, s *Store, key, owner string, limit int) domain.ProofClaim {
	t.Helper()
	c, err := s.Claim(t.Context(), key, owner, ttl, limit)
	if err != nil {
		t.Fatalf("Claim(%s): %v", key, err)
	}
	return c
}

func wantClaim(t *testing.T, got domain.ProofClaim, outcome domain.ClaimOutcome, retryAfter time.Duration) {
	t.Helper()
	if got.Outcome != outcome || got.RetryAfter != retryAfter {
		t.Fatalf("claim = %+v, want outcome %d retry after %v", got, outcome, retryAfter)
	}
}

func TestClaim(t *testing.T) {
	s, mr := newWarmStore(t)

	wantClaim(t, claim(t, s, "jti-1", owner, 10), domain.ClaimFirstUse, 0)
	if !mr.Exists(prefix + "jti-1") {
		t.Fatal("proof key not written under the prefix")
	}
	if got := mr.TTL(prefix + "jti-1"); got != ttl {
		t.Fatalf("proof key ttl = %v, want %v", got, ttl)
	}
	if got, _ := mr.Get(prefix + "q:" + owner); got != "1" {
		t.Fatalf("quota counter = %q, want 1", got)
	}
	if got := mr.TTL(prefix + "q:" + owner); got != ttl {
		t.Fatalf("quota counter ttl = %v, want the replay window", got)
	}

	wantClaim(t, claim(t, s, "jti-1", owner, 10), domain.ClaimReplayed, 0)
	wantClaim(t, claim(t, s, "jti-2", owner, 10), domain.ClaimFirstUse, 0)
}

func TestClaimTTLRoundsUp(t *testing.T) {
	s, mr := newStore(t)
	ctx := t.Context()
	if _, err := s.Arm(ctx, 1500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if got := mr.TTL(prefix + warmingKey); got != 7*time.Second {
		t.Fatalf("warming ttl = %v, want 7s (2s rounded up, plus the margin)", got)
	}
	mr.FastForward(7 * time.Second)
	c, err := s.Claim(ctx, "jti", owner, 1500*time.Millisecond, 10)
	if err != nil || c.Outcome != domain.ClaimFirstUse {
		t.Fatalf("claim = %+v, %v; want a first use", c, err)
	}
	if got := mr.TTL(prefix + "jti"); got != 2*time.Second {
		t.Fatalf("proof key ttl = %v, want 2s (rounded up)", got)
	}
	if got := mr.TTL(prefix + "q:" + owner); got != 2*time.Second {
		t.Fatalf("quota counter ttl = %v, want 2s (rounded up)", got)
	}
}

func TestClaimExpires(t *testing.T) {
	s, mr := newWarmStore(t)
	claim(t, s, "jti", owner, 10)
	mr.FastForward(ttl)
	wantClaim(t, claim(t, s, "jti", owner, 10), domain.ClaimFirstUse, 0)
}

// A store that has never been armed, as on a first install or after a
// restart, refuses every claim for the warming window and records nothing,
// then serves claims as usual.
func TestClaimWarmsAnEmptyStore(t *testing.T) {
	s, mr := newStore(t)

	wantClaim(t, claim(t, s, "jti", owner, 10), domain.ClaimWarming, warming)
	if !mr.Exists(prefix+warmKey) || mr.TTL(prefix+warmKey) != 0 {
		t.Fatal("the warm marker must be written without a TTL")
	}
	if mr.Exists(prefix+"jti") || mr.Exists(prefix+"q:"+owner) {
		t.Fatal("a warming claim must record nothing")
	}

	mr.FastForward(warming - 10*time.Second)
	wantClaim(t, claim(t, s, "jti", owner, 10), domain.ClaimWarming, 10*time.Second)

	mr.FastForward(10 * time.Second)
	wantClaim(t, claim(t, s, "jti", owner, 10), domain.ClaimFirstUse, 0)
}

// Valkey keeps nothing across a restart, which FLUSHALL stands in for: a
// proof claimed before it must not pass as unused after it.
func TestClaimAfterFlushAllWarmsAgain(t *testing.T) {
	s, mr := newWarmStore(t)
	wantClaim(t, claim(t, s, "jti", owner, 10), domain.ClaimFirstUse, 0)

	mr.FlushAll()

	wantClaim(t, claim(t, s, "jti", owner, 10), domain.ClaimWarming, warming)
	mr.FastForward(warming)
	wantClaim(t, claim(t, s, "jti", owner, 10), domain.ClaimFirstUse, 0)
}

// The quota counts first uses only: replays neither count nor, once the
// subject is over, get recorded; other subjects are unaffected; and the
// count resets with its window.
func TestClaimQuota(t *testing.T) {
	s, mr := newWarmStore(t)
	const limit = 3

	wantClaim(t, claim(t, s, "jti-1", owner, limit), domain.ClaimFirstUse, 0)
	wantClaim(t, claim(t, s, "jti-2", owner, limit), domain.ClaimFirstUse, 0)
	for range 5 {
		wantClaim(t, claim(t, s, "jti-1", owner, limit), domain.ClaimReplayed, 0)
	}
	if got, _ := mr.Get(prefix + "q:" + owner); got != "2" {
		t.Fatalf("quota counter = %q after two first uses and five replays, want 2", got)
	}
	wantClaim(t, claim(t, s, "jti-3", owner, limit), domain.ClaimFirstUse, 0)

	mr.FastForward(30 * time.Second)
	wantClaim(t, claim(t, s, "jti-4", owner, limit), domain.ClaimOverQuota, ttl-30*time.Second)
	if mr.Exists(prefix + "jti-4") {
		t.Fatal("an over-quota claim must not record the proof")
	}
	wantClaim(t, claim(t, s, "jti-4", "other", limit), domain.ClaimFirstUse, 0)

	mr.FastForward(ttl - 30*time.Second)
	wantClaim(t, claim(t, s, "jti-5", owner, limit), domain.ClaimFirstUse, 0)
}

// A counter without a TTL would lock its subject out for good; the quota
// check gives it the window.
func TestClaimQuotaCounterWithoutTTLExpires(t *testing.T) {
	s, mr := newWarmStore(t)
	if err := mr.Set(prefix+"q:"+owner, "3"); err != nil {
		t.Fatal(err)
	}
	wantClaim(t, claim(t, s, "jti", owner, 3), domain.ClaimOverQuota, ttl)
	if got := mr.TTL(prefix + "q:" + owner); got != ttl {
		t.Fatalf("quota counter ttl = %v, want %v", got, ttl)
	}
}

// Arm runs the same arming as a claim: it opens the window on an empty
// store, reports what is left of it without restarting it, reports 0 once
// warm, and opens it again after the store is emptied. A claim made while
// Arm's window runs is refused in that same window.
func TestArm(t *testing.T) {
	s, mr := newStore(t)
	arm := func() time.Duration {
		t.Helper()
		left, err := s.Arm(t.Context(), ttl)
		if err != nil {
			t.Fatal(err)
		}
		return left
	}

	if left := arm(); left != warming {
		t.Fatalf("first arm = %v, want %v", left, warming)
	}
	if !mr.Exists(prefix+warmKey) || mr.TTL(prefix+warmKey) != 0 {
		t.Fatal("the warm marker must be written without a TTL")
	}
	mr.FastForward(20 * time.Second)
	if left := arm(); left != warming-20*time.Second {
		t.Fatalf("arm during warming = %v, want %v", left, warming-20*time.Second)
	}
	wantClaim(t, claim(t, s, "jti", owner, 10), domain.ClaimWarming, warming-20*time.Second)

	mr.FastForward(warming - 20*time.Second)
	if left := arm(); left != 0 {
		t.Fatalf("arm once warm = %v, want 0", left)
	}
	wantClaim(t, claim(t, s, "jti", owner, 10), domain.ClaimFirstUse, 0)

	mr.FlushAll()
	if left := arm(); left != warming {
		t.Fatalf("arm after FLUSHALL = %v, want %v", left, warming)
	}
}

func TestClaimRejectsBadArguments(t *testing.T) {
	s, _ := newWarmStore(t)
	for _, tc := range []struct {
		ttl   time.Duration
		limit int
	}{{0, 1}, {-time.Second, 1}, {ttl, 0}, {ttl, -1}} {
		if _, err := s.Claim(t.Context(), "jti", owner, tc.ttl, tc.limit); err == nil {
			t.Fatalf("ttl %v, limit %d must be rejected", tc.ttl, tc.limit)
		}
	}
	for _, d := range []time.Duration{0, -time.Second} {
		if _, err := s.Arm(t.Context(), d); err == nil {
			t.Fatalf("arm ttl %v must be rejected", d)
		}
	}
}

func TestToClaimRejectsAMalformedReply(t *testing.T) {
	for _, res := range [][]int64{nil, {0}, {0, 0, 0}, {4, 0}, {-1, 0}} {
		if _, err := toClaim(res); err == nil {
			t.Fatalf("reply %v must be rejected", res)
		}
	}
}

func TestServerDown(t *testing.T) {
	s, mr := newStore(t)
	if err := s.Ping(t.Context()); err != nil {
		t.Fatalf("ping while up: %v", err)
	}
	mr.Close()
	if _, err := s.Claim(t.Context(), "jti", owner, ttl, 10); err == nil || !strings.Contains(err.Error(), "replay: claim") {
		t.Fatalf("Claim err = %v, want a claim error", err)
	}
	if _, err := s.Arm(t.Context(), ttl); err == nil || !strings.Contains(err.Error(), "replay: arm") {
		t.Fatalf("Arm err = %v, want an arm error", err)
	}
	if err := s.Ping(t.Context()); err == nil {
		t.Fatal("ping must fail while Valkey is down")
	}
}

// After Valkey restarts it has no scripts cached; the store falls back from
// EVALSHA to EVAL rather than failing.
func TestClaimAfterScriptFlush(t *testing.T) {
	s, _ := newWarmStore(t)
	claim(t, s, "jti-1", owner, 10)
	if err := s.client.ScriptFlush(context.Background()).Err(); err != nil {
		t.Fatal(err)
	}
	wantClaim(t, claim(t, s, "jti-2", owner, 10), domain.ClaimFirstUse, 0)
}

// plaintext dials Valkey without TLS, for the tests whose subject is the
// store rather than the transport; test/symptom covers the store over TLS.
var plaintext = (&net.Dialer{}).DialContext

// A store given no dialer connects nowhere rather than falling back to
// plaintext.
func TestNoDialerConnectsNowhere(t *testing.T) {
	mr := miniredis.RunT(t)
	s := New(mr.Addr(), "", "p:", nil)
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Ping(t.Context()); err == nil {
		t.Fatal("ping without a dialer reached Valkey")
	}
}

func TestWrongPassword(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.RequireAuth("right")
	s := New(mr.Addr(), "wrong", "p:", plaintext)
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Ping(t.Context()); err == nil {
		t.Fatal("ping must fail with the wrong password")
	}
}

func TestRoundUpToSecond(t *testing.T) {
	tests := []struct{ in, want time.Duration }{
		{time.Second, time.Second},
		{time.Millisecond, time.Second},
		{120 * time.Second, 120 * time.Second},
		{120*time.Second + time.Nanosecond, 121 * time.Second},
	}
	for _, tc := range tests {
		if got := roundUpToSecond(tc.in); got != tc.want {
			t.Errorf("roundUpToSecond(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
