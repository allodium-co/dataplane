package replay

import (
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func newStore(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	mr.RequireAuth("s3cret")
	s := New(mr.Addr(), "s3cret", "authz:dpop:")
	t.Cleanup(func() { _ = s.Close() })
	return s, mr
}

func TestFirstUse(t *testing.T) {
	s, mr := newStore(t)
	ctx := t.Context()

	first, err := s.FirstUse(ctx, "jti-1", 2*time.Minute)
	if err != nil || !first {
		t.Fatalf("first use = %v, %v; want true", first, err)
	}
	if !mr.Exists("authz:dpop:jti-1") {
		t.Fatal("key not written under the prefix")
	}
	if got := mr.TTL("authz:dpop:jti-1"); got != 2*time.Minute {
		t.Fatalf("ttl = %v, want 2m", got)
	}

	again, err := s.FirstUse(ctx, "jti-1", 2*time.Minute)
	if err != nil || again {
		t.Fatalf("second use = %v, %v; want false", again, err)
	}

	other, err := s.FirstUse(ctx, "jti-2", 2*time.Minute)
	if err != nil || !other {
		t.Fatalf("other key = %v, %v; want true", other, err)
	}
}

func TestFirstUseTTLRoundsUp(t *testing.T) {
	s, mr := newStore(t)
	if _, err := s.FirstUse(t.Context(), "jti", 1500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if got := mr.TTL("authz:dpop:jti"); got != 2*time.Second {
		t.Fatalf("ttl = %v, want 2s (rounded up)", got)
	}
}

func TestFirstUseExpires(t *testing.T) {
	s, mr := newStore(t)
	ctx := t.Context()
	if _, err := s.FirstUse(ctx, "jti", time.Minute); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(time.Minute)
	first, err := s.FirstUse(ctx, "jti", time.Minute)
	if err != nil || !first {
		t.Fatalf("after expiry = %v, %v; want true", first, err)
	}
}

func TestFirstUseRejectsNonPositiveTTL(t *testing.T) {
	s, _ := newStore(t)
	for _, ttl := range []time.Duration{0, -time.Second} {
		if _, err := s.FirstUse(t.Context(), "jti", ttl); err == nil {
			t.Fatalf("ttl %v must be rejected", ttl)
		}
	}
}

func TestServerDown(t *testing.T) {
	s, mr := newStore(t)
	if err := s.Ping(t.Context()); err != nil {
		t.Fatalf("ping while up: %v", err)
	}
	mr.Close()
	if _, err := s.FirstUse(t.Context(), "jti", time.Minute); err == nil || !strings.Contains(err.Error(), "replay: set") {
		t.Fatalf("FirstUse err = %v, want a set error", err)
	}
	if err := s.Ping(t.Context()); err == nil {
		t.Fatal("ping must fail while Valkey is down")
	}
}

func TestWrongPassword(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.RequireAuth("right")
	s := New(mr.Addr(), "wrong", "p:")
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
