package rulebundle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeReviewer answers every review with pod and err, and counts them.
type fakeReviewer struct {
	mu    sync.Mutex
	pod   string
	err   error
	calls []string
}

func (f *fakeReviewer) Review(_ context.Context, token string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, token)
	return f.pod, f.err
}

func (f *fakeReviewer) set(pod string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pod, f.err = pod, err
}

func (f *fakeReviewer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestAuthenticatorHeaders(t *testing.T) {
	r := &fakeReviewer{pod: "coordinator-0"}
	a := NewAuthenticator(r, AuthenticatorConfig{Log: slog.New(slog.DiscardHandler)})
	for _, header := range []string{"", "Bearer", "Bearer ", "Basic abc", "abc", "Token abc"} {
		if err := a.Authenticate(t.Context(), header); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%q: %v, want ErrUnauthenticated", header, err)
		}
	}
	if r.count() != 0 {
		t.Fatalf("%d reviews of headers without a bearer token, want none", r.count())
	}
	for _, header := range []string{"Bearer abc", "bearer abc", "BEARER abc"} {
		if err := a.Authenticate(t.Context(), header); err != nil {
			t.Errorf("%q: %v, want accepted", header, err)
		}
	}
	if r.count() != 1 || r.calls[0] != "abc" {
		t.Fatalf("reviews = %q, want the one token once", r.calls)
	}
}

func TestAuthenticatorRemembersAcceptancesOnly(t *testing.T) {
	clock := &fakeClock{t: testIssued}
	r := &fakeReviewer{pod: "coordinator-0"}
	var logs bytes.Buffer
	a := NewAuthenticator(r, AuthenticatorConfig{Now: clock.now, Log: slog.New(slog.NewTextHandler(&logs, nil))})

	if err := a.Authenticate(t.Context(), "Bearer tok-a"); err != nil {
		t.Fatal(err)
	}
	clock.advance(DefaultAcceptTTL - time.Second)
	if err := a.Authenticate(t.Context(), "Bearer tok-a"); err != nil || r.count() != 1 {
		t.Fatalf("within the TTL: %v after %d reviews, want accepted from memory", err, r.count())
	}
	clock.advance(time.Second)
	r.set("", fmt.Errorf("%w: not bound to a pod", ErrRefused))
	if err := a.Authenticate(t.Context(), "Bearer tok-a"); !errors.Is(err, ErrUnauthenticated) || r.count() != 2 {
		t.Fatalf("past the TTL: %v after %d reviews, want reviewed again and refused", err, r.count())
	}
	if err := a.Authenticate(t.Context(), "Bearer tok-a"); !errors.Is(err, ErrUnauthenticated) || r.count() != 3 {
		t.Fatalf("after a refusal: %v after %d reviews, want reviewed again", err, r.count())
	}

	r.set("", errors.New("token review: the API server answered 500"))
	if err := a.Authenticate(t.Context(), "Bearer tok-b"); !errors.Is(err, ErrAuthUnavailable) {
		t.Fatalf("API server failing: %v, want ErrAuthUnavailable", err)
	}
	r.set("coordinator-0", nil)
	if err := a.Authenticate(t.Context(), "Bearer tok-b"); err != nil || r.count() != 5 {
		t.Fatalf("after the outage: %v after %d reviews, want reviewed and accepted", err, r.count())
	}
	if strings.Contains(logs.String(), "tok-") {
		t.Fatalf("logs carry a token: %s", logs.String())
	}
	if n := strings.Count(logs.String(), "pod=coordinator-0"); n != 1 {
		t.Fatalf("pod logged %d times, want once: %s", n, logs.String())
	}
}

// The memory is bounded: past Max, expired acceptances go first, then all
// of them, which costs reviews but never refuses a valid token.
func TestAuthenticatorIsBounded(t *testing.T) {
	clock := &fakeClock{t: testIssued}
	r := &fakeReviewer{}
	a := NewAuthenticator(r, AuthenticatorConfig{Now: clock.now, Max: 3, Log: slog.New(slog.DiscardHandler)})
	for i := range 10 {
		r.set(fmt.Sprintf("pod-%d", i), nil)
		if err := a.Authenticate(t.Context(), fmt.Sprintf("Bearer tok-%d", i)); err != nil {
			t.Fatal(err)
		}
		if i == 5 {
			clock.advance(DefaultAcceptTTL)
		}
		a.mu.Lock()
		tokens, pods := len(a.tokens), len(a.pods)
		a.mu.Unlock()
		if tokens > 3 || pods > 3 {
			t.Fatalf("after %d tokens: %d remembered, %d pods, want at most 3", i+1, tokens, pods)
		}
	}
	if err := a.Authenticate(t.Context(), "Bearer tok-9"); err != nil || r.count() != 10 {
		t.Fatalf("the newest token: %v after %d reviews, want remembered", err, r.count())
	}
}
