package toolstore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

const (
	code = "code-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	sid  = "sess-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
)

var (
	grant   = domain.ToolGrant{SessionID: "s1", Subject: "user-42"}
	created = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)
	session = domain.ToolSession{
		SessionID: "s1", Subject: "user-42",
		CreatedAt: created, LastUsedAt: created.Add(time.Minute), ExpiresAt: created.Add(12 * time.Hour),
	}
)

func newStore(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	mr.RequireAuth("s3cret")
	s := New(mr.Addr(), "s3cret", "authz:tool:")
	t.Cleanup(func() { _ = s.Close() })
	return s, mr
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestCodeIsSpentOnce(t *testing.T) {
	s, mr := newStore(t)
	ctx := t.Context()
	if err := s.PutCode(ctx, code, grant, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	key := "authz:tool:code:" + sha(code)
	if got := mr.TTL(key); got != 30*time.Second {
		t.Fatalf("ttl of %s = %v, want 30s", key, got)
	}

	g, ok, err := s.SpendCode(ctx, code)
	if err != nil || !ok || g != grant {
		t.Fatalf("first spend = %+v, %v, %v", g, ok, err)
	}
	if mr.Exists(key) {
		t.Fatal("a spent code must be deleted")
	}
	if g, ok, err := s.SpendCode(ctx, code); err != nil || ok || g != (domain.ToolGrant{}) {
		t.Fatalf("second spend = %+v, %v, %v; want a miss", g, ok, err)
	}
}

func TestCodeExpires(t *testing.T) {
	s, mr := newStore(t)
	if err := s.PutCode(t.Context(), code, grant, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(30 * time.Second)
	if _, ok, err := s.SpendCode(t.Context(), code); err != nil || ok {
		t.Fatalf("expired code = %v, %v; want a miss", ok, err)
	}
}

func TestPutCodeNeverOverwrites(t *testing.T) {
	s, _ := newStore(t)
	if err := s.PutCode(t.Context(), code, grant, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.PutCode(t.Context(), code, domain.ToolGrant{SessionID: "s2", Subject: "x"}, time.Minute); err == nil {
		t.Fatal("an existing code must not be overwritten")
	}
	if g, _, _ := s.SpendCode(t.Context(), code); g != grant {
		t.Fatalf("grant = %+v, want the first", g)
	}
}

func TestSessionRoundTrip(t *testing.T) {
	s, mr := newStore(t)
	ctx := t.Context()
	if err := s.CreateSession(ctx, sid, session, time.Hour); err != nil {
		t.Fatal(err)
	}
	key := "authz:tool:session:" + sha(sid)
	if got := mr.TTL(key); got != time.Hour {
		t.Fatalf("ttl = %v, want 1h", got)
	}
	raw, err := mr.Get(key)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"sid", "sub", "created_at", "last_used_at", "expires_at"} {
		if _, ok := stored[k]; !ok {
			t.Errorf("stored session %s lacks %q", raw, k)
		}
	}

	got, ok, err := s.LoadSession(ctx, sid)
	if err != nil || !ok || !got.CreatedAt.Equal(session.CreatedAt) || !got.ExpiresAt.Equal(session.ExpiresAt) ||
		!got.LastUsedAt.Equal(session.LastUsedAt) || got.SessionID != "s1" || got.Subject != "user-42" {
		t.Fatalf("load = %+v, %v, %v; want %+v", got, ok, err, session)
	}

	if _, ok, err := s.LoadSession(ctx, "other"); err != nil || ok {
		t.Fatalf("unknown session = %v, %v; want a miss", ok, err)
	}
	if err := s.CreateSession(ctx, sid, session, time.Hour); err == nil {
		t.Fatal("an existing session must not be overwritten")
	}
}

func TestTouchSession(t *testing.T) {
	s, mr := newStore(t)
	ctx := t.Context()
	if err := s.CreateSession(ctx, sid, session, time.Hour); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(50 * time.Minute)
	touched := session
	touched.LastUsedAt = created.Add(51 * time.Minute)
	ok, err := s.TouchSession(ctx, sid, touched, time.Hour-500*time.Millisecond)
	if err != nil || !ok {
		t.Fatalf("touch = %v, %v", ok, err)
	}
	if got := mr.TTL("authz:tool:session:" + sha(sid)); got != time.Hour {
		t.Fatalf("ttl after touch = %v, want 1h (rounded up)", got)
	}
	if got, _, _ := s.LoadSession(ctx, sid); !got.LastUsedAt.Equal(touched.LastUsedAt) {
		t.Fatalf("last use = %v, want %v", got.LastUsedAt, touched.LastUsedAt)
	}

	mr.FastForward(time.Hour)
	if ok, err := s.TouchSession(ctx, sid, touched, time.Hour); err != nil || ok {
		t.Fatalf("touch after expiry = %v, %v; want a miss", ok, err)
	}
	if mr.Exists("authz:tool:session:" + sha(sid)) {
		t.Fatal("a touch must not bring back an expired session")
	}
}

func TestRawSecretsNeverAppearInValkey(t *testing.T) {
	s, mr := newStore(t)
	ctx := t.Context()
	if err := s.PutCode(ctx, code, grant, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, sid, session, time.Hour); err != nil {
		t.Fatal(err)
	}
	keys := mr.Keys()
	if len(keys) != 2 {
		t.Fatalf("keys = %v", keys)
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, "authz:tool:code:") && !strings.HasPrefix(k, "authz:tool:session:") {
			t.Errorf("key %q is outside the store's namespaces", k)
		}
		v, _ := mr.Get(k)
		for _, secret := range []string{code, sid} {
			if strings.Contains(k, secret) || strings.Contains(v, secret) {
				t.Errorf("%q = %q carries a raw secret", k, v)
			}
		}
	}
}

func TestRejectsNonPositiveTTL(t *testing.T) {
	s, _ := newStore(t)
	ctx := t.Context()
	for _, ttl := range []time.Duration{0, -time.Second} {
		if err := s.PutCode(ctx, code, grant, ttl); err == nil {
			t.Errorf("PutCode ttl %v must be refused", ttl)
		}
		if err := s.CreateSession(ctx, sid, session, ttl); err == nil {
			t.Errorf("CreateSession ttl %v must be refused", ttl)
		}
		if _, err := s.TouchSession(ctx, sid, session, ttl); err == nil {
			t.Errorf("TouchSession ttl %v must be refused", ttl)
		}
	}
}

func TestCorruptValue(t *testing.T) {
	s, mr := newStore(t)
	if err := mr.Set("authz:tool:session:"+sha(sid), "not json"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.LoadSession(t.Context(), sid); err == nil || ok || !strings.Contains(err.Error(), "toolstore: decode session") {
		t.Fatalf("load = %v, %v; want a decode error", ok, err)
	}
}

func TestServerDown(t *testing.T) {
	s, mr := newStore(t)
	ctx := t.Context()
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("ping while up: %v", err)
	}
	mr.Close()
	errs := map[string]error{"ping": s.Ping(ctx)}
	errs["put code"] = s.PutCode(ctx, code, grant, time.Minute)
	_, _, errs["spend code"] = s.SpendCode(ctx, code)
	errs["create session"] = s.CreateSession(ctx, sid, session, time.Hour)
	_, _, errs["load session"] = s.LoadSession(ctx, sid)
	_, errs["touch session"] = s.TouchSession(ctx, sid, session, time.Hour)
	for op, err := range errs {
		if err == nil || !strings.HasPrefix(err.Error(), "toolstore: ") {
			t.Errorf("%s while Valkey is down: err = %v", op, err)
			continue
		}
		for _, secret := range []string{code, sid, sha(code), sha(sid)} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s error %q names a key", op, err)
			}
		}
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
