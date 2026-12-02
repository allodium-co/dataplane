package toolstore

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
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
	s := New(mr.Addr(), "s3cret", "authz:tool:", plaintext)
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

// A code that is not framed is stored byte for byte as a replica that
// predates the flag stores it, so either replica of a rolling upgrade reads
// the other's codes; a framed one adds the flag, and both round-trip. A
// stored grant without the flag reads as not framed.
func TestStoredGrantFormat(t *testing.T) {
	framed := grant
	framed.Framed = true
	for _, tc := range []struct {
		name   string
		grant  domain.ToolGrant
		stored string
	}{
		{name: "not framed", grant: grant, stored: `{"sid":"s1","sub":"user-42"}`},
		{name: "framed", grant: framed, stored: `{"sid":"s1","sub":"user-42","framed":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, mr := newStore(t)
			if err := s.PutCode(t.Context(), code, tc.grant, time.Minute); err != nil {
				t.Fatal(err)
			}
			if raw, err := mr.Get("authz:tool:code:" + sha(code)); err != nil || raw != tc.stored {
				t.Fatalf("stored grant = %s (%v), want %s", raw, err, tc.stored)
			}
			if g, ok, err := s.SpendCode(t.Context(), code); err != nil || !ok || g != tc.grant {
				t.Fatalf("spend = %+v, %v, %v; want %+v", g, ok, err, tc.grant)
			}
		})
	}
	t.Run("written without the flag", func(t *testing.T) {
		s, mr := newStore(t)
		if err := mr.Set("authz:tool:code:"+sha(code), `{"sid":"s1","sub":"user-42"}`); err != nil {
			t.Fatal(err)
		}
		if g, ok, err := s.SpendCode(t.Context(), code); err != nil || !ok || g != grant {
			t.Fatalf("spend = %+v, %v, %v; want %+v, not framed", g, ok, err, grant)
		}
	})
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

// slowDial is what the proxy makes a new connection cost: longer than the
// 250 ms a single store call gets, as a cold dial and handshake can take on
// a busy node.
const slowDial = 300 * time.Millisecond

// A browser opening a tool fires a burst of asset requests at once, each a
// session read, at a gateway whose pool may be brand new. Every read must
// be served even though each new connection is slower than a store call's
// own budget. Nothing waits for the pool to warm, so the test passes or
// fails the same however far its background dials have got.
func TestLoadSessionBurstOnAColdPool(t *testing.T) {
	mr := seeded(t)
	p := newProxy(t, mr.Addr(), slowDial, "")
	s := New(p.addr(), "s3cret", "authz:tool:", plaintext)
	t.Cleanup(func() { _ = s.Close() })

	start := time.Now()
	failed, first := concurrently(100, func() error {
		got, ok, err := s.LoadSession(t.Context(), sid)
		if err == nil && (!ok || got.SessionID != session.SessionID) {
			return errors.New("session not found")
		}
		return err
	})
	if failed > 0 {
		t.Fatalf("%d of 100 session reads failed in %v, first: %v", failed, time.Since(start), first)
	}
}

// The store opens its idle connections before anything calls it, so the
// first burst on a new gateway does not start by dialling.
func TestPoolDialsAheadOfTheFirstCall(t *testing.T) {
	mr := miniredis.RunT(t)
	p := newProxy(t, mr.Addr(), 0, "")
	s := New(p.addr(), "", "authz:tool:", plaintext)
	t.Cleanup(func() { _ = s.Close() })
	waitFor(t, "idle connections", func() bool {
		return s.client.PoolStats().TotalConns >= minIdleConns && p.accepted.Load() >= minIdleConns
	})
}

// A reply lost after Valkey ran the command is the one failure a second try
// could turn into a wrong answer. The session read, a plain GET, is tried
// again and succeeds. Every write and the code's GETDEL fail with an error,
// a 503, and are never sent a second time: the command did run, as the key
// shows, so a second GETDEL would refuse the sign-in as unknown and a second
// SET NX would report its own write as a collision.
func TestOnlyTheSessionReadIsTriedAgain(t *testing.T) {
	const otherCode, otherSID = "code-CCCC", "sess-DDDD"
	cases := []struct {
		name    string
		op      func(ctx context.Context, s *Store) error
		wantErr bool
		ran     func(mr *miniredis.Miniredis) bool
	}{
		{name: "load session", op: func(ctx context.Context, s *Store) error {
			if _, ok, err := s.LoadSession(ctx, sid); err != nil || !ok {
				return fmt.Errorf("load = %v, %v", ok, err)
			}
			return nil
		}},
		{name: "spend code", wantErr: true, op: func(ctx context.Context, s *Store) error {
			_, _, err := s.SpendCode(ctx, code)
			return err
		}, ran: func(mr *miniredis.Miniredis) bool { return !mr.Exists("authz:tool:code:" + sha(code)) }},
		{name: "put code", wantErr: true, op: func(ctx context.Context, s *Store) error {
			return s.PutCode(ctx, otherCode, grant, time.Minute)
		}, ran: func(mr *miniredis.Miniredis) bool { return mr.Exists("authz:tool:code:" + sha(otherCode)) }},
		{name: "create session", wantErr: true, op: func(ctx context.Context, s *Store) error {
			return s.CreateSession(ctx, otherSID, session, time.Hour)
		}, ran: func(mr *miniredis.Miniredis) bool { return mr.Exists("authz:tool:session:" + sha(otherSID)) }},
		{name: "touch session", wantErr: true, op: func(ctx context.Context, s *Store) error {
			_, err := s.TouchSession(ctx, sid, session, time.Hour)
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mr := seeded(t)
			p := newProxy(t, mr.Addr(), 0, "authz:tool:")
			s := New(p.addr(), "s3cret", "authz:tool:", plaintext)
			t.Cleanup(func() { _ = s.Close() })

			err := tc.op(t.Context(), s)
			select {
			case <-p.faultDone:
			case <-time.After(5 * time.Second):
				t.Fatal("no reply was lost")
			}
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Fatalf("err = %v, want an error: %v", err, tc.wantErr)
			}
			if tc.ran != nil && !tc.ran(mr) {
				t.Fatal("the command whose reply was lost did not run")
			}
		})
	}
}

// seeded returns a Valkey holding code and the session sid.
func seeded(t *testing.T) *miniredis.Miniredis {
	t.Helper()
	s, mr := newStore(t)
	if err := s.PutCode(t.Context(), code, grant, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(t.Context(), sid, session, time.Hour); err != nil {
		t.Fatal(err)
	}
	return mr
}

// concurrently runs n calls of op at once and returns how many failed and
// the first error.
func concurrently(n int, op func() error) (failed int, first error) {
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() { errs <- op() })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			failed++
			first = cmp.Or(first, err)
		}
	}
	return failed, first
}

// waitFor polls cond until it holds, failing the test after a deadline far
// beyond what cond needs.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// proxy relays TCP to a Valkey and stands in for the network between the
// gateway and it. Each new connection is held for delay before a byte is
// relayed, which is what a cold connection costs on a busy node: the dial
// and the handshake before the first command is served. With a marker, it
// swallows the reply to the first command that contains it and drops that
// connection, as when a reply is lost after Valkey ran the command.
type proxy struct {
	ln     net.Listener
	target string
	delay  time.Duration
	marker []byte

	// accepted counts the connections made to the proxy.
	accepted atomic.Int32
	// armed is true until the marker's command is swallowed, and faultDone
	// closes once it has been: Valkey has run it, the client has no reply.
	armed     atomic.Bool
	faultDone chan struct{}

	mu     sync.Mutex
	conns  []net.Conn
	closed chan struct{}
	wg     sync.WaitGroup
}

func newProxy(t *testing.T, target string, delay time.Duration, marker string) *proxy {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{ln: ln, target: target, delay: delay, faultDone: make(chan struct{}), closed: make(chan struct{})}
	if marker != "" {
		p.marker = []byte(marker)
		p.armed.Store(true)
	}
	p.wg.Add(1)
	go p.accept(t.Context())
	t.Cleanup(p.close)
	return p
}

func (p *proxy) addr() string { return p.ln.Addr().String() }

func (p *proxy) accept(ctx context.Context) {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil || !p.track(c) {
			return
		}
		p.accepted.Add(1)
		p.wg.Add(1)
		go p.serve(ctx, c)
	}
}

// track remembers c so close can end it; it is false, and c closed, once
// the proxy is closed.
func (p *proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.closed:
		_ = c.Close()
		return false
	default:
		p.conns = append(p.conns, c)
		return true
	}
}

func (p *proxy) serve(ctx context.Context, client net.Conn) {
	defer p.wg.Done()
	select {
	case <-time.After(p.delay):
	case <-p.closed:
		return
	}
	server, err := new(net.Dialer).DialContext(ctx, "tcp", p.target)
	if err != nil {
		_ = client.Close()
		return
	}
	if !p.track(server) {
		return
	}
	var doomed atomic.Bool
	p.wg.Go(func() { p.up(client, server, &doomed) })
	p.down(server, client, &doomed)
}

// up relays commands to Valkey. A command carrying the armed marker dooms
// its connection before it is sent, so its reply is the one swallowed; the
// command itself still reaches Valkey and runs.
func (p *proxy) up(client, server net.Conn, doomed *atomic.Bool) {
	defer func() { _ = server.Close() }()
	buf := make([]byte, 32<<10)
	for {
		n, err := client.Read(buf)
		if err != nil {
			return
		}
		if p.marker != nil && bytes.Contains(buf[:n], p.marker) && p.armed.CompareAndSwap(true, false) {
			doomed.Store(true)
		}
		if _, err := server.Write(buf[:n]); err != nil {
			return
		}
	}
}

// down relays replies to the client, but swallows a doomed connection's
// reply and drops the connection instead.
func (p *proxy) down(server, client net.Conn, doomed *atomic.Bool) {
	defer func() { _ = client.Close() }()
	buf := make([]byte, 32<<10)
	for {
		n, err := server.Read(buf)
		if err != nil {
			return
		}
		if doomed.Load() {
			close(p.faultDone)
			return
		}
		if _, err := client.Write(buf[:n]); err != nil {
			return
		}
	}
}

func (p *proxy) close() {
	p.mu.Lock()
	close(p.closed)
	_ = p.ln.Close()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}
