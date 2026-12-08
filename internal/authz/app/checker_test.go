package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

// --- fake ports ---

type fakeKeys struct {
	set   jose.JSONWebKeySet
	err   error
	calls int
}

func (f *fakeKeys) KeySet(_ context.Context) (jose.JSONWebKeySet, error) {
	f.calls++
	return f.set, f.err
}

// fakeRefresher is a key source that can refresh: KeySet serves the current
// set, RefreshKeySet the one a refetch would return.
type fakeRefresher struct {
	fakeKeys
	refreshed  jose.JSONWebKeySet
	refreshErr error
	refreshes  int
}

func (f *fakeRefresher) RefreshKeySet(_ context.Context) (jose.JSONWebKeySet, error) {
	f.refreshes++
	return f.refreshed, f.refreshErr
}

// fakeReplay behaves like SET NX: a key is a first use only once. claim,
// when set, is the answer to every claim instead.
type fakeReplay struct {
	seen   map[string]bool
	err    error
	claim  *domain.ProofClaim
	keys   []string
	owners []string
	ttls   []time.Duration
	limits []int
}

func (f *fakeReplay) Claim(_ context.Context, key, owner string, ttl time.Duration, limit int) (domain.ProofClaim, error) {
	f.keys = append(f.keys, key)
	f.owners = append(f.owners, owner)
	f.ttls = append(f.ttls, ttl)
	f.limits = append(f.limits, limit)
	if f.err != nil {
		return domain.ProofClaim{}, f.err
	}
	if f.claim != nil {
		return *f.claim, nil
	}
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	outcome := domain.ClaimFirstUse
	if f.seen[key] {
		outcome = domain.ClaimReplayed
	}
	f.seen[key] = true
	return domain.ProofClaim{Outcome: outcome}, nil
}

// --- fixtures: real keys, real signed tokens and proofs ---

const (
	issuer   = "https://idp.example.com/realms/acme"
	audience = "allodium-data-plane"
	origin   = "https://acme.app.allodium.io"
	kid      = "issuer-1"
	host     = "wh-abc123.dp.example.com"
	path     = "/v1/statement"
)

var now = time.Unix(1_800_000_000, 0)

type keys struct {
	issuer  *rsa.PrivateKey
	browser *ecdsa.PrivateKey
	other   *ecdsa.PrivateKey
}

var loadKeys = sync.OnceValue(func() keys {
	iss, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return keys{issuer: iss, browser: p256(), other: p256()}
})

func p256() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func keySet() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &loadKeys().issuer.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"}}}
}

func jkt(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	tp, err := (&jose.JSONWebKey{Key: &k.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(tp)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func ath(token string) string {
	sum := sha256.Sum256([]byte(token))
	return b64(sum[:])
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sign(t *testing.T, key jose.SigningKey, opts *jose.SignerOptions, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(key, opts)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(mustJSON(t, claims))
	if err != nil {
		t.Fatal(err)
	}
	s, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// scenario describes one request; the zero value is a valid one.
type scenario struct {
	tokenKID    string
	token       func(c map[string]any)
	proof       func(c map[string]any)
	proofKey    *ecdsa.PrivateKey
	proofHeader map[jose.HeaderKey]any
	// rawProof replaces the signed proof entirely, for proofs go-jose will
	// not produce.
	rawProof func(t *testing.T, token string) string
	req      func(r *domain.Request)
	// host is the request's Host and the proof's htu host; "" means host.
	host string
	// path is the request's path and the proof's htu path; "" means path.
	path string
}

func (s scenario) hostOrDefault() string {
	if s.host != "" {
		return s.host
	}
	return host
}

func (s scenario) pathOrDefault() string {
	if s.path != "" {
		return s.path
	}
	return path
}

func (s scenario) build(t *testing.T) domain.Request {
	t.Helper()
	k := loadKeys()
	tc := map[string]any{
		"iss": issuer, "sub": "user-42", "aud": audience,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "typ": "DPoP",
		"cnf":            map[string]any{"jkt": jkt(t, k.browser)},
		"allodium_roles": []string{domain.ComputeUserRole},
	}
	if s.token != nil {
		s.token(tc)
	}
	tokenKID := kid
	if s.tokenKID != "" {
		tokenKID = s.tokenKID
	}
	token := sign(t, jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: k.issuer, KeyID: tokenKID}}, nil, tc)

	proof := s.signProof(t, token)
	req := domain.Request{
		Method: "POST", Host: s.hostOrDefault(), Path: s.pathOrDefault(),
		Authorization: "DPoP " + token, DPoP: proof, Origin: origin,
	}
	if s.req != nil {
		s.req(&req)
	}
	return req
}

func (s scenario) signProof(t *testing.T, token string) string {
	t.Helper()
	if s.rawProof != nil {
		return s.rawProof(t, token)
	}
	pc := map[string]any{
		"jti": "proof-1", "htm": "POST", "htu": "https://" + s.hostOrDefault() + s.pathOrDefault(),
		"iat": now.Unix(), "ath": ath(token),
	}
	if s.proof != nil {
		s.proof(pc)
	}
	key := loadKeys().browser
	if s.proofKey != nil {
		key = s.proofKey
	}
	opts := (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt")
	for h, v := range s.proofHeader {
		opts = opts.WithHeader(h, v)
	}
	return sign(t, jose.SigningKey{Algorithm: jose.ES256, Key: key}, opts, pc)
}

func setClaim(key string, v any) func(map[string]any) {
	return func(c map[string]any) { c[key] = v }
}

func newTestChecker(t *testing.T, ks KeySource, rs ReplayStore) *Checker {
	t.Helper()
	c, err := NewChecker(domain.Config{Issuer: issuer, Audience: audience, AllowedOrigin: origin}, ks, rs, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// --- tests ---

func TestCheck(t *testing.T) {
	k := loadKeys()
	cases := []struct {
		name     string
		s        scenario
		keysErr  error
		replay   error
		reason   domain.Reason // "" means allow
		status   int
		touchesR bool // whether the replay store is consulted
	}{
		{name: "happy path", touchesR: true},
		{name: "htu with a query string", s: scenario{proof: setClaim("htu", "https://"+host+path+"?q=1")}, touchesR: true},
		{name: "htu with :443", s: scenario{proof: setClaim("htu", "https://"+host+":443"+path)}, touchesR: true},
		{name: "no origin", s: scenario{req: func(r *domain.Request) { r.Origin = "" }}, touchesR: true},

		{name: "wrong origin", s: scenario{req: func(r *domain.Request) { r.Origin = "https://evil.example.com" }}, reason: domain.ReasonOriginMismatch, status: 403},
		{name: "bearer scheme", s: scenario{req: func(r *domain.Request) {
			r.Authorization = "Bearer " + r.Authorization[len("DPoP "):]
		}}, reason: domain.ReasonBadAuthScheme, status: 401},
		{name: "missing token", s: scenario{req: func(r *domain.Request) { r.Authorization = "" }}, reason: domain.ReasonMissingToken, status: 401},
		{name: "missing DPoP", s: scenario{req: func(r *domain.Request) { r.DPoP = "" }}, reason: domain.ReasonProofMissing, status: 401},
		{name: "two DPoP values", s: scenario{req: func(r *domain.Request) { r.DPoP = r.DPoP + "," + r.DPoP }}, reason: domain.ReasonProofMalformed, status: 401},

		{name: "unknown kid", s: scenario{tokenKID: "rotated-away"}, reason: domain.ReasonTokenSignature, status: 401},
		{name: "bad issuer", s: scenario{token: setClaim("iss", "https://evil.example.com")}, reason: domain.ReasonTokenIssuer, status: 401},
		{name: "wrong audience", s: scenario{token: setClaim("aud", "other-service")}, reason: domain.ReasonTokenAudience, status: 401},
		{name: "extra second audience", s: scenario{token: setClaim("aud", []string{audience, "other-service"})}, reason: domain.ReasonTokenAudience, status: 401},
		{name: "ID token", s: scenario{token: setClaim("typ", "ID")}, reason: domain.ReasonTokenType, status: 401},
		{name: "expired token", s: scenario{token: setClaim("exp", now.Add(-time.Minute).Unix())}, reason: domain.ReasonTokenExpired, status: 401},
		{name: "nbf in the future", s: scenario{token: setClaim("nbf", now.Add(time.Minute).Unix())}, reason: domain.ReasonTokenNotYetValid, status: 401},
		{name: "token without cnf", s: scenario{token: func(c map[string]any) { delete(c, "cnf") }}, reason: domain.ReasonTokenUnbound, status: 401},

		{name: "typ wrong", s: scenario{proofHeader: map[jose.HeaderKey]any{"typ": "JWT"}}, reason: domain.ReasonProofTyp, status: 401},
		{name: "alg none", s: scenario{rawProof: func(t *testing.T, token string) string {
			h := mustJSON(t, map[string]any{"alg": "none", "typ": "dpop+jwt", "jwk": jose.JSONWebKey{Key: &k.browser.PublicKey}})
			c := mustJSON(t, map[string]any{"jti": "j", "htm": "POST", "htu": "https://" + host + path, "iat": now.Unix(), "ath": ath(token)})
			return b64(h) + "." + b64(c) + "."
		}}, reason: domain.ReasonProofAlg, status: 401},
		{name: "alg HS256", s: scenario{rawProof: func(t *testing.T, token string) string {
			opts := (&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", jose.JSONWebKey{Key: &k.browser.PublicKey})
			return sign(t, jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")}, opts,
				map[string]any{"jti": "j", "htm": "POST", "htu": "https://" + host + path, "iat": now.Unix(), "ath": ath(token)})
		}}, reason: domain.ReasonProofAlg, status: 401},
		{name: "private jwk in header", s: scenario{proofHeader: map[jose.HeaderKey]any{"jwk": jose.JSONWebKey{Key: k.browser}}}, reason: domain.ReasonProofMalformed, status: 401},
		{name: "wrong key", s: scenario{proofKey: k.other}, reason: domain.ReasonProofKeyMismatch, status: 401},
		{name: "htm mismatch", s: scenario{proof: setClaim("htm", "GET")}, reason: domain.ReasonProofHTM, status: 401},
		{name: "wrong htu", s: scenario{proof: setClaim("htu", "https://wh-other.dp.example.com"+path)}, reason: domain.ReasonProofHTU, status: 401},
		{name: "http scheme in htu", s: scenario{proof: setClaim("htu", "http://"+host+path)}, reason: domain.ReasonProofHTU, status: 401},
		{name: "iat too old", s: scenario{proof: setClaim("iat", now.Add(-61*time.Second).Unix())}, reason: domain.ReasonProofIAT, status: 401},
		{name: "iat too far in the future", s: scenario{proof: setClaim("iat", now.Add(61*time.Second).Unix())}, reason: domain.ReasonProofIAT, status: 401},
		{name: "ath mismatch", s: scenario{proof: setClaim("ath", ath("some other token"))}, reason: domain.ReasonProofATH, status: 401},

		{name: "key source error", keysErr: errors.New("jwks: connection refused"), reason: domain.ReasonKeySourceUnavailable, status: 503},
		{name: "replay store error", replay: errors.New("valkey: timeout"), reason: domain.ReasonReplayStoreUnavailable, status: 503, touchesR: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks := &fakeKeys{set: keySet(), err: tc.keysErr}
			rs := &fakeReplay{err: tc.replay}
			req := tc.s.build(t)

			d := newTestChecker(t, ks, rs).Check(context.Background(), req)

			if got := len(rs.keys) > 0; got != tc.touchesR {
				t.Fatalf("replay store consulted = %v, want %v", got, tc.touchesR)
			}
			if tc.reason == "" {
				assertAllowed(t, d, req)
				return
			}
			if d.Allow || d.Reason != tc.reason || d.Status != tc.status {
				t.Fatalf("decision = %+v, want deny %d %s", d, tc.status, tc.reason)
			}
			if (d.Status == 401) != (d.WWWAuthenticate != "") {
				t.Fatalf("WWW-Authenticate %q on status %d", d.WWWAuthenticate, d.Status)
			}
			if d.SetHeaders != nil || d.RemoveHeaders != nil {
				t.Fatalf("deny rewrites headers: %+v", d)
			}
		})
	}
}

func assertAllowed(t *testing.T, d domain.Decision, req domain.Request) {
	t.Helper()
	token := req.Authorization[len("DPoP "):]
	if !d.Allow || d.Status != 0 || d.Reason != "" || d.Subject != "user-42" {
		t.Fatalf("decision = %+v, want allow", d)
	}
	if d.SetHeaders["authorization"] != "Bearer "+token {
		t.Fatal("authorization is not the access token as Bearer")
	}
	if d.SetHeaders["x-trino-extra-credential"] != "token="+token {
		t.Fatal("the extra credential is not the verified access token")
	}
	if !slices.Equal(d.RemoveHeaders, []string{"dpop", "x-trino-user", "x-trino-original-user"}) {
		t.Fatalf("RemoveHeaders = %v", d.RemoveHeaders)
	}
}

func TestCheckRecordsProofForReplayWindow(t *testing.T) {
	t.Parallel()
	rs := &fakeReplay{}
	newTestChecker(t, &fakeKeys{set: keySet()}, rs).Check(context.Background(), scenario{}.build(t))

	sum := sha256.Sum256([]byte(jkt(t, loadKeys().browser) + "\x00proof-1"))
	if len(rs.keys) != 1 || rs.keys[0] != hex.EncodeToString(sum[:]) {
		t.Fatalf("replay keys = %v", rs.keys)
	}
	if rs.ttls[0] != 120*time.Second {
		t.Fatalf("replay ttl = %v, want ProofMaxAge+ProofMaxFuture", rs.ttls[0])
	}
}

func TestCheckReplayedJTI(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{})
	req := scenario{}.build(t)

	if d := c.Check(context.Background(), req); !d.Allow {
		t.Fatalf("first use denied: %+v", d)
	}
	d := c.Check(context.Background(), req)
	if d.Allow || d.Reason != domain.ReasonProofReplayed || d.Status != 401 {
		t.Fatalf("replay = %+v, want deny 401 proof_replayed", d)
	}
	if d.WWWAuthenticate != `DPoP algs="ES256", error="invalid_dpop_proof"` {
		t.Fatalf("WWW-Authenticate = %q", d.WWWAuthenticate)
	}
}

// Each claim outcome maps to its denial: a replay is the proof's 401 with a
// challenge, a subject over quota a 429 and a warming store a 503, both
// with a Retry-After of whole seconds, at least one, and no challenge.
func TestCheckClaimOutcomes(t *testing.T) {
	cases := []struct {
		name       string
		claim      domain.ProofClaim
		reason     domain.Reason
		status     int
		retryAfter string // "" means no Retry-After
	}{
		{name: "replayed", claim: domain.ProofClaim{Outcome: domain.ClaimReplayed}, reason: domain.ReasonProofReplayed, status: 401},
		{name: "over quota", claim: domain.ProofClaim{Outcome: domain.ClaimOverQuota, RetryAfter: 42300 * time.Millisecond},
			reason: domain.ReasonReplayQuotaExceeded, status: 429, retryAfter: "43"},
		{name: "warming", claim: domain.ProofClaim{Outcome: domain.ClaimWarming, RetryAfter: 125 * time.Second},
			reason: domain.ReasonReplayStoreWarming, status: 503, retryAfter: "125"},
		{name: "warming almost over", claim: domain.ProofClaim{Outcome: domain.ClaimWarming, RetryAfter: 200 * time.Millisecond},
			reason: domain.ReasonReplayStoreWarming, status: 503, retryAfter: "1"},
		{name: "warming with no time left", claim: domain.ProofClaim{Outcome: domain.ClaimWarming},
			reason: domain.ReasonReplayStoreWarming, status: 503, retryAfter: "1"},
		{name: "unknown outcome", claim: domain.ProofClaim{}, reason: domain.ReasonReplayStoreUnavailable, status: 503},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{claim: &tc.claim})
			c.log = slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))

			d := c.Check(context.Background(), scenario{}.build(t))

			if d.Allow || d.Reason != tc.reason || d.Status != tc.status {
				t.Fatalf("decision = %+v, want deny %d %s", d, tc.status, tc.reason)
			}
			if got := d.ResponseHeaders["retry-after"]; got != tc.retryAfter {
				t.Fatalf("Retry-After = %q, want %q", got, tc.retryAfter)
			}
			if (d.Status == 401) != (d.WWWAuthenticate != "") {
				t.Fatalf("WWW-Authenticate %q on status %d", d.WWWAuthenticate, d.Status)
			}
		})
	}
}

// The claim counts against the token's subject, by its hash, with the
// policy's quota; every token without a sub is one subject.
func TestCheckClaimsAgainstTheSubject(t *testing.T) {
	hashOf := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	cases := []struct {
		name  string
		token func(c map[string]any)
		owner string
	}{
		{name: "sub", owner: hashOf("user-42")},
		{name: "no sub", token: func(c map[string]any) { delete(c, "sub") }, owner: hashOf("\x00nosub")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rs := &fakeReplay{}
			newTestChecker(t, &fakeKeys{set: keySet()}, rs).Check(context.Background(), scenario{token: tc.token}.build(t))
			if len(rs.owners) != 1 || rs.owners[0] != tc.owner {
				t.Fatalf("owners = %v, want [%s]", rs.owners, tc.owner)
			}
			if rs.limits[0] != domain.DefaultProofsPerSubject {
				t.Fatalf("limit = %d, want the default quota", rs.limits[0])
			}
		})
	}
}

// A dependency outage, a warming store and a flood of quota denials each
// deny every request; each is logged on its first event, then at most once
// per logEvery, with the count of events dropped since the last line.
func TestCheckRateLimitsItsLogs(t *testing.T) {
	cases := []struct {
		name  string
		rs    *fakeReplay
		level string
		want  string
	}{
		{name: "replay store outage", rs: &fakeReplay{err: errors.New("replay: claim: i/o timeout")},
			level: "level=ERROR", want: "reason=replay_store_unavailable"},
		{name: "over quota", rs: &fakeReplay{claim: &domain.ProofClaim{Outcome: domain.ClaimOverQuota, RetryAfter: time.Minute}},
			level: "level=WARN", want: "reason=replay_quota_exceeded"},
		{name: "warming", rs: &fakeReplay{claim: &domain.ProofClaim{Outcome: domain.ClaimWarming, RetryAfter: time.Minute}},
			level: "level=WARN", want: "reason=replay_store_warming"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := &clock{t: now}
			c, err := NewChecker(domain.Config{Issuer: issuer, Audience: audience, AllowedOrigin: origin}, &fakeKeys{set: keySet()}, tc.rs, clk.now)
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			c.log = slog.New(slog.NewTextHandler(&buf, nil))
			req := scenario{}.build(t)

			for range 5 {
				c.Check(context.Background(), req)
				clk.t = clk.t.Add(time.Second)
			}
			lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
			if len(lines) != 1 || !strings.Contains(lines[0], tc.level) || !strings.Contains(lines[0], tc.want) ||
				!strings.Contains(lines[0], "suppressed=0") {
				t.Fatalf("log after 5 denials = %q, want one %s line with %s and suppressed=0", buf.String(), tc.level, tc.want)
			}

			buf.Reset()
			clk.t = clk.t.Add(logEvery)
			c.Check(context.Background(), req)
			if out := buf.String(); strings.Count(out, "\n") != 1 || !strings.Contains(out, tc.want) || !strings.Contains(out, "suppressed=4") {
				t.Fatalf("log after the window = %q, want one line with %s and suppressed=4", out, tc.want)
			}
			if strings.Contains(buf.String(), "user-42") {
				t.Fatalf("log names the raw sub: %q", buf.String())
			}
		})
	}
}

// The window is per reason: one outage's lines do not hold back another's.
func TestLogLimiterIsPerReason(t *testing.T) {
	var l logLimiter
	if ok, _ := l.allow(domain.ReasonKeySourceUnavailable, now); !ok {
		t.Fatal("the first event must be logged")
	}
	if ok, _ := l.allow(domain.ReasonKeySourceUnavailable, now.Add(logEvery-time.Nanosecond)); ok {
		t.Fatal("a repeat inside the window must not be logged")
	}
	if ok, n := l.allow(domain.ReasonReplayStoreUnavailable, now); !ok || n != 0 {
		t.Fatalf("another reason = %v, %d; want logged with nothing suppressed", ok, n)
	}
	if ok, n := l.allow(domain.ReasonKeySourceUnavailable, now.Add(logEvery)); !ok || n != 1 {
		t.Fatalf("after the window = %v, %d; want logged with 1 suppressed", ok, n)
	}
}

// The quota log names the subject by its hash so an operator can find the
// flood's source, but never by its sub.
func TestCheckLogsTheOverQuotaSubjectByHash(t *testing.T) {
	var buf bytes.Buffer
	c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{claim: &domain.ProofClaim{Outcome: domain.ClaimOverQuota, RetryAfter: time.Minute}})
	c.log = slog.New(slog.NewTextHandler(&buf, nil))
	c.Check(context.Background(), scenario{}.build(t))
	sum := sha256.Sum256([]byte("user-42"))
	if out := buf.String(); !strings.Contains(out, "subject_hash="+hex.EncodeToString(sum[:])) || strings.Contains(out, "user-42") {
		t.Fatalf("log = %q, want the subject's hash and not its sub", out)
	}
}

func TestCheckDoesNotFetchKeysForStructuralFailures(t *testing.T) {
	t.Parallel()
	ks := &fakeKeys{set: keySet()}
	req := scenario{req: func(r *domain.Request) { r.DPoP = "" }}.build(t)
	newTestChecker(t, ks, &fakeReplay{}).Check(context.Background(), req)
	if ks.calls != 0 {
		t.Fatalf("key source called %d times for a request without a proof", ks.calls)
	}
}

func TestNewChecker(t *testing.T) {
	valid := domain.Config{Issuer: issuer, Audience: audience, AllowedOrigin: origin}
	cases := []struct {
		name    string
		cfg     domain.Config
		keys    KeySource
		replay  ReplayStore
		wantErr bool
	}{
		{name: "valid", cfg: valid, keys: &fakeKeys{}, replay: &fakeReplay{}},
		{name: "invalid config", cfg: domain.Config{Issuer: issuer}, keys: &fakeKeys{}, replay: &fakeReplay{}, wantErr: true},
		{name: "symmetric token alg", cfg: func() domain.Config { c := valid; c.TokenAlgs = []string{"HS256"}; return c }(),
			keys: &fakeKeys{}, replay: &fakeReplay{}, wantErr: true},
		{name: "no key source", cfg: valid, replay: &fakeReplay{}, wantErr: true},
		{name: "no replay store", cfg: valid, keys: &fakeKeys{}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewChecker(tc.cfg, tc.keys, tc.replay, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && (c.now == nil || c.cfg.ProofMaxAge != domain.DefaultProofMaxAge) {
				t.Fatalf("defaults not applied: %+v", c.cfg)
			}
		})
	}
}

// rotatedKID is a kid the issuer starts signing with after the gateway
// fetched its key set.
const rotatedKID = "issuer-2"

// withRotatedKey is keySet plus the issuer key published under rotatedKID.
func withRotatedKey() jose.JSONWebKeySet {
	set := keySet()
	set.Keys = append(set.Keys, jose.JSONWebKey{Key: &loadKeys().issuer.PublicKey, KeyID: rotatedKID, Algorithm: "RS256", Use: "sig"})
	return set
}

func TestCheckRefreshesKeysForUnknownKid(t *testing.T) {
	// A key under our kid that did not sign the token: a bad signature.
	wrongKeyUnderKID := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &loadKeys().other.PublicKey, KeyID: kid}}}
	cases := []struct {
		name          string
		s             scenario
		current       jose.JSONWebKeySet
		refreshed     jose.JSONWebKeySet
		refreshErr    error
		wantReason    domain.Reason // "" means allow
		wantStatus    int
		wantRefreshes int
	}{
		{name: "unknown kid, refreshed set has it", s: scenario{tokenKID: rotatedKID},
			current: keySet(), refreshed: withRotatedKey(), wantRefreshes: 1},
		{name: "unknown kid, refreshed set still lacks it", s: scenario{tokenKID: rotatedKID},
			current: keySet(), refreshed: keySet(), wantReason: domain.ReasonTokenSignature, wantStatus: 401, wantRefreshes: 1},
		{name: "unknown kid, refresh fails with nothing usable", s: scenario{tokenKID: rotatedKID},
			current: keySet(), refreshErr: errors.New("jwks: fetch: HTTP 500"),
			wantReason: domain.ReasonKeySourceUnavailable, wantStatus: 503, wantRefreshes: 1},
		{name: "known kid, bad signature", current: wrongKeyUnderKID, refreshed: keySet(),
			wantReason: domain.ReasonTokenSignature, wantStatus: 401},
		{name: "known kid, valid", current: keySet(), refreshed: withRotatedKey()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks := &fakeRefresher{fakeKeys: fakeKeys{set: tc.current}, refreshed: tc.refreshed, refreshErr: tc.refreshErr}
			req := tc.s.build(t)

			d := newTestChecker(t, ks, &fakeReplay{}).Check(context.Background(), req)

			if ks.refreshes != tc.wantRefreshes {
				t.Fatalf("refreshes = %d, want %d", ks.refreshes, tc.wantRefreshes)
			}
			if ks.calls != 1 {
				t.Fatalf("KeySet calls = %d, want 1", ks.calls)
			}
			if tc.wantReason == "" {
				assertAllowed(t, d, req)
				return
			}
			if d.Allow || d.Reason != tc.wantReason || d.Status != tc.wantStatus {
				t.Fatalf("decision = %+v, want deny %d %s", d, tc.wantStatus, tc.wantReason)
			}
		})
	}
}

// A key source without the refresh capability, such as a pinned set, is
// asked once and the unknown kid is denied.
func TestCheckUnknownKidWithoutRefresher(t *testing.T) {
	t.Parallel()
	ks := &fakeKeys{set: keySet()}
	d := newTestChecker(t, ks, &fakeReplay{}).Check(context.Background(), scenario{tokenKID: rotatedKID}.build(t))
	if d.Allow || d.Reason != domain.ReasonTokenSignature || d.Status != 401 {
		t.Fatalf("decision = %+v, want deny 401 token_signature", d)
	}
	if ks.calls != 1 {
		t.Fatalf("KeySet calls = %d, want 1", ks.calls)
	}
}

func TestCheckLogsPortFailures(t *testing.T) {
	cases := []struct {
		name    string
		keys    KeySource
		replay  error
		reason  domain.Reason
		wantErr string
	}{
		{name: "key source", keys: &fakeKeys{err: errors.New("jwks: fetch: connection refused")},
			reason: domain.ReasonKeySourceUnavailable, wantErr: "connection refused"},
		{name: "key refresh", keys: &fakeRefresher{fakeKeys: fakeKeys{set: jose.JSONWebKeySet{}}, refreshErr: errors.New("jwks: fetch: HTTP 502")},
			reason: domain.ReasonKeySourceUnavailable, wantErr: "HTTP 502"},
		{name: "replay store", keys: &fakeKeys{set: keySet()}, replay: errors.New("replay: set: i/o timeout"),
			reason: domain.ReasonReplayStoreUnavailable, wantErr: "i/o timeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			c := newTestChecker(t, tc.keys, &fakeReplay{err: tc.replay})
			c.log = slog.New(slog.NewTextHandler(&buf, nil))
			req := scenario{}.build(t)

			if d := c.Check(context.Background(), req); d.Reason != tc.reason {
				t.Fatalf("decision = %+v, want %s", d, tc.reason)
			}

			out := buf.String()
			if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "reason="+string(tc.reason)) || !strings.Contains(out, tc.wantErr) {
				t.Fatalf("log = %q, want an error with reason %s and cause %q", out, tc.reason, tc.wantErr)
			}
			token := req.Authorization[len("DPoP "):]
			for _, secret := range []string{token, req.DPoP, strings.Split(token, ".")[1], strings.Split(req.DPoP, ".")[1]} {
				if strings.Contains(out, secret) {
					t.Fatalf("log leaks credential material: %q", out)
				}
			}
		})
	}
}

// --- identity sync ---

const catalogHost = "catalog.dp.example.com"

// catalogWritePath is a write the catalog write guard allows without
// checking a body, so a POST to it on the catalog host reaches the identity
// sync.
const catalogWritePath = "/api/management/v1/catalogs/acme/catalog-roles"

// newSyncingChecker is a checker with identity sync enabled for catalogHost
// over store, logging to buf.
func newSyncingChecker(t *testing.T, store IdentityStore, rs ReplayStore, buf *bytes.Buffer) *Checker {
	t.Helper()
	c := newTestChecker(t, &fakeKeys{set: keySet()}, rs)
	c.log = slog.New(slog.NewTextHandler(buf, nil))
	s, err := NewIdentitySync(store, 0, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := c.EnableIdentitySync(catalogHost, s); err != nil {
		t.Fatal(err)
	}
	return c
}

// onMethod sends s with method, with a proof signed for that method.
func onMethod(s scenario, method string) scenario {
	req, proof := s.req, s.proof
	s.req = func(r *domain.Request) {
		r.Method = method
		if req != nil {
			req(r)
		}
	}
	s.proof = func(c map[string]any) {
		c["htm"] = strings.ToUpper(method)
		if proof != nil {
			proof(c)
		}
	}
	return s
}

func TestCheckIdentitySync(t *testing.T) {
	cases := []struct {
		name      string
		s         scenario
		wantCalls []string // nil means the store is never called
		reason    domain.Reason
	}{
		{name: "catalog host syncs the token's sub and groups",
			s:         scenario{host: catalogHost, path: catalogWritePath, token: setClaim("groups", []string{"analysts", "marketing"})},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "CreateManagedRole marketing", "AssignedRoles user-42", "AssignRole user-42 analysts", "AssignRole user-42 marketing"}},
		{name: "single-string groups claim",
			s:         scenario{host: catalogHost, path: catalogWritePath, token: setClaim("groups", "analysts")},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42", "AssignRole user-42 analysts"}},
		{name: "catalog host with a port",
			s:         scenario{host: catalogHost + ":443", path: catalogWritePath, token: setClaim("groups", []string{"analysts"})},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42", "AssignRole user-42 analysts"}},
		{name: "catalog host in mixed case",
			s:         scenario{host: "Catalog.DP.Example.com", path: catalogWritePath, token: setClaim("groups", []string{"analysts"})},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42", "AssignRole user-42 analysts"}},
		{name: "catalog host with a trailing dot",
			s:         scenario{host: catalogHost + ".", path: catalogWritePath, token: setClaim("groups", []string{"analysts"})},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42", "AssignRole user-42 analysts"}},
		{name: "no groups claim syncs no roles",
			s:         scenario{host: catalogHost, path: catalogWritePath},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42"}},
		{name: "catalog admin in allodium_roles assigns the catalog admin role",
			s:         scenario{host: catalogHost, path: catalogWritePath, token: setClaim("allodium_roles", []string{"compute:user", "catalog:admin"})},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42", "AssignRole user-42 catalog:admin"}},
		{name: "catalog admin as a group assigns nothing",
			s:         scenario{host: catalogHost, path: catalogWritePath, token: setClaim("groups", []string{"catalog:admin"})},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42"}},
		{name: "warehouse statement assigns the catalog admin role",
			s:         scenario{token: setClaim("allodium_roles", []string{"compute:user", "catalog:admin"})},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42", "AssignRole user-42 catalog:admin"}},
		{name: "catalog host GET syncs too",
			s:         onMethod(scenario{host: catalogHost, path: catalogWritePath, token: setClaim("groups", []string{"analysts"})}, "GET"),
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42", "AssignRole user-42 analysts"}},
		{name: "warehouse statement syncs the token's sub and groups",
			s:         scenario{token: setClaim("groups", []string{"analysts"})},
			wantCalls: []string{"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42", "AssignRole user-42 analysts"}},
		{name: "warehouse result page never syncs",
			s: onMethod(scenario{token: setClaim("groups", []string{"analysts"})}, "GET")},
		{name: "warehouse cancel never syncs",
			s: onMethod(scenario{token: setClaim("groups", []string{"analysts"})}, "DELETE")},
		{name: "another subdomain of the catalog host is not the catalog",
			s: onMethod(scenario{host: "x." + catalogHost, token: setClaim("groups", []string{"analysts"})}, "GET")},
		{name: "warehouse statement without sub", s: scenario{token: func(c map[string]any) { delete(c, "sub") }},
			reason: domain.ReasonTokenMalformed},
		{name: "catalog host without sub", s: scenario{host: catalogHost, path: catalogWritePath, token: func(c map[string]any) { delete(c, "sub") }},
			reason: domain.ReasonTokenMalformed},
		{name: "catalog host with a request that fails verification", s: scenario{host: catalogHost, path: catalogWritePath, token: setClaim("iss", "https://evil.example.com")},
			reason: domain.ReasonTokenIssuer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeStore("analysts")
			var buf bytes.Buffer
			req := tc.s.build(t)

			d := newSyncingChecker(t, store, &fakeReplay{}, &buf).Check(context.Background(), req)

			wantCalls(t, store.takeCalls(), tc.wantCalls...)
			if tc.reason == "" {
				assertAllowed(t, d, req)
				return
			}
			if d.Allow || d.Reason != tc.reason || d.Status != 401 {
				t.Fatalf("decision = %+v, want deny 401 %s", d, tc.reason)
			}
		})
	}
}

// Polaris unavailable fails closed: an error from any store method denies
// with 503, is logged without credential material, and is not cached.
func TestCheckIdentitySyncUnavailableFailsClosed(t *testing.T) {
	// A POST to the catalog host, and to a warehouse, where a POST submits a
	// statement: both must sync, so both fail closed.
	for _, target := range []string{catalogHost, host} {
		for _, method := range []string{"EnsurePrincipal", "ManagedRoles", "AssignedRoles", "AssignRole", "RevokeRole"} {
			t.Run(target+"/"+method, func(t *testing.T) {
				testSyncUnavailableFailsClosed(t, target, method)
			})
		}
	}
}

func testSyncUnavailableFailsClosed(t *testing.T, target, method string) {
	t.Helper()
	store := newFakeStore("analysts", "engineers")
	store.assigned["user-42"] = []string{"engineers"}
	store.errs[method] = errors.New("polaris: 503 Service Unavailable")
	var buf bytes.Buffer
	c := newSyncingChecker(t, store, &fakeReplay{}, &buf)
	s := scenario{host: target, token: setClaim("groups", []string{"analysts"})}
	if target == catalogHost {
		s.path = catalogWritePath
	}
	req := s.build(t)

	d := c.Check(context.Background(), req)

	if d.Allow || d.Reason != domain.ReasonIdentitySyncUnavailable || d.Status != 503 || d.WWWAuthenticate != "" {
		t.Fatalf("decision = %+v, want deny 503 identity_sync_unavailable", d)
	}
	if d.SetHeaders != nil || d.RemoveHeaders != nil {
		t.Fatalf("deny rewrites headers: %+v", d)
	}
	out := buf.String()
	if !strings.Contains(out, "reason=identity_sync_unavailable") || !strings.Contains(out, "503 Service Unavailable") {
		t.Fatalf("log = %q, want the reason and the store's error", out)
	}
	token := req.Authorization[len("DPoP "):]
	for _, secret := range []string{token, req.DPoP, strings.Split(token, ".")[1], strings.Split(req.DPoP, ".")[1]} {
		if strings.Contains(out, secret) {
			t.Fatalf("log leaks credential material: %q", out)
		}
	}

	// Nothing was cached: a fresh request syncs again.
	delete(store.errs, method)
	store.takeCalls()
	s.proof = setClaim("jti", "proof-2")
	fresh := s.build(t)
	if d := c.Check(context.Background(), fresh); !d.Allow {
		t.Fatalf("retry denied: %+v", d)
	}
	if len(store.takeCalls()) == 0 {
		t.Fatal("retry made no store calls")
	}
}

// The sync runs after the replay claim: a replayed proof is denied before
// it can write, and a replay store outage writes nothing.
func TestCheckIdentitySyncAfterReplayClaim(t *testing.T) {
	t.Run("replayed proof", func(t *testing.T) {
		store := newFakeStore("analysts")
		store.errs["EnsurePrincipal"] = errors.New("polaris: timeout")
		var buf bytes.Buffer
		c := newSyncingChecker(t, store, &fakeReplay{}, &buf)
		req := scenario{host: catalogHost, path: catalogWritePath, token: setClaim("groups", []string{"analysts"})}.build(t)

		if d := c.Check(context.Background(), req); d.Reason != domain.ReasonIdentitySyncUnavailable {
			t.Fatalf("first use = %+v, want identity_sync_unavailable", d)
		}
		store.takeCalls()
		delete(store.errs, "EnsurePrincipal")

		if d := c.Check(context.Background(), req); d.Reason != domain.ReasonProofReplayed {
			t.Fatalf("replay = %+v, want proof_replayed", d)
		}
		wantCalls(t, store.takeCalls())
	})
	t.Run("replay store outage", func(t *testing.T) {
		store := newFakeStore("analysts")
		var buf bytes.Buffer
		c := newSyncingChecker(t, store, &fakeReplay{err: errors.New("valkey: timeout")}, &buf)
		req := scenario{host: catalogHost, path: catalogWritePath, token: setClaim("groups", []string{"analysts"})}.build(t)

		if d := c.Check(context.Background(), req); d.Reason != domain.ReasonReplayStoreUnavailable {
			t.Fatalf("decision = %+v, want replay_store_unavailable", d)
		}
		wantCalls(t, store.takeCalls())
	})
}

// --- catalog write guard ---

const (
	catalogTablePath = "/api/catalog/v1/acme/namespaces/sales/tables/orders"
	uiCommitBody     = `{"identifier":{"namespace":["sales"],"name":"orders"},"requirements":[],` +
		`"updates":[{"action":"set-properties","updates":{"comment":"x"}}]}`
	addSnapshotBody = `{"updates":[{"action":"add-snapshot","snapshot":{"snapshot-id":1,` +
		`"manifest-list":"s3://bucket/other_ns/other_table/metadata/snap-1.avro"}}]}`
)

// tableCommit is a POST of body to a table on host, marked as the catalog
// route marks it when marked is set.
func tableCommit(host, body string, marked bool) scenario {
	return scenario{host: host, path: catalogTablePath, req: func(r *domain.Request) {
		r.ContentType = "application/json"
		r.Body = []byte(body)
		r.CatalogGuard = marked
	}}
}

// The guard runs on the catalog host whether or not the route marked the
// request, and on any host the route marked; a refused write is a 403 that
// names the rule only in Cause and never reaches the identity sync. A
// warehouse request without the mark is not a catalog write.
func TestCheckCatalogWriteGuard(t *testing.T) {
	cases := []struct {
		name   string
		s      scenario
		sync   bool          // identity sync enabled for catalogHost
		cause  domain.Reason // "" means allow
		synced bool
	}{
		{name: "catalog host without the mark refuses add-snapshot", s: tableCommit(catalogHost, addSnapshotBody, false), sync: true,
			cause: domain.CauseCatalogUpdateAction},
		{name: "catalog host with the mark refuses add-snapshot", s: tableCommit(catalogHost, addSnapshotBody, true), sync: true,
			cause: domain.CauseCatalogUpdateAction},
		{name: "a marked request on another host is guarded", s: tableCommit(host, addSnapshotBody, true), sync: true,
			cause: domain.CauseCatalogUpdateAction},
		{name: "a marked request is guarded without identity sync", s: tableCommit(catalogHost, addSnapshotBody, true),
			cause: domain.CauseCatalogUpdateAction},
		{name: "catalog host refuses a write off the allowlist", s: onMethod(scenario{host: catalogHost, path: catalogTablePath}, "PUT"), sync: true,
			cause: domain.CauseCatalogRouteNotAllowed},
		{name: "catalog host allows the UI's commit", s: tableCommit(catalogHost, uiCommitBody, false), sync: true, synced: true},
		{name: "catalog host allows a GET", s: onMethod(scenario{host: catalogHost, path: catalogTablePath}, "GET"), sync: true, synced: true},
		{name: "warehouse statement without the mark is not guarded", s: scenario{}, sync: true, synced: true},
		{name: "unmarked request without identity sync is not guarded", s: tableCommit(catalogHost, addSnapshotBody, false)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeStore()
			c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{})
			if tc.sync {
				c = newSyncingChecker(t, store, &fakeReplay{}, &bytes.Buffer{})
			}
			req := tc.s.build(t)

			d := c.Check(context.Background(), req)

			if synced := len(store.takeCalls()) > 0; synced != tc.synced {
				t.Fatalf("identity synced = %t, want %t", synced, tc.synced)
			}
			if tc.cause == "" {
				assertAllowed(t, d, req)
				return
			}
			if d.Allow || d.Status != 403 || d.Reason != domain.ReasonCatalogWriteRefused || d.Cause != tc.cause ||
				d.WWWAuthenticate != "" || d.SetHeaders != nil {
				t.Fatalf("decision = %+v, want deny 403 catalog_write_refused with cause %s", d, tc.cause)
			}
		})
	}
}

// The guard runs after the credentials verify: a write that would be
// refused, sent without valid credentials, gets the credential's 401, so the
// guard tells a caller without credentials nothing about the write rules.
func TestCheckCatalogWriteGuardAfterVerify(t *testing.T) {
	s := tableCommit(catalogHost, addSnapshotBody, true)
	s.token = setClaim("iss", "https://evil.example.com")
	req := s.build(t)

	d := newSyncingChecker(t, newFakeStore(), &fakeReplay{}, &bytes.Buffer{}).Check(context.Background(), req)

	if d.Status != 401 || d.Reason != domain.ReasonTokenIssuer || d.Cause != "" {
		t.Fatalf("decision = %+v, want deny 401 token_issuer", d)
	}
}

// --- compute role ---

// withRoles sets the token's allodium_roles; nil removes the claim.
func withRoles(roles []string) func(map[string]any) {
	return func(c map[string]any) {
		if roles == nil {
			delete(c, "allodium_roles")
			return
		}
		c["allodium_roles"] = roles
	}
}

// A warehouse request is refused with a 403 and no challenge unless the
// token's allodium_roles names compute:user, compute:manager or
// workspace:admin, and the refusal reaches neither the catalog guards nor
// the identity sync. The catalog host takes a token without any compute
// role.
func TestCheckComputeRole(t *testing.T) {
	cases := []struct {
		name    string
		s       scenario
		refused bool
	}{
		{name: "compute:user", s: scenario{token: withRoles([]string{domain.ComputeUserRole})}},
		{name: "compute:manager", s: scenario{token: withRoles([]string{domain.ComputeManagerRole})}},
		{name: "workspace:admin", s: scenario{token: withRoles([]string{domain.WorkspaceAdminRole})}},
		{name: "no role claim", s: scenario{token: withRoles(nil)}, refused: true},
		{name: "workspace:viewer", s: scenario{token: withRoles([]string{"workspace:viewer"})}, refused: true},
		{name: "compute:monitor", s: scenario{token: withRoles([]string{domain.ComputeMonitorRole})}, refused: true},
		{name: "the legacy admin name", s: scenario{token: withRoles([]string{"workspace_admin"})}, refused: true},
		{name: "a result page without a role", s: onMethod(scenario{token: withRoles(nil)}, "GET"), refused: true},
		{name: "a marked catalog write to a warehouse host without a role",
			s: func() scenario { s := tableCommit(host, addSnapshotBody, true); s.token = withRoles(nil); return s }(), refused: true},
		{name: "catalog host without a role", s: scenario{host: catalogHost, path: catalogWritePath, token: withRoles(nil)}},
		{name: "catalog host GET without a role", s: onMethod(scenario{host: catalogHost, path: catalogTablePath, token: withRoles(nil)}, "GET")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeStore()
			rs := &fakeReplay{}
			req := tc.s.build(t)

			d := newSyncingChecker(t, store, rs, &bytes.Buffer{}).Check(context.Background(), req)

			synced := len(store.takeCalls()) > 0
			if !tc.refused {
				assertAllowed(t, d, req)
				return
			}
			if d.Allow || d.Status != 403 || d.Reason != domain.ReasonComputeRoleRequired || d.Cause != "" ||
				d.WWWAuthenticate != "" || d.SetHeaders != nil || d.RemoveHeaders != nil {
				t.Fatalf("decision = %+v, want deny 403 compute_role_required without a challenge", d)
			}
			if synced {
				t.Fatal("a request refused for its role synced the catalog identity")
			}
			if len(rs.keys) == 0 {
				t.Fatal("the role was decided before the proof was claimed")
			}
		})
	}
}

// The role is checked only once the credentials verify: a warehouse request
// without a compute role and without valid credentials is challenged for
// credentials, and learns nothing about roles.
func TestCheckComputeRoleAfterVerify(t *testing.T) {
	for name, s := range map[string]scenario{
		"wrong issuer": {token: func(c map[string]any) {
			delete(c, "allodium_roles")
			c["iss"] = "https://evil.example.com"
		}},
		"no proof": {token: withRoles(nil), req: func(r *domain.Request) { r.DPoP = "" }},
	} {
		t.Run(name, func(t *testing.T) {
			d := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{}).Check(context.Background(), s.build(t))
			if d.Status != 401 || d.Reason == domain.ReasonComputeRoleRequired || d.WWWAuthenticate == "" {
				t.Fatalf("decision = %+v, want a 401 credential challenge", d)
			}
		})
	}
}

// --- rename guard ---

const (
	renamePath = "/api/catalog/v1/acme/tables/rename"
	// renameOrdersBody renames a table with rules away from its name.
	renameOrdersBody = `{"source":{"namespace":["sales"],"name":"orders"},"destination":{"namespace":["sales"],"name":"orders_old"}}`
)

// renameBody is the UI's rename of sales.from to sales.to.
func renameBody(from, to string) string {
	return `{"source":{"namespace":["sales"],"name":"` + from + `"},"destination":{"namespace":["sales"],"name":"` + to + `"}}`
}

// fakeRuleTables answers RuleTables with tables or err, and records the
// catalogs it was asked about.
type fakeRuleTables struct {
	tables []domain.TableName
	err    error

	mu       sync.Mutex
	catalogs []string
}

func (f *fakeRuleTables) RuleTables(_ context.Context, catalog string) ([]domain.TableName, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.catalogs = append(f.catalogs, catalog)
	return f.tables, f.err
}

func (f *fakeRuleTables) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.catalogs
}

// salesOrdersRules is a catalog whose one table with rules is sales.orders.
func salesOrdersRules() *fakeRuleTables {
	return &fakeRuleTables{tables: []domain.TableName{{Namespace: []string{"sales"}, Name: "orders"}}}
}

// renameOn is a POST of body to path on host, marked as the catalog route
// marks it when marked is set.
func renameOn(host, path, body string, marked bool) scenario {
	return scenario{host: host, path: path, req: func(r *domain.Request) {
		r.ContentType = "application/json"
		r.Body = []byte(body)
		r.CatalogGuard = marked
	}}
}

// A table rename bound for the catalog is refused when its source or its
// destination has access rules, after the write guard and before the
// identity sync, and the rule store is read for a rename alone. Every case
// has identity sync on, so a request is synced exactly when it is allowed.
func TestCheckRenameGuard(t *testing.T) {
	cases := []struct {
		name   string
		s      scenario
		tables *fakeRuleTables // nil means the rename guard is off
		reason domain.Reason   // "" means allow
		cause  domain.Reason
		asked  []string // the catalogs the rule store is asked about
	}{
		{name: "renaming a protected table is refused", s: renameOn(catalogHost, renamePath, renameOrdersBody, true),
			tables: salesOrdersRules(), reason: domain.ReasonProtectedTableRename, asked: []string{"acme"}},
		{name: "renaming onto a protected name is refused, case folded", s: renameOn(catalogHost, renamePath, renameBody("tmp", "ORDERS"), true),
			tables: salesOrdersRules(), reason: domain.ReasonProtectedTableRename, asked: []string{"acme"}},
		{name: "the catalog host guards an unmarked rename", s: renameOn(catalogHost, renamePath, renameOrdersBody, false),
			tables: salesOrdersRules(), reason: domain.ReasonProtectedTableRename, asked: []string{"acme"}},
		{name: "a marked rename on another host is guarded", s: renameOn(host, renamePath, renameOrdersBody, true),
			tables: salesOrdersRules(), reason: domain.ReasonProtectedTableRename, asked: []string{"acme"}},
		{name: "an unprotected table renames", s: renameOn(catalogHost, renamePath, renameBody("tmp", "tmp2"), true),
			tables: salesOrdersRules(), asked: []string{"acme"}},
		{name: "the catalog is read percent-decoded", s: renameOn(catalogHost, "/api/catalog/v1/my%20catalog/tables/rename", renameOrdersBody, true),
			tables: &fakeRuleTables{}, asked: []string{"my catalog"}},
		{name: "a rule store failure refuses", s: renameOn(catalogHost, renamePath, renameBody("tmp", "tmp2"), true),
			tables: &fakeRuleTables{err: errors.New("rulestore: list catalog: connection refused")},
			reason: domain.ReasonRuleStoreUnavailable, asked: []string{"acme"}},
		{name: "without the guard a protected table renames", s: renameOn(catalogHost, renamePath, renameOrdersBody, true)},
		{name: "a rename body of another shape is refused unread", s: renameOn(catalogHost, renamePath, `{"source":{"namespace":["sales"],"name":"orders"}}`, true),
			tables: salesOrdersRules(), reason: domain.ReasonCatalogWriteRefused, cause: domain.CauseCatalogBodySchema},
		{name: "a table commit does not read the rules", s: tableCommit(catalogHost, uiCommitBody, true), tables: salesOrdersRules()},
		{name: "a GET of the rename path does not read the rules", s: onMethod(scenario{host: catalogHost, path: renamePath}, "GET"), tables: salesOrdersRules()},
		{name: "a warehouse statement does not read the rules", s: scenario{}, tables: salesOrdersRules()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeStore()
			var buf bytes.Buffer
			c := newSyncingChecker(t, store, &fakeReplay{}, &buf)
			var asked func() []string
			if tc.tables != nil {
				if err := c.EnableRenameGuard(tc.tables); err != nil {
					t.Fatal(err)
				}
				asked = tc.tables.asked
			}
			req := tc.s.build(t)

			d := c.Check(context.Background(), req)

			if asked != nil && !slices.Equal(asked(), tc.asked) {
				t.Errorf("rule store asked about %q, want %q", asked(), tc.asked)
			}
			if synced := len(store.takeCalls()) > 0; synced != (tc.reason == "") {
				t.Errorf("identity synced = %t, want %t", synced, tc.reason == "")
			}
			if tc.reason == "" {
				assertAllowed(t, d, req)
				return
			}
			if d.Allow || d.Status != tc.reason.Status() || d.Reason != tc.reason || d.Cause != tc.cause ||
				d.WWWAuthenticate != "" || d.SetHeaders != nil {
				t.Fatalf("decision = %+v, want deny %d %s with cause %q", d, tc.reason.Status(), tc.reason, tc.cause)
			}
			if out := buf.String(); strings.Contains(out, "orders") || strings.Contains(out, "sales") {
				t.Fatalf("log names a table: %q", out)
			}
		})
	}
}

// A rule store failure is a 503 that logs the store's error, never the
// rename's names.
func TestCheckRenameGuardLogsTheRuleStoreFailure(t *testing.T) {
	var buf bytes.Buffer
	c := newSyncingChecker(t, newFakeStore(), &fakeReplay{}, &buf)
	if err := c.EnableRenameGuard(&fakeRuleTables{err: errors.New("rulestore: list catalog: connection refused")}); err != nil {
		t.Fatal(err)
	}

	d := c.Check(context.Background(), renameOn(catalogHost, renamePath, renameOrdersBody, true).build(t))

	if d.Status != 503 || d.Reason != domain.ReasonRuleStoreUnavailable {
		t.Fatalf("decision = %+v, want 503 rule_store_unavailable", d)
	}
	out := buf.String()
	if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "reason=rule_store_unavailable") || !strings.Contains(out, "connection refused") {
		t.Fatalf("log = %q, want the store's error under its reason", out)
	}
	for _, name := range []string{"orders", "sales", "acme"} {
		if strings.Contains(out, name) {
			t.Fatalf("log names %q: %q", name, out)
		}
	}
}

func TestEnableRenameGuard(t *testing.T) {
	c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{})
	if err := c.EnableRenameGuard(nil); err == nil || c.ruleTables != nil {
		t.Fatalf("EnableRenameGuard(nil) = %v, guard set %t; want an error and no guard", err, c.ruleTables != nil)
	}
	if err := c.EnableRenameGuard(salesOrdersRules()); err != nil || c.ruleTables == nil {
		t.Fatalf("EnableRenameGuard = %v, guard set %t; want it set", err, c.ruleTables != nil)
	}
}

func TestEnableIdentitySync(t *testing.T) {
	s, err := NewIdentitySync(newFakeStore(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		host    string
		sync    *IdentitySync
		wantErr bool
	}{
		{name: "valid", host: catalogHost, sync: s},
		{name: "single label", host: "catalog", sync: s},
		{name: "digits and hyphens", host: "catalog-1.dp-2.example.com", sync: s},
		{name: "label of 63", host: strings.Repeat("a", 63) + ".example.com", sync: s},
		{name: "nil sync", host: catalogHost, wantErr: true},
		{name: "empty", host: "", sync: s, wantErr: true},
		{name: "upper case", host: "Catalog.dp.example.com", sync: s, wantErr: true},
		{name: "port", host: catalogHost + ":443", sync: s, wantErr: true},
		{name: "trailing dot", host: catalogHost + ".", sync: s, wantErr: true},
		{name: "empty label", host: "catalog..example.com", sync: s, wantErr: true},
		{name: "leading hyphen", host: "-catalog.example.com", sync: s, wantErr: true},
		{name: "trailing hyphen", host: "catalog-.example.com", sync: s, wantErr: true},
		{name: "underscore", host: "cata_log.example.com", sync: s, wantErr: true},
		{name: "scheme", host: "https://" + catalogHost, sync: s, wantErr: true},
		{name: "label of 64", host: strings.Repeat("a", 64) + ".example.com", sync: s, wantErr: true},
		{name: "longer than 253", host: strings.Repeat(strings.Repeat("a", 63)+".", 4) + "com", sync: s, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestChecker(t, &fakeKeys{set: keySet()}, &fakeReplay{})
			err := c.EnableIdentitySync(tc.host, tc.sync)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if enabled := c.identity != nil; enabled == tc.wantErr {
				t.Fatalf("identity sync enabled = %v after err %v", enabled, err)
			}
		})
	}
}

func TestRequestHost(t *testing.T) {
	cases := map[string]string{
		"catalog.dp.example.com":      "catalog.dp.example.com",
		"Catalog.DP.example.com":      "catalog.dp.example.com",
		"catalog.dp.example.com:443":  "catalog.dp.example.com",
		"catalog.dp.example.com.":     "catalog.dp.example.com",
		"catalog.dp.example.com.:443": "catalog.dp.example.com",
		"[::1]:443":                   "[::1]",
		"[::1]":                       "[::1]",
		"":                            "",
	}
	for in, want := range cases {
		if got := requestHost(in); got != want {
			t.Errorf("requestHost(%q) = %q, want %q", in, got, want)
		}
	}
}
