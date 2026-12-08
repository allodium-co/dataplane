package symptom

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc/codes"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/extauthz"
	"github.com/allodium-co/dataplane/internal/authz/replay"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls"
)

// A warehouse statement endpoint behind the gateway, and the replay store's
// key prefix as the gateway runs it.
const (
	replayWarehouseHost = "wh-abc123.dp.example.com"
	replayStatementPath = "/v1/statement"
	replayKeyPrefix     = "authz:dpop:"
)

// replayGateway is the auth gateway's verifier wired as production wires it
// for a warehouse: the checker on the issuer's key set and the Valkey replay
// store, behind the Envoy ext_authz server. Valkey is miniredis, whose TTLs
// move only when the test moves them, so the gateway's clock is the test's
// too and both advance together.
type replayGateway struct {
	server *extauthz.Server
	store  *replay.Store
	mr     *miniredis.Miniredis
	issuer *ecdsa.PrivateKey
	ttl    time.Duration
	now    time.Time
	jti    int
}

// newReplayGateway wires the gateway with a quota of proofsPerSubject, the
// policy default when 0, and lets its replay store warm up, as a gateway
// that has been running for a while has. Its Valkey is plaintext, which
// lets the test restart it.
func newReplayGateway(t *testing.T, proofsPerSubject int) *replayGateway {
	t.Helper()
	g := newReplayGatewayOn(t, miniredis.RunT(t), "", plaintextValkey, proofsPerSubject)
	g.warm(t)
	return g
}

// newReplayGatewayOn wires the gateway on the Valkey mr, authenticating
// with password and connecting through dial, without warming it.
func newReplayGatewayOn(t *testing.T, mr *miniredis.Miniredis, password string, dial valkeytls.Dial, proofsPerSubject int) *replayGateway {
	t.Helper()
	g := &replayGateway{mr: mr, issuer: newP256(t), now: time.Unix(1_800_000_000, 0)}
	g.store = replay.New(g.mr.Addr(), password, replayKeyPrefix, dial)
	t.Cleanup(func() { _ = g.store.Close() })
	keys := staticKeys{set: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &g.issuer.PublicKey, KeyID: catalogIssuerKID, Algorithm: "ES256", Use: "sig"},
	}}}
	cfg := domain.Config{
		Issuer: catalogIssuer, Audience: catalogAudience, AllowedOrigin: catalogOrigin,
		ProofsPerSubject: proofsPerSubject,
	}.WithDefaults()
	g.ttl = domain.ReplayTTL(cfg)
	checker, err := app.NewChecker(cfg, keys, g.store, func() time.Time { return g.now })
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	g.server = extauthz.New(checker, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	return g
}

// warm lets the replay store warm up, as a gateway that has been running
// for a while has.
func (g *replayGateway) warm(t *testing.T) {
	t.Helper()
	if _, err := g.store.Arm(t.Context(), g.ttl); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	g.advance(g.ttl + 5*time.Second)
}

// advance moves the gateway's clock and Valkey's TTLs forward together.
func (g *replayGateway) advance(d time.Duration) {
	g.now = g.now.Add(d)
	g.mr.FastForward(d)
}

// browser is a signed-in user's browser: its DPoP key and the access token
// the IdP bound to it.
type browser struct {
	key   *ecdsa.PrivateKey
	token string
}

// signIn is a user signing in to the workspace as sub, with a fresh key and
// the compute:user role, so the warehouse admits their statements.
func (g *replayGateway) signIn(t *testing.T, sub string) browser {
	t.Helper()
	b := browser{key: newP256(t)}
	thumb, err := (&jose.JSONWebKey{Key: &b.key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	b.token = signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: g.issuer, KeyID: catalogIssuerKID}}, nil, map[string]any{
		"iss": catalogIssuer, "sub": sub, "aud": catalogAudience, "typ": "DPoP",
		"iat": g.now.Unix(), "exp": g.now.Add(15 * time.Minute).Unix(),
		"cnf":            map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(thumb)},
		"allodium_roles": []string{"compute:user"},
	})
	return b
}

// proof is the browser's fresh DPoP proof for a statement, as it mints one
// per request.
func (g *replayGateway) proof(t *testing.T, b browser) string {
	t.Helper()
	g.jti++
	ath := sha256.Sum256([]byte(b.token))
	opts := (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt")
	return signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: b.key}, opts, map[string]any{
		"jti": "proof-" + strconv.Itoa(g.jti), "htm": "POST",
		"htu": "https://" + replayWarehouseHost + replayStatementPath, "iat": g.now.Unix(),
		"ath": base64.RawURLEncoding.EncodeToString(ath[:]),
	})
}

// send asks the gateway about a statement submitted with b's token and
// proof, which an attacker who captured both can send as well as b.
func (g *replayGateway) send(t *testing.T, b browser, proof string) *authv3.CheckResponse {
	t.Helper()
	resp, err := g.server.Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "POST", Host: replayWarehouseHost, Path: replayStatementPath,
			Headers: map[string]string{"authorization": "DPoP " + b.token, "dpop": proof, "origin": catalogOrigin},
		}},
	}})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return resp
}

func forwarded(resp *authv3.CheckResponse) bool {
	return resp.GetStatus().GetCode() == int32(codes.OK) && resp.GetOkResponse() != nil
}

// mustForward fails unless the gateway forwards resp's request.
func mustForward(t *testing.T, resp *authv3.CheckResponse, what string) {
	t.Helper()
	if !forwarded(resp) {
		denied := resp.GetDeniedResponse()
		t.Fatalf("%s: the browser sees %d %q, want the statement forwarded", what, denied.GetStatus().GetCode(), denied.GetBody())
	}
}

// deniedWith fails unless the gateway answered resp's request with status
// and body; it returns the Retry-After it sent, "" if none.
func deniedWith(t *testing.T, resp *authv3.CheckResponse, status int32, body, what string) string {
	t.Helper()
	denied := resp.GetDeniedResponse()
	if got, gotBody := int32(denied.GetStatus().GetCode()), denied.GetBody(); got != status || gotBody != body {
		t.Fatalf("%s: the browser sees %d %q, want %d %q", what, got, gotBody, status, body)
	}
	for _, h := range denied.GetHeaders() {
		if h.GetHeader().GetKey() == "retry-after" {
			return h.GetHeader().GetValue()
		}
	}
	return ""
}

// wantRetryAfter fails unless retryAfter is a whole number of seconds from
// 1 to max.
func wantRetryAfter(t *testing.T, retryAfter string, maxSeconds int) {
	t.Helper()
	n, err := strconv.Atoi(retryAfter)
	if err != nil || n < 1 || n > maxSeconds {
		t.Fatalf("Retry-After = %q, want whole seconds from 1 to %d", retryAfter, maxSeconds)
	}
}

// Symptom: the gateway's Valkey has no persistence, so when it restarts it
// comes back empty. A user's browser sends a statement with proof P and it
// is forwarded; Valkey then restarts. An attacker who captured P, and the
// token it is bound to, sends P again while it is still young enough to
// verify: the emptied store has no record of P, so the gateway forwards the
// statement a second time. It must refuse it with 503 replay_store_warming
// and a Retry-After until no proof used before the restart can verify.
func TestReplayCacheRestartDoesNotReopenReplay(t *testing.T) {
	g := newReplayGateway(t, 0)
	user := g.signIn(t, "user-42")
	p := g.proof(t, user)
	mustForward(t, g.send(t, user, p), "the user's statement")

	// The restart: everything Valkey held is gone, scripts and connections
	// included.
	g.mr.FlushAll()
	g.mr.Close()
	if err := g.mr.Restart(); err != nil {
		t.Fatalf("restart Valkey: %v", err)
	}
	g.advance(10 * time.Second)

	resp := g.send(t, user, p)
	if forwarded(resp) {
		t.Fatal("after Valkey restarted empty, the gateway forwards a captured proof a second time; want it refused")
	}
	retryAfter := deniedWith(t, resp, 503, "replay_store_warming", "the captured proof replayed after the restart")
	wantRetryAfter(t, retryAfter, int((g.ttl + 5*time.Second).Seconds()))

	// Control: once the warming window has passed, the user's fresh proofs
	// are forwarded again, and P, now too old to verify, still is not.
	g.advance(g.ttl + 5*time.Second)
	mustForward(t, g.send(t, user, g.proof(t, user)), "the user's statement after the warming window")
	if forwarded(g.send(t, user, p)) {
		t.Fatal("the captured proof is forwarded after the warming window; want it refused")
	}
}

// Symptom: Valkey holds every spent proof for the replay window in 64 MB and
// refuses writes when full, which fails every user's requests with 503. One
// token holder can mint proofs without limit, so a loop on a single token
// fills it for everyone. The gateway must cap the proofs one subject spends
// per window: past the cap, that subject gets 429 replay_quota_exceeded with
// a Retry-After, while other users are unaffected. A captured proof
// replayed against the user must not spend the user's quota.
func TestOneTokenCannotFloodTheReplayCache(t *testing.T) {
	const quota = 5
	g := newReplayGateway(t, quota)
	a := g.signIn(t, "user-a")
	b := g.signIn(t, "user-b")

	first := g.proof(t, a)
	mustForward(t, g.send(t, a, first), "user A's 1st proof")
	for i := 2; i < quota; i++ {
		mustForward(t, g.send(t, a, g.proof(t, a)), "user A's proof "+strconv.Itoa(i))
	}
	// An attacker replays A's first proof: refused as a replay, and it must
	// not spend A's quota, or A's last proof below would be refused.
	deniedWith(t, g.send(t, a, first), 401, "proof_replayed", "user A's 1st proof replayed")
	mustForward(t, g.send(t, a, g.proof(t, a)), "user A's last proof within the quota, after a replay")

	resp := g.send(t, a, g.proof(t, a))
	if forwarded(resp) {
		t.Fatalf("user A's proof %d within one replay window is forwarded; one token can fill the replay store, want it refused", quota+1)
	}
	retryAfter := deniedWith(t, resp, 429, "replay_quota_exceeded", "user A's proof beyond the quota")
	wantRetryAfter(t, retryAfter, int(g.ttl.Seconds()))

	// Controls: another user is unaffected, and A is served again once the
	// window ends.
	mustForward(t, g.send(t, b, g.proof(t, b)), "user B's proof while A is over quota")
	g.advance(g.ttl)
	mustForward(t, g.send(t, a, g.proof(t, a)), "user A's proof in the next window")
}
