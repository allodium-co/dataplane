package symptom

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/allodium-co/dataplane/internal/authz/toolstore"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls/valkeytlstest"
)

// plaintextValkey connects to Valkey without TLS. The gateway never does;
// symptom tests whose subject is not the transport use it, because
// miniredis restarts only in plaintext.
var plaintextValkey valkeytls.Dial = (&net.Dialer{}).DialContext

// valkeyPassword is the AUTH password, which TLS does not replace.
const valkeyPassword = "s3cret"

// tlsValkey is the gateway's Valkey as the chart runs it: TLS 1.3 only,
// with a certificate the chart's CA signs, and a password.
func tlsValkey(t *testing.T, ca *valkeytlstest.CA) *miniredis.Miniredis {
	t.Helper()
	mr := valkeytlstest.Run(t, ca)
	mr.RequireAuth(valkeyPassword)
	return mr
}

// Symptom: Valkey serves TLS only, with a certificate signed by a CA the
// chart generates and mounts into the gateway. A gateway that speaks
// plaintext to it, or that trusts another CA, cannot reach it, and a
// signed-in user's statement through it is answered 503 instead of being
// forwarded. With the mounted CA, both of the gateway's Valkey stores work
// over TLS: the replay store forwards the user's statement, and a tool
// session signs in and serves the tool host.
func TestGatewayReachesTLSValkeyThroughTheMountedCA(t *testing.T) {
	ca := valkeytlstest.NewCA(t, "gateway-valkey-ca")
	mr := tlsValkey(t, ca)
	dial := valkeytls.NewDialer(ca.WriteFile(t))

	g := newReplayGatewayOn(t, mr, valkeyPassword, dial, 0)
	g.warm(t)
	user := g.signIn(t, "user-42")
	mustForward(t, g.send(t, user, g.proof(t, user)), "the user's statement over TLS")

	tools := newToolGatewayOn(t, toolstore.New(mr.Addr(), valkeyPassword, "authz:tool:", dial))
	cookie := tools.signIn(t, "/?__allodium_code="+tools.issue(t), "")
	allowedUpstream(t, tools.get(t, "/", cookie))
}

// Symptom: the CA file the gateway trusts is not the one that signed
// Valkey's certificate, as after a botched rotation, or a Valkey stands in
// for the real one. The gateway must not connect: a user's statement is
// denied with 503 replay_store_unavailable, never forwarded, and both
// stores fail their readiness ping. When the mounted file is rotated to
// the right CA, the running gateway reaches Valkey again without a
// restart.
func TestGatewayRefusesValkeyItsCADoesNotSign(t *testing.T) {
	ca := valkeytlstest.NewCA(t, "gateway-valkey-ca")
	mr := tlsValkey(t, ca)
	// Control: Valkey is up and warm, so a refusal below is the gateway's
	// distrust of it and nothing else.
	good := newReplayGatewayOn(t, mr, valkeyPassword, valkeytls.NewDialer(ca.WriteFile(t)), 0)
	good.warm(t)
	control := good.signIn(t, "user-7")
	mustForward(t, good.send(t, control, good.proof(t, control)), "a statement through a gateway trusting the right CA")

	caFile := valkeytlstest.NewCA(t, "gateway-valkey-ca").WriteFile(t)
	dial := valkeytls.NewDialer(caFile)
	g := newReplayGatewayOn(t, mr, valkeyPassword, dial, 0)
	tools := toolstore.New(mr.Addr(), valkeyPassword, "authz:tool:", dial)
	t.Cleanup(func() { _ = tools.Close() })
	user := g.signIn(t, "user-42")

	resp := g.send(t, user, g.proof(t, user))
	if forwarded(resp) {
		t.Fatal("the gateway forwards a statement through a Valkey its CA does not sign; want it refused")
	}
	deniedWith(t, resp, 503, "replay_store_unavailable", "a statement through an untrusted Valkey")
	if err := g.store.Ping(t.Context()); err == nil {
		t.Fatal("the replay store's readiness ping passes against an untrusted Valkey")
	}
	if err := tools.Ping(t.Context()); err == nil {
		t.Fatal("the tool session store's readiness ping passes against an untrusted Valkey")
	}

	// The rotation: kubelet replaces the mounted file's contents in place.
	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	waitForward(t, g, user)
	if err := tools.Ping(t.Context()); err != nil {
		t.Fatalf("the tool session store after the CA rotation: %v", err)
	}
}

// waitForward sends user's fresh statements to g until one is forwarded,
// as a browser retrying after a 503 does, and fails if none is within a
// few seconds: after failed dials the store's pool probes again about once
// a second.
func waitForward(t *testing.T, g *replayGateway, user browser) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp := g.send(t, user, g.proof(t, user))
		if forwarded(resp) {
			return
		}
		if time.Now().After(deadline) {
			denied := resp.GetDeniedResponse()
			t.Fatalf("after the CA rotation the browser still sees %d %q, want the statement forwarded",
				denied.GetStatus().GetCode(), denied.GetBody())
		}
		time.Sleep(100 * time.Millisecond)
	}
}
