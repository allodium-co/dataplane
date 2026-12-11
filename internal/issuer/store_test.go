package issuer_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/allodium-co/dataplane/internal/issuer"
)

func plaintextDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func newTestSessionStore(t *testing.T) (*issuer.SessionStore, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	mr.RequireAuth("valkey-secret")
	store := issuer.NewSessionStore(mr.Addr(), "valkey-secret", plaintextDial)
	t.Cleanup(func() { _ = store.Close() })
	return store, mr
}

func TestSessionStoreTransactionsAndAuthCodesAreSingleUseAndHashed(t *testing.T) {
	store, mr := newTestSessionStore(t)
	ctx := t.Context()

	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	tx := issuer.AuthTransaction{
		TxIDHash:            "tx-hash",
		ClientID:            "dataplane-ws-1",
		RedirectURI:         "https://acme.app.allodium.io/auth/dataplane/callback",
		ClientState:         "c-state",
		ClientCodeChallenge: "challenge",
		ClientDPoPJKT:       "jkt-1",
		UpstreamNonce:       "nonce-1",
	}
	if err := store.SaveTransaction(ctx, "raw-upstream-state", tx, 0); err != nil {
		t.Fatalf("SaveTransaction: %v", err)
	}
	for _, k := range mr.Keys() {
		if strings.Contains(k, "raw-upstream-state") {
			t.Fatalf("raw state leaked into Valkey key %q", k)
		}
	}
	gotTx, err := store.ConsumeTransaction(ctx, "raw-upstream-state")
	if err != nil || gotTx != tx {
		t.Fatalf("ConsumeTransaction = (%+v, %v), want %+v", gotTx, err, tx)
	}
	if _, err := store.ConsumeTransaction(ctx, "raw-upstream-state"); !errors.Is(err, issuer.ErrRecordNotFound) {
		t.Fatalf("second ConsumeTransaction err = %v, want ErrRecordNotFound", err)
	}

	rec := issuer.AuthCodeRecord{
		ClientID:          "dataplane-ws-1",
		RedirectURI:       "https://acme.app.allodium.io/auth/dataplane/callback",
		CodeChallenge:     "challenge",
		DPoPJKT:           "jkt-1",
		Subject:           "sub-1",
		PreferredUsername: "alice@example.com",
		UpstreamGroups:    []string{"eng"},
	}
	if err := store.SaveAuthCode(ctx, "raw-auth-code", rec, 0); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}
	for _, k := range mr.Keys() {
		if strings.Contains(k, "raw-auth-code") {
			t.Fatalf("raw auth code leaked into Valkey key %q", k)
		}
	}
	gotRec, err := store.ConsumeAuthCode(ctx, "raw-auth-code")
	if err != nil || gotRec.Subject != rec.Subject || gotRec.DPoPJKT != rec.DPoPJKT {
		t.Fatalf("ConsumeAuthCode = (%+v, %v)", gotRec, err)
	}
	if _, err := store.ConsumeAuthCode(ctx, "raw-auth-code"); !errors.Is(err, issuer.ErrRecordNotFound) {
		t.Fatalf("second ConsumeAuthCode err = %v, want ErrRecordNotFound", err)
	}
}

func TestRefreshRotationReuseRevocationAndTTLBounds(t *testing.T) {
	store, mr := newTestSessionStore(t)
	ctx := t.Context()
	now := time.Unix(1700000000, 0)

	err := store.CreateRefreshFamily(ctx, "rt-1", issuer.RefreshFamilyParams{
		ClientID: "dataplane-ws-1",
		DPoPJKT:  "jkt-browser-1",
		Identity: issuer.RefreshIdentity{
			Subject:           "sub-alice",
			PreferredUsername: "alice@acme.test",
			UpstreamGroups:    []string{"analysts"},
		},
		IdleTTL:     issuer.DefaultWorkspaceRefreshIdleTTL,
		AbsoluteTTL: issuer.DefaultRefreshAbsoluteTTL,
		Now:         now,
	})
	if err != nil {
		t.Fatalf("CreateRefreshFamily: %v", err)
	}
	for _, k := range mr.Keys() {
		if strings.Contains(k, "rt-1") {
			t.Fatalf("raw refresh token leaked into Valkey key %q", k)
		}
	}

	if _, err := store.RotateRefresh(ctx, "rt-1", "rt-bad", "dataplane-ws-other", "jkt-browser-1", now.Add(time.Minute)); !errors.Is(err, issuer.ErrRefreshClientMismatch) {
		t.Fatalf("wrong client err = %v, want ErrRefreshClientMismatch", err)
	}
	if _, err := store.RotateRefresh(ctx, "rt-1", "rt-bad", "dataplane-ws-1", "jkt-attacker", now.Add(time.Minute)); !errors.Is(err, issuer.ErrRefreshJKTMismatch) {
		t.Fatalf("wrong jkt err = %v, want ErrRefreshJKTMismatch", err)
	}

	id, err := store.RotateRefresh(ctx, "rt-1", "rt-2", "dataplane-ws-1", "jkt-browser-1", now.Add(30*time.Minute))
	if err != nil || id.Subject != "sub-alice" {
		t.Fatalf("first rotation = (%+v, %v)", id, err)
	}
	id2, err := store.RotateRefresh(ctx, "rt-2", "rt-3", "dataplane-ws-1", "jkt-browser-1", now.Add(time.Hour))
	if err != nil || id2.PreferredUsername != "alice@acme.test" {
		t.Fatalf("second rotation = (%+v, %v)", id2, err)
	}

	if _, err := store.RotateRefresh(ctx, "rt-1", "rt-replay", "dataplane-ws-1", "jkt-browser-1", now.Add(61*time.Minute)); !errors.Is(err, issuer.ErrRefreshReused) {
		t.Fatalf("replayed old refresh err = %v, want ErrRefreshReused", err)
	}
	if _, err := store.RotateRefresh(ctx, "rt-3", "rt-4", "dataplane-ws-1", "jkt-browser-1", now.Add(62*time.Minute)); !errors.Is(err, issuer.ErrRefreshUnknown) {
		t.Fatalf("current refresh after reuse revocation err = %v, want ErrRefreshUnknown", err)
	}
}

func TestRefreshIdleAndAbsoluteExpiry(t *testing.T) {
	store, mr := newTestSessionStore(t)
	ctx := t.Context()
	start := time.Unix(1700000000, 0)

	if err := store.CreateRefreshFamily(ctx, "ws-rt-1", issuer.RefreshFamilyParams{
		ClientID:    "dataplane-ws-1",
		DPoPJKT:     "jkt-1",
		Identity:    issuer.RefreshIdentity{Subject: "u1", PreferredUsername: "u1@test"},
		IdleTTL:     issuer.DefaultWorkspaceRefreshIdleTTL,
		AbsoluteTTL: issuer.DefaultRefreshAbsoluteTTL,
		Now:         start,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateRefreshFamily(ctx, "kern-rt-1", issuer.RefreshFamilyParams{
		ClientID:    "dataplane-kernel-ws-1",
		DPoPJKT:     "jkt-k1",
		Identity:    issuer.RefreshIdentity{Subject: "u1", PreferredUsername: "u1@test"},
		IdleTTL:     issuer.DefaultKernelRefreshIdleTTL,
		AbsoluteTTL: issuer.DefaultRefreshAbsoluteTTL,
		Now:         start,
	}); err != nil {
		t.Fatal(err)
	}

	mr.FastForward(2 * time.Hour)
	if _, err := store.RotateRefresh(ctx, "ws-rt-1", "ws-rt-2", "dataplane-ws-1", "jkt-1", start.Add(2*time.Hour)); !errors.Is(err, issuer.ErrRefreshUnknown) {
		t.Fatalf("workspace refresh after 2h idle err = %v, want ErrRefreshUnknown", err)
	}
	if _, err := store.RotateRefresh(ctx, "kern-rt-1", "kern-rt-2", "dataplane-kernel-ws-1", "jkt-k1", start.Add(2*time.Hour)); err != nil {
		t.Fatalf("kernel refresh after 2h idle should still work (4h idle TTL): %v", err)
	}

	if _, err := store.RotateRefresh(ctx, "kern-rt-2", "kern-rt-3", "dataplane-kernel-ws-1", "jkt-k1", start.Add(12*time.Hour)); !errors.Is(err, issuer.ErrRefreshUnknown) {
		t.Fatalf("kernel refresh at 12h absolute max err = %v, want ErrRefreshUnknown", err)
	}
}
