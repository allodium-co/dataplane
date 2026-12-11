package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/tokenclaims"

	"github.com/allodium-co/dataplane/internal/authz/domain"
)

var (
	errIssuerDown    = errors.New("token endpoint: HTTP 503")
	errIssuerRefuses = fmt.Errorf("token endpoint: HTTP 401: %w", ErrTokenRefused)
)

func (f *machineFixture) wantMints(t *testing.T, n int) {
	t.Helper()
	if got := f.tokens.callCount(); got != n {
		t.Fatalf("Mint calls = %d, want %d", got, n)
	}
}

// A token is served from the cache for MachineTokenMaxAge after it was
// minted, and minted afresh from then on.
func TestMachineCacheServesByAge(t *testing.T) {
	f := newMachineFixture(t)
	wantMachineAllowed(t, f.submit(t), f.tokens.last())
	first := f.tokens.last()

	f.clock.advance(domain.MachineTokenMaxAge - time.Second)
	wantMachineAllowed(t, f.submit(t), first)
	f.wantMints(t, 1)

	f.clock.advance(time.Second)
	d := f.submit(t)
	f.wantMints(t, 2)
	wantMachineAllowed(t, d, f.tokens.last())
}

// Requests on a cold key that arrive together cause one mint.
func TestMachineCacheMintsOncePerKey(t *testing.T) {
	const n = 20
	f := newMachineFixture(t)
	release := make(chan struct{})
	f.tokens.block = release

	var wg sync.WaitGroup
	decisions := make([]domain.Decision, n)
	for i := range n {
		wg.Go(func() { decisions[i] = f.c.Check(context.Background(), machineRequest("POST", path)) })
	}
	waitFor(t, func() bool { return f.verifier.callCount() == n })
	close(release)
	wg.Wait()

	f.wantMints(t, 1)
	for _, d := range decisions {
		wantMachineAllowed(t, d, f.tokens.last())
	}
}

// The mint runs on its own: the request that started it ending fails that
// request alone, and the others waiting on the mint get its token.
func TestMachineCacheMintOutlivesItsLeader(t *testing.T) {
	f := newMachineFixture(t)
	release, started := make(chan struct{}), make(chan struct{}, 1)
	f.tokens.block, f.tokens.started = release, started

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leader := make(chan domain.Decision)
	go func() { leader <- f.c.Check(leaderCtx, machineRequest("POST", path)) }()
	<-started
	follower := make(chan domain.Decision)
	go func() { follower <- f.c.Check(context.Background(), machineRequest("POST", path)) }()
	waitFor(t, func() bool { return f.verifier.callCount() == 2 })

	cancelLeader()
	wantMachineDenied(t, <-leader, 503, domain.ReasonMachineBackendUnavailable)
	close(release)
	wantMachineAllowed(t, <-follower, f.tokens.last())
	f.wantMints(t, 1)
}

// While the issuer is down a cached token is served past the cache window
// until it expires, and then the client gets a 503.
func TestMachineCacheServesStaleOnOutage(t *testing.T) {
	f := newMachineFixture(t)
	f.submit(t)
	token := f.tokens.last()
	f.tokens.setErr(errIssuerDown)

	f.clock.advance(domain.MachineTokenMaxAge)
	wantMachineAllowed(t, f.submit(t), token)
	f.clock.advance(time.Hour - domain.MachineTokenMaxAge - time.Second)
	wantMachineAllowed(t, f.submit(t), token)
	f.wantMints(t, 3)

	f.clock.advance(time.Second)
	d := f.submit(t)
	wantMachineDenied(t, d, 503, domain.ReasonMachineBackendUnavailable)
	if _, ok := d.ResponseHeaders["retry-after"]; ok {
		t.Fatalf("a 503 with the breaker closed has a Retry-After: %v", d.ResponseHeaders)
	}
}

// A credential the verifier refuses, disabled or rotated, gets the 401 even
// with a token cached for it and the issuer down, and loses that token.
func TestMachineCacheEvictsARefusedCredential(t *testing.T) {
	f := newMachineFixture(t)
	f.submit(t)
	f.tokens.setErr(errIssuerDown)
	f.clock.advance(domain.MachineTokenMaxAge)

	f.verifier.setSecret(machineClient, "rotated")
	wantMachineDenied(t, f.submit(t), 401, domain.ReasonCredentialRefused)

	// Re-enabled with the old secret, it finds nothing cached to fall back on.
	f.verifier.setSecret(machineClient, machineSecret)
	wantMachineDenied(t, f.submit(t), 503, domain.ReasonMachineBackendUnavailable)
}

// An issuer that refuses the client evicts its cached token too.
func TestMachineCacheEvictsOnARefusedMint(t *testing.T) {
	f := newMachineFixture(t)
	f.submit(t)
	f.clock.advance(domain.MachineTokenMaxAge)
	f.tokens.setErr(errIssuerRefuses)
	wantMachineDenied(t, f.submit(t), 401, domain.ReasonTokenRefused)
	f.tokens.setErr(errIssuerDown)
	wantMachineDenied(t, f.submit(t), 503, domain.ReasonMachineBackendUnavailable)
}

// A refused mint drops the client's tokens cached under its other secret
// too, as while a rotation keeps both valid: the issuer refuses the client,
// not the secret.
func TestMachineCacheRefusedMintEvictsTheWholeClient(t *testing.T) {
	const alias = "etl-second-secret"
	f := newMachineFixture(t)
	f.verifier.id = &MachineIdentity{ClientID: machineClient}
	f.verifier.setSecret(alias, "second")
	second := machineRequest("POST", path)
	second.Authorization = basicAuth(alias, "second")

	f.submit(t)
	f.clock.advance(3 * time.Minute)
	f.check(t, second)
	f.clock.advance(2 * time.Minute)
	f.tokens.setErr(errIssuerRefuses)
	wantMachineDenied(t, f.submit(t), 401, domain.ReasonTokenRefused)
	wantMachineDenied(t, f.check(t, second), 401, domain.ReasonTokenRefused)
}

// A fresh mint that fails the policy drops the token cached before it, so
// an issuer outage that follows cannot bring it back.
func TestMachineCachePolicyFailureEvictsTheOlderToken(t *testing.T) {
	f := newMachineFixture(t)
	f.submit(t)
	f.clock.advance(domain.MachineTokenMaxAge)
	f.tokens.setClaims(func(c map[string]any) { c["allodium_roles"] = []string{string(tokenclaims.RoleWorkspaceAdmin)} })
	wantMachineDenied(t, f.submit(t), 401, domain.ReasonMachineRole)
	f.tokens.setErr(errIssuerDown)
	wantMachineDenied(t, f.submit(t), 503, domain.ReasonMachineBackendUnavailable)
}

func TestRevokeMachineClient(t *testing.T) {
	f := newMachineFixture(t)
	other := "bi-client"
	f.verifier.setSecret(other, "bi-secret")
	f.submit(t)
	biReq := machineRequest("POST", path)
	biReq.Authorization = basicAuth(other, "bi-secret")
	f.check(t, biReq)

	f.c.RevokeMachineClient(machineClient)

	f.submit(t)
	f.wantMints(t, 3)
	f.check(t, biReq)
	f.wantMints(t, 3)
}

// A mint in flight when its client is revoked is served to the request that
// started it but not cached: it may predate the revocation.
func TestRevokeMachineClientDuringAMint(t *testing.T) {
	f := newMachineFixture(t)
	release, started := make(chan struct{}), make(chan struct{}, 1)
	f.tokens.block, f.tokens.started = release, started
	done := make(chan domain.Decision)
	go func() { done <- f.c.Check(context.Background(), machineRequest("POST", path)) }()
	<-started
	f.c.RevokeMachineClient(machineClient)
	close(release)
	wantMachineAllowed(t, <-done, f.tokens.last())

	f.tokens.started = nil
	f.submit(t)
	f.wantMints(t, 2)
}

// A refused mint is the issuer answering: however many there are, the
// breaker stays closed, and one resets a run of outages.
func TestMachineBreakerIgnoresRefusals(t *testing.T) {
	f := newMachineFixture(t)
	f.tokens.setErr(errIssuerRefuses)
	for range 3 * mintBreakerThreshold {
		wantMachineDenied(t, f.submit(t), 401, domain.ReasonTokenRefused)
	}
	f.wantMints(t, 3*mintBreakerThreshold)

	for _, err := range []error{errIssuerDown, errIssuerDown, errIssuerDown, errIssuerDown, errIssuerRefuses,
		errIssuerDown, errIssuerDown, errIssuerDown, errIssuerDown} {
		f.tokens.setErr(err)
		f.submit(t)
	}
	f.tokens.setErr(nil)
	wantMachineAllowed(t, f.submit(t), f.tokens.last())
	f.wantMints(t, 3*mintBreakerThreshold+10)
}

// Outages in a row open the breaker: no mint for its cooldown, a 503 with
// the wait as Retry-After, then one trial mint, which closes it.
func TestMachineBreakerOpensOnOutages(t *testing.T) {
	f := newMachineFixture(t)
	f.tokens.setErr(errIssuerDown)
	for range mintBreakerThreshold {
		wantMachineDenied(t, f.submit(t), 503, domain.ReasonMachineBackendUnavailable)
	}
	f.wantMints(t, mintBreakerThreshold)

	d := f.submit(t)
	f.wantMints(t, mintBreakerThreshold)
	wantMachineDenied(t, d, 503, domain.ReasonMachineBackendUnavailable)
	if got := d.ResponseHeaders["retry-after"]; got != "30" {
		t.Fatalf("Retry-After = %q, want 30", got)
	}
	f.clock.advance(mintBreakerCooldown - time.Second)
	if got := f.submit(t).ResponseHeaders["retry-after"]; got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
	f.wantMints(t, mintBreakerThreshold)

	f.clock.advance(time.Second)
	f.tokens.setErr(nil)
	wantMachineAllowed(t, f.submit(t), f.tokens.last())
	f.wantMints(t, mintBreakerThreshold+1)
}

// A failed trial reopens the breaker for another cooldown.
func TestMachineBreakerReopensOnAFailedTrial(t *testing.T) {
	f := newMachineFixture(t)
	f.tokens.setErr(errIssuerDown)
	for range mintBreakerThreshold {
		f.submit(t)
	}
	f.clock.advance(mintBreakerCooldown)
	f.submit(t)
	f.wantMints(t, mintBreakerThreshold+1)
	if got := f.submit(t).ResponseHeaders["retry-after"]; got != "30" {
		t.Fatalf("Retry-After = %q, want 30", got)
	}
	f.wantMints(t, mintBreakerThreshold+1)
}

// While the breaker is open a cached token is still served until it expires.
func TestMachineBreakerOpenServesStale(t *testing.T) {
	f := newMachineFixture(t)
	f.submit(t)
	token := f.tokens.last()
	f.clock.advance(domain.MachineTokenMaxAge)
	f.tokens.setErr(errIssuerDown)
	for range mintBreakerThreshold + 3 {
		wantMachineAllowed(t, f.submit(t), token)
	}
	f.wantMints(t, 1+mintBreakerThreshold)
}

func TestMintBreaker(t *testing.T) {
	var b mintBreaker
	for range mintBreakerThreshold - 1 {
		b.failure(now)
	}
	if _, ok := b.allow(now); !ok {
		t.Fatal("the breaker opened below its threshold")
	}
	b.failure(now)
	if wait, ok := b.allow(now.Add(time.Second)); ok || wait != mintBreakerCooldown-time.Second {
		t.Fatalf("allow = %v, %v, want refused for the rest of the cooldown", wait, ok)
	}
	half := now.Add(mintBreakerCooldown)
	if _, ok := b.allow(half); !ok {
		t.Fatal("no trial after the cooldown")
	}
	if wait, ok := b.allow(half); ok || wait != mintBreakerTrialWait {
		t.Fatalf("a second mint went through beside the trial: %v, %v", wait, ok)
	}
	b.success()
	if _, ok := b.allow(half); !ok {
		t.Fatal("a successful trial did not close the breaker")
	}
}

// Inserting sweeps out every expired token, so the cache holds live ones only.
func TestMachineCacheSweepsExpiredEntries(t *testing.T) {
	mc := newMachineCache()
	entry := func(exp time.Time) machineEntry {
		return machineEntry{token: domain.AccessToken{Expiry: exp}, mintedAt: now, clientID: "c"}
	}
	mc.put("old", entry(now.Add(time.Minute)), 0, now)
	mc.put("dead on arrival", entry(now.Add(2*time.Minute)), 0, now.Add(3*time.Minute))
	mc.put("new", entry(now.Add(time.Hour)), 0, now.Add(time.Minute))
	if _, ok := mc.get("old"); ok {
		t.Fatal("an expired entry survived an insert")
	}
	if _, ok := mc.get("dead on arrival"); ok {
		t.Fatal("an expired token was cached")
	}
	if _, ok := mc.get("new"); !ok || len(mc.entries) != 1 {
		t.Fatalf("entries = %v", mc.entries)
	}
}

// waitFor polls cond until it holds, failing the test after a few seconds.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(time.Millisecond)
	}
}
