package machine_test

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/machine"
)

// The checker takes Accounts as its credential verifier.
var _ app.CredentialVerifier = (*machine.Accounts)(nil)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// clock is a settable clock that goroutines may share.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// revocations records the client IDs Accounts revokes. onRevoke, when set,
// runs inside each revocation.
type revocations struct {
	mu       sync.Mutex
	ids      []string
	onRevoke func(clientID string)
}

func (r *revocations) revoke(clientID string) {
	r.mu.Lock()
	r.ids = append(r.ids, clientID)
	on := r.onRevoke
	r.mu.Unlock()
	if on != nil {
		on(clientID)
	}
}

func (r *revocations) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := r.ids
	r.ids = nil
	return ids
}

func newSecret(t *testing.T) string {
	t.Helper()
	s, err := clusterspec.NewServiceAccountSecret()
	if err != nil {
		t.Fatalf("NewServiceAccountSecret: %v", err)
	}
	return s
}

// slot is a secret slot for secret that expires at expires, or never when
// expires is zero.
func slot(t *testing.T, secret string, expires time.Time) clusterspec.ServiceAccountSecret {
	t.Helper()
	s, err := clusterspec.HashServiceAccountSecret(secret)
	if err != nil {
		t.Fatalf("HashServiceAccountSecret: %v", err)
	}
	if expires.IsZero() {
		s.NeverExpires = true
	} else {
		s.ExpiresAt = expires
	}
	return s
}

func account(id string, slots ...clusterspec.ServiceAccountSecret) clusterspec.ServiceAccountSpec {
	return clusterspec.ServiceAccountSpec{ClientID: id, DisplayName: "ETL " + id, Enabled: true, Secrets: slots}
}

func index(t *testing.T, accounts ...clusterspec.ServiceAccountSpec) map[string]clusterspec.ServiceAccountSpec {
	t.Helper()
	idx, err := clusterspec.IndexServiceAccounts(accounts)
	if err != nil {
		t.Fatalf("IndexServiceAccounts: %v", err)
	}
	return idx
}

func creds(id, secret, ip string) domain.ClientCredentials {
	c := domain.NewClientCredentials(id, secret)
	c.ClientIP = ip
	return c
}

func newAccounts(clk *clock, rev *revocations) *machine.Accounts {
	return machine.NewAccounts(rev.revoke, clk.now)
}

func verify(a *machine.Accounts, id, secret string) error {
	_, err := a.Verify(context.Background(), creds(id, secret, "203.0.113.7"))
	return err
}

// wantAccepted asserts a accepts secret for svc-etl.
func wantAccepted(t *testing.T, a *machine.Accounts, secret string) {
	t.Helper()
	got, err := a.Verify(context.Background(), creds("svc-etl", secret, "203.0.113.7"))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got != (app.MachineIdentity{ClientID: "svc-etl"}) {
		t.Fatalf("Verify = %+v, want svc-etl's identity", got)
	}
}

func wantRefused(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, app.ErrCredentialRefused) {
		t.Fatalf("err = %v, want a refusal", err)
	}
}

// wantUndecided asserts err is an error the checker answers as an outage.
func wantUndecided(t *testing.T, err error) {
	t.Helper()
	if err == nil || errors.Is(err, app.ErrCredentialRefused) {
		t.Fatalf("err = %v, want an error that is not a refusal", err)
	}
}

func TestVerifyAccepts(t *testing.T) {
	cur, next := newSecret(t), newSecret(t)
	cases := []struct {
		name   string
		secret string
		spec   clusterspec.ServiceAccountSpec
	}{
		{"slot 0", cur, account("svc-etl", slot(t, cur, t0.Add(time.Hour)), slot(t, next, t0.Add(2*time.Hour)))},
		{"slot 1", next, account("svc-etl", slot(t, cur, t0.Add(time.Hour)), slot(t, next, t0.Add(2*time.Hour)))},
		{"slot 1 while slot 0 has expired", next, account("svc-etl", slot(t, cur, t0), slot(t, next, t0.Add(time.Hour)))},
		{"slot that never expires", cur, account("svc-etl", slot(t, cur, time.Time{}))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newAccounts(&clock{t: t0}, &revocations{})
			a.Apply(index(t, tc.spec))
			wantAccepted(t, a, tc.secret)
		})
	}
}

func TestVerifyRefuses(t *testing.T) {
	secret, other := newSecret(t), newSecret(t)
	disabled := account("svc-etl", slot(t, secret, time.Time{}))
	disabled.Enabled = false
	cases := []struct {
		name string
		spec clusterspec.ServiceAccountSpec
		id   string
	}{
		{"expired slot", account("svc-etl", slot(t, secret, t0.Add(-time.Second))), "svc-etl"},
		{"slot expiring this instant", account("svc-etl", slot(t, secret, t0)), "svc-etl"},
		{"disabled account", disabled, "svc-etl"},
		{"wrong secret", account("svc-etl", slot(t, other, time.Time{})), "svc-etl"},
		{"no slots", account("svc-etl"), "svc-etl"},
		{"unknown client", account("svc-etl", slot(t, secret, time.Time{})), "svc-other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newAccounts(&clock{t: t0}, &revocations{})
			a.Apply(index(t, tc.spec))
			wantRefused(t, verify(a, tc.id, secret))
		})
	}
}

// An unknown client and a wrong secret are refused alike, so the log does
// not tell a probe for client IDs from a guessed secret.
func TestVerifyUnknownAndWrongSecretLookAlike(t *testing.T) {
	secret := newSecret(t)
	a := newAccounts(&clock{t: t0}, &revocations{})
	a.Apply(index(t, account("svc-etl", slot(t, secret, time.Time{}))))
	unknown, wrong := verify(a, "svc-other", secret), verify(a, "svc-etl", newSecret(t))
	wantRefused(t, unknown)
	if unknown.Error() != wrong.Error() {
		t.Fatalf("unknown client %q and wrong secret %q differ", unknown, wrong)
	}
}

// malformed returns corruptions of a well-formed secret, each of which
// ValidServiceAccountSecret refuses.
func malformed(t *testing.T) map[string]string {
	t.Helper()
	s := newSecret(t)
	flip := func(c byte) string {
		if c == 'A' {
			return "B"
		}
		return "A"
	}
	out := map[string]string{
		"wrong prefix":      "alm_xyz_" + s[len(clusterspec.ServiceAccountSecretPrefix):],
		"bad checksum":      s[:len(s)-1] + flip(s[len(s)-1]),
		"body changed":      s[:10] + flip(s[10]) + s[11:],
		"one char short":    s[:len(s)-1],
		"one char long":     s + "A",
		"not base62":        s[:10] + "_" + s[11:],
		"empty":             "",
		"some other secret": "s3cret-Value-9",
	}
	for name, m := range out {
		if clusterspec.ValidServiceAccountSecret(m) {
			t.Fatalf("fixture %q is well-formed", name)
		}
	}
	return out
}

// handSlot is a never-expiring slot whose hash matches secret, computed
// here because HashServiceAccountSecret will not hash a malformed secret.
func handSlot(t *testing.T, secret string) clusterspec.ServiceAccountSecret {
	t.Helper()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(secret))
	return clusterspec.ServiceAccountSecret{Alg: clusterspec.SecretHashHMACSHA256, Salt: salt, Hash: m.Sum(nil), NeverExpires: true}
}

// A malformed secret is refused before any lookup or hash: refused even by
// accounts that cannot decide anything else, and even when an account's
// slot holds its hash.
func TestVerifyRefusesMalformedSecretFirst(t *testing.T) {
	for name, bad := range malformed(t) {
		t.Run(name, func(t *testing.T) {
			clk := &clock{t: t0}
			unsynced := newAccounts(clk, &revocations{})
			wantRefused(t, verify(unsynced, "svc-etl", bad))

			a := newAccounts(clk, &revocations{})
			a.Apply(index(t, account("svc-etl", handSlot(t, bad))))
			wantRefused(t, verify(a, "svc-etl", bad))

			clk.advance(machine.MaxStaleness + time.Second)
			wantRefused(t, verify(a, "svc-etl", bad))
		})
	}
}

// Until desired state has been read the accounts decide nothing: an empty
// index would refuse every client as unknown.
func TestVerifyUndecidedUntilSynced(t *testing.T) {
	secret := newSecret(t)
	a := newAccounts(&clock{t: t0}, &revocations{})
	wantUndecided(t, verify(a, "svc-etl", secret))

	a.Apply(nil)
	wantRefused(t, verify(a, "svc-etl", secret))
}

// Accounts the API server has not confirmed for MaxStaleness decide
// nothing, since one may have been disabled since; a confirmation without a
// change, or a new state, lets them decide again.
func TestVerifyUndecidedWhenStale(t *testing.T) {
	secret := newSecret(t)
	clk := &clock{t: t0}
	a := newAccounts(clk, &revocations{})
	idx := index(t, account("svc-etl", slot(t, secret, time.Time{})))
	a.Apply(idx)

	clk.advance(machine.MaxStaleness)
	wantAccepted(t, a, secret)
	clk.advance(time.Nanosecond)
	wantUndecided(t, verify(a, "svc-etl", secret))
	wantUndecided(t, verify(a, "svc-unknown", secret))

	a.Confirm()
	wantAccepted(t, a, secret)

	clk.advance(machine.MaxStaleness + time.Second)
	wantUndecided(t, verify(a, "svc-etl", secret))
	a.Apply(idx)
	wantAccepted(t, a, secret)
}

// A state change revokes the tokens of exactly the clients whose account
// it removes or changes in any way, and only once the new state decides:
// a request verified during the revocation already sees it.
func TestApplyRevokesChangedClients(t *testing.T) {
	s := map[string]string{}
	for _, id := range []string{"svc-keep", "svc-disable", "svc-remove", "svc-rotate", "svc-expiry", "svc-new"} {
		s[id] = newSecret(t)
	}
	keep := account("svc-keep", slot(t, s["svc-keep"], time.Time{}))
	disable := account("svc-disable", slot(t, s["svc-disable"], time.Time{}))
	remove := account("svc-remove", slot(t, s["svc-remove"], time.Time{}))
	rotate := account("svc-rotate", slot(t, s["svc-rotate"], time.Time{}))
	expiry := account("svc-expiry", slot(t, s["svc-expiry"], t0.Add(time.Hour)))

	rev := &revocations{}
	a := newAccounts(&clock{t: t0}, rev)
	a.Apply(index(t, keep, disable, remove, rotate, expiry))
	if got := rev.take(); len(got) != 0 {
		t.Fatalf("the first state revoked %v", got)
	}

	disabled := disable
	disabled.Enabled = false
	// A rotation: the current slot gets a grace period, a new secret the
	// other slot.
	graced := rotate.Secrets[0]
	graced.NeverExpires, graced.ExpiresAt = false, t0.Add(time.Hour)
	rotated := account("svc-rotate", graced, slot(t, newSecret(t), time.Time{}))
	// A new slice, so the change does not reach the state applied first.
	extended := expiry
	extended.Secrets = []clusterspec.ServiceAccountSecret{expiry.Secrets[0]}
	extended.Secrets[0].ExpiresAt = t0.Add(2 * time.Hour)

	seen := map[string]error{}
	rev.onRevoke = func(id string) { seen[id] = verify(a, id, s[id]) }
	second := index(t, keep, disabled, rotated, extended, account("svc-new", slot(t, s["svc-new"], time.Time{})))
	a.Apply(second)

	want := []string{"svc-disable", "svc-expiry", "svc-remove", "svc-rotate"}
	if got := rev.take(); !reflect.DeepEqual(got, want) {
		t.Fatalf("revoked %v, want %v", got, want)
	}
	wantRefused(t, seen["svc-disable"])
	wantRefused(t, seen["svc-remove"])
	if seen["svc-rotate"] != nil || seen["svc-expiry"] != nil {
		t.Fatalf("a changed account still holding the secret was refused: %v", seen)
	}

	rev.onRevoke = nil
	a.Apply(second)
	if got := rev.take(); len(got) != 0 {
		t.Fatalf("an unchanged state revoked %v", got)
	}
}

func TestLastUsed(t *testing.T) {
	ids := []string{"svc-a", "svc-b", "svc-c", "svc-d", "svc-e", "svc-idle"}
	s := map[string]string{}
	var accounts []clusterspec.ServiceAccountSpec
	for _, id := range ids {
		s[id] = newSecret(t)
		accounts = append(accounts, account(id, slot(t, s[id], time.Time{})))
	}
	clk := &clock{t: t0}
	a := newAccounts(clk, &revocations{})
	a.Apply(index(t, accounts...))

	use := func(id, ip string) time.Time {
		t.Helper()
		clk.advance(time.Second)
		if _, err := a.Verify(context.Background(), creds(id, s[id], ip)); err != nil {
			t.Fatalf("Verify(%s): %v", id, err)
		}
		return clk.now()
	}
	tE := use("svc-e", "203.0.113.7:443")
	tB := use("svc-b", "2001:db8::1")
	tD := use("svc-d", "fe80::1%eth0")
	tA := use("svc-a", "203.0.113.7")
	tC := use("svc-c", "not an address")
	// A refused request is no use of the account.
	if err := verify(a, "svc-idle", newSecret(t)); err == nil {
		t.Fatal("a wrong secret was accepted")
	}

	want := []clusterspec.ServiceAccountStatus{
		{ClientID: "svc-a", LastUsedAt: tA, LastUsedIP: "203.0.113.7"},
		{ClientID: "svc-b", LastUsedAt: tB, LastUsedIP: "2001:db8::1"},
		{ClientID: "svc-c", LastUsedAt: tC},
		{ClientID: "svc-d", LastUsedAt: tD},
		{ClientID: "svc-e", LastUsedAt: tE},
	}
	got := a.LastUsed()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LastUsed() = %+v, want %+v", got, want)
	}
	for _, st := range got {
		if err := st.Validate(); err != nil {
			t.Errorf("LastUsed reports a status the control plane refuses: %v", err)
		}
	}

	tA2 := use("svc-a", "198.51.100.1")
	without := []clusterspec.ServiceAccountSpec{accounts[0], accounts[2], accounts[3], accounts[4], accounts[5]}
	a.Apply(index(t, without...))
	want = []clusterspec.ServiceAccountStatus{
		{ClientID: "svc-a", LastUsedAt: tA2, LastUsedIP: "198.51.100.1"},
		want[2], want[3], want[4],
	}
	if got := a.LastUsed(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after removing svc-b, LastUsed() = %+v, want %+v", got, want)
	}

	// An account that comes back starts with no last use.
	a.Apply(index(t, accounts...))
	if got := a.LastUsed(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after restoring svc-b, LastUsed() = %+v, want %+v", got, want)
	}
}

func TestLastUsedEmpty(t *testing.T) {
	a := newAccounts(&clock{t: t0}, &revocations{})
	if got := a.LastUsed(); len(got) != 0 {
		t.Fatalf("LastUsed() = %v before any use", got)
	}
}

// Errors are logged, so none of them carries the secret, whatever the
// outcome.
func TestErrorsNeverCarryTheSecret(t *testing.T) {
	secret := newSecret(t)
	clk := &clock{t: t0}
	disabled := account("svc-off", slot(t, secret, time.Time{}))
	disabled.Enabled = false
	unsynced := newAccounts(clk, &revocations{})
	a := newAccounts(clk, &revocations{})
	a.Apply(index(t, account("svc-etl", slot(t, newSecret(t), time.Time{})), disabled))

	var errs []error
	for _, attempt := range []string{secret, secret[:len(secret)-1] + "!", "alm_svc_" + strings.Repeat("x", 49)} {
		errs = append(errs, verify(unsynced, "svc-etl", attempt), verify(a, "svc-etl", attempt),
			verify(a, "svc-off", attempt), verify(a, "svc-nobody", attempt))
	}
	clk.advance(machine.MaxStaleness + time.Second)
	errs = append(errs, verify(a, "svc-etl", secret))
	for _, err := range errs {
		if err == nil {
			t.Fatal("a credential was accepted")
		}
		out := fmt.Sprintf("%v %+v %#v", err, err, err)
		if strings.Contains(out, secret[len(clusterspec.ServiceAccountSecretPrefix):len(secret)-6]) || strings.Contains(out, "xxxxxxxx") {
			t.Fatalf("an error carries the secret: %s", out)
		}
	}
}

// Without a clock or a revoke function, the accounts run on the wall clock
// and revoke nothing.
func TestNewAccountsDefaults(t *testing.T) {
	secret := newSecret(t)
	a := machine.NewAccounts(nil, nil)
	a.Apply(index(t, account("svc-etl", slot(t, secret, time.Now().Add(time.Hour)))))
	wantAccepted(t, a, secret)
	a.Apply(nil)
	wantRefused(t, verify(a, "svc-etl", secret))
}

// Verify, Apply, Confirm and LastUsed may run at once; run with -race.
func TestConcurrentUse(t *testing.T) {
	secret := newSecret(t)
	on := index(t, account("svc-etl", slot(t, secret, time.Time{})))
	off := index(t, account("svc-other", slot(t, secret, time.Time{})))
	clk := &clock{t: t0}
	a := newAccounts(clk, &revocations{})
	a.Apply(on)

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				_, err := a.Verify(context.Background(), creds("svc-etl", secret, "203.0.113.7"))
				if err != nil && !errors.Is(err, app.ErrCredentialRefused) {
					t.Errorf("Verify: %v", err)
					return
				}
				_ = a.LastUsed()
			}
		})
	}
	wg.Go(func() {
		for i := range 200 {
			if i%2 == 0 {
				a.Apply(off)
			} else {
				a.Apply(on)
			}
			a.Confirm()
		}
	})
	wg.Wait()
}
