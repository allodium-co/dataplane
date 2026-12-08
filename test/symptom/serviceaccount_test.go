package symptom

import (
	"context"
	"slices"
	"testing"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/clusterspec"
)

// The service account a workspace admin creates for a dbt project, the
// warehouse it queries, and where its requests come from as the edge proxy
// reports it.
const (
	saClientID      = "svc-dbt"
	saWarehouseHost = "wh-orders." + saWarehouseDomain
	saClientIP      = "198.51.100.23"
	// saRevocationBound is how soon every gateway replica must refuse a
	// credential the control plane revoked: "at once", far inside the
	// five minutes a minted token stays cached.
	saRevocationBound = 10 * time.Second
)

// Symptom: a workspace admin creates a service account in the control
// plane, which sends it to the agent in desired state, and a dbt job then
// queries a warehouse with Basic base64(<client id>:<secret>). Nothing could
// serve it: the ClusterSpec CRD dropped the accounts, the gateway had no
// verifier for them and no way to get a token, and the agent reported no
// gateway keys for the control plane to register at the realm. Through the
// agent's real connector and reconciler against a real API server, and two
// real gateway verifiers (run.Run) watching the ClusterSpec with their own
// ServiceAccount token, with a realm that accepts the gateway's client
// assertion only with keys the control plane received from the agent:
//
//   - the agent reports the gateway's public keys up in observed state;
//   - both replicas accept the secret on a warehouse host and forward the
//     request with a token the realm minted for the account;
//   - the agent reports the account's last use, with the client's IP;
//   - when the control plane disables the account, rotates its secret or
//     deletes it, both replicas refuse the old secret within seconds,
//     although a token minted for it is cached, and mint nothing for it;
//   - a browser's DPoP request to the same warehouse is still forwarded,
//     and the secret is refused on a host that is no warehouse.
func TestServiceAccountQueriesWarehouseUntilRevoked(t *testing.T) {
	d := startServiceAccountDataPlane(t)
	ctx := timeout(t, 3*time.Minute)

	// Two gateway replicas, running before the account exists, as they
	// are in a data plane; the agent reads a's machine status.
	a, b := d.startReplica(t, "a"), d.startReplica(t, "b")
	d.agentServes(ctx, t, a)

	account, secret := newServiceAccount(t)
	phase(t, "the agent reports the gateway's keys and the control plane registers them", func(t *testing.T) {
		d.realm.createClient(saClientID)
		d.push(ctx, t, &clusterspec.ClusterSpec{ServiceAccounts: []clusterspec.ServiceAccountSpec{account}})
		wantKeys := d.key.JWKS()
		d.cpSees(ctx, t, "the gateway's keys", func(o *clusterspec.ClusterStatus) bool {
			ok, _, _ := sameJSON(t, &wantKeys, o.GatewayKeys)
			return o.GatewayKeys != nil && ok
		})
	})

	phase(t, "both replicas take the secret on a warehouse host", func(t *testing.T) {
		for _, r := range []*saReplica{a, b} {
			code, headers := r.basic(t, saWarehouseHost, secret)
			if code != typev3.StatusCode_OK {
				t.Fatalf("replica %s: dbt sees %d, want its statement forwarded", r.name, code)
			}
			if want := "Bearer " + d.realm.lastToken(); headers["authorization"] != want {
				t.Fatalf("replica %s: Trino gets authorization %q, want the realm's token for %s", r.name, headers["authorization"], saClientID)
			}
			if code, _ := r.basic(t, saWarehouseHost, secret); code != typev3.StatusCode_OK {
				t.Fatalf("replica %s: dbt's next statement sees %d, want it forwarded", r.name, code)
			}
		}
		// Each replica minted once and served its second request from its
		// cache, so revocation below has a cached token to beat.
		if got := d.realm.mints(); got != 2 {
			t.Fatalf("the realm minted %d tokens for %s, want one per replica", got, saClientID)
		}
		if code, _ := a.basic(t, catalogHostName, secret); code != typev3.StatusCode_Unauthorized {
			t.Fatalf("the secret on the catalog host = %d, want 401", code)
		}
	})

	phase(t, "the agent reports the account's last use", func(t *testing.T) {
		d.agent.Trigger()
		d.cpSees(ctx, t, "svc-dbt last used from "+saClientIP, func(o *clusterspec.ClusterStatus) bool {
			for _, u := range o.ServiceAccounts {
				if u.ClientID == saClientID && u.LastUsedIP == saClientIP && !u.LastUsedAt.IsZero() {
					return true
				}
			}
			return false
		})
	})

	phase(t, "a rotation's start evicts the tokens every replica cached", func(t *testing.T) {
		// A second slot starts a rotation: the old secret stays valid, so no
		// request is refused, and only the eviction a desired-state change
		// causes can make a replica mint again instead of serving its cache.
		minted := d.realm.mints()
		_, nextSecret := newServiceAccount(t)
		next, err := clusterspec.HashServiceAccountSecret(nextSecret)
		if err != nil {
			t.Fatalf("hash the next secret: %v", err)
		}
		next.NeverExpires = true
		rotating := account
		rotating.Secrets = append(slices.Clone(account.Secrets), next)
		d.push(ctx, t, &clusterspec.ClusterSpec{ServiceAccounts: []clusterspec.ServiceAccountSpec{rotating}})
		for deadline := time.Now().Add(saRevocationBound); d.realm.mints() < minted+2; {
			if time.Now().After(deadline) {
				t.Fatalf("the realm minted %d tokens after the rotation started, want one per replica: a replica still serves the token it cached", d.realm.mints()-minted)
			}
			for _, r := range []*saReplica{a, b} {
				if code, _ := r.basic(t, saWarehouseHost, secret); code != typev3.StatusCode_OK {
					t.Fatalf("replica %s: the old secret during the rotation = %d, want it forwarded", r.name, code)
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		if got := d.realm.mints(); got != minted+2 {
			t.Fatalf("the realm minted %d tokens after the rotation started, want exactly one per replica", got-minted)
		}
	})

	phase(t, "a disabled account is refused by every replica at once", func(t *testing.T) {
		minted := d.realm.mints()
		disabled := account
		disabled.Enabled = false
		sent := d.push(ctx, t, &clusterspec.ClusterSpec{ServiceAccounts: []clusterspec.ServiceAccountSpec{disabled}})
		d.refusedEverywhere(t, sent, "the disabled account's secret", secret, a, b)
		if got := d.realm.mints(); got != minted {
			t.Fatalf("the realm minted %d more tokens for the disabled account", got-minted)
		}
	})

	rotated, newSecret := newServiceAccount(t)
	phase(t, "a rotated secret replaces the old one on every replica", func(t *testing.T) {
		sent := d.push(ctx, t, &clusterspec.ClusterSpec{ServiceAccounts: []clusterspec.ServiceAccountSpec{rotated}})
		d.acceptedEverywhere(t, sent, "the new secret", newSecret, a, b)
		for _, r := range []*saReplica{a, b} {
			if code, _ := r.basic(t, saWarehouseHost, secret); code != typev3.StatusCode_Unauthorized {
				t.Fatalf("replica %s: the old secret after the rotation = %d, want 401", r.name, code)
			}
		}
	})

	phase(t, "a deleted account is refused by every replica at once", func(t *testing.T) {
		minted := d.realm.mints()
		deleted := &clusterspec.ClusterSpec{}
		sent := d.send(t, deleted)
		d.refusedEverywhere(t, sent, "the deleted account's secret", newSecret, a, b)
		d.specHolds(ctx, t, deleted)
		if got := d.realm.mints(); got != minted {
			t.Fatalf("the realm minted %d more tokens for the deleted account", got-minted)
		}
	})

	phase(t, "a browser's DPoP request on the warehouse is unaffected", func(t *testing.T) {
		user := d.realm.signIn(t)
		for _, r := range []*saReplica{a, b} {
			if code := r.dpop(t, user); code != typev3.StatusCode_OK {
				t.Fatalf("replica %s: the browser sees %d, want its statement forwarded", r.name, code)
			}
		}
	})
}

// phase runs one step of the symptom, and ends the test if it failed: every
// step builds on the state the one before left.
func phase(t *testing.T, name string, f func(t *testing.T)) {
	t.Helper()
	if !t.Run(name, f) {
		t.FailNow()
	}
}

// newServiceAccount is an enabled account as the control plane sends it for
// saClientID: one secret slot that never expires, and the secret it takes.
func newServiceAccount(t *testing.T) (clusterspec.ServiceAccountSpec, string) {
	t.Helper()
	secret, err := clusterspec.NewServiceAccountSecret()
	if err != nil {
		t.Fatal(err)
	}
	slot, err := clusterspec.HashServiceAccountSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	slot.NeverExpires = true
	return clusterspec.ServiceAccountSpec{
		ClientID: saClientID, DisplayName: "dbt nightly", Enabled: true,
		Secrets: []clusterspec.ServiceAccountSecret{slot},
	}, secret
}

// push is the control plane sending desired state, and the agent writing
// it into the ClusterSpec: the CR's spec must hold it as sent, which it
// does only if the CRD keeps every field of it. It returns when it was
// sent.
func (d *saDataPlane) push(ctx context.Context, t *testing.T, desired *clusterspec.ClusterSpec) time.Time {
	t.Helper()
	sent := d.send(t, desired)
	d.specHolds(ctx, t, desired)
	return sent
}

// send is the control plane sending desired state; it returns when.
func (d *saDataPlane) send(t *testing.T, desired *clusterspec.ClusterSpec) time.Time {
	t.Helper()
	sent := time.Now()
	if err := d.stream.SendDesired(desired); err != nil {
		t.Fatalf("SendDesired: %v", err)
	}
	return sent
}

// specHolds waits for the CR's spec to hold desired exactly.
func (d *saDataPlane) specHolds(ctx context.Context, t *testing.T, desired *clusterspec.ClusterSpec) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	waitForSpec(ctx, t, d.store, desired)
}

// cpSees waits until the control plane has received observed state that
// match accepts. The agent writes it into the CR's status on a reconcile
// pass and streams the status up every 15 s and on every connect; the test
// waits for the status, then has the control plane reconnect, so it hears
// it at once rather than on the next tick.
func (d *saDataPlane) cpSees(ctx context.Context, t *testing.T, what string, match func(*clusterspec.ClusterStatus) bool) {
	t.Helper()
	written, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if st, err := d.store.ObservedStatus(written); err == nil && st != nil && match(st) {
			break
		}
		select {
		case <-written.Done():
			t.Fatalf("the agent never wrote %s into the ClusterSpec's status: %v", what, written.Err())
		case <-tick.C:
		}
	}
	d.reconnect(ctx, t)
	soon, cancelSoon := context.WithTimeout(ctx, 20*time.Second)
	defer cancelSoon()
	if _, err := d.cp.WaitFor(soon, func(m *agentpb.AgentMessage) bool {
		return m.Observed != nil && match(m.Observed)
	}); err != nil {
		t.Fatalf("the control plane never received %s in observed state: %v", what, err)
	}
}

// refusedEverywhere waits until every replica refuses secret with 401, and
// fails unless all did within saRevocationBound of the control plane
// sending the change at sent.
func (d *saDataPlane) refusedEverywhere(t *testing.T, sent time.Time, what, secret string, replicas ...*saReplica) {
	t.Helper()
	everywhere(t, sent, what+" refused", secret, typev3.StatusCode_Unauthorized, replicas)
}

// acceptedEverywhere is refusedEverywhere for a secret every replica must
// come to forward.
func (d *saDataPlane) acceptedEverywhere(t *testing.T, sent time.Time, what, secret string, replicas ...*saReplica) {
	t.Helper()
	everywhere(t, sent, what+" accepted", secret, typev3.StatusCode_OK, replicas)
}

func everywhere(t *testing.T, start time.Time, what, secret string, want typev3.StatusCode, replicas []*saReplica) {
	t.Helper()
	for _, r := range replicas {
		var last typev3.StatusCode
		for {
			if last, _ = r.basic(t, saWarehouseHost, secret); last == want {
				break
			}
			if time.Since(start) > saRevocationBound {
				t.Fatalf("replica %s: %s: still %d after %s, want %d", r.name, what, last, saRevocationBound, want)
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Logf("replica %s: %s %s after the control plane sent the change", r.name, what, time.Since(start).Round(time.Millisecond))
	}
}
