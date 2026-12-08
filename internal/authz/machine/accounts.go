package machine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/allodium-co/contract/clusterspec"

	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
)

// MaxStaleness is how long after the API server last confirmed the service
// accounts the gateway keeps deciding on them. Past it the gateway cannot
// know whether an account it would accept has since been disabled or
// removed, so it answers that it cannot decide rather than accept.
const MaxStaleness = 2 * time.Minute

// The errors Verify answers with. None carries the client ID or the secret:
// the checker logs them. An unknown client and a wrong secret share one, so
// not even the log tells a probe for client IDs from a guessed secret.
var (
	errMalformed = fmt.Errorf("service account secret is not well-formed: %w", app.ErrCredentialRefused)
	errRefused   = fmt.Errorf("service account unknown, or secret wrong, expired or disabled: %w", app.ErrCredentialRefused)
	errNotSynced = errors.New("service accounts have not been read from desired state yet")
	errStale     = fmt.Errorf("service accounts were last confirmed more than %s ago", MaxStaleness)
)

// Accounts checks machine clients' secrets against the service accounts of
// desired state, and records when and from where each was last used. It
// implements app.CredentialVerifier. Safe for concurrent use.
type Accounts struct {
	revoke func(clientID string)
	now    func() time.Time

	mu    sync.Mutex
	index map[string]clusterspec.ServiceAccountSpec
	// synced is set once Apply has been called: until then nothing is
	// known, and an empty index would refuse every client as unknown.
	synced bool
	// confirmedAt is when the API server last confirmed index.
	confirmedAt time.Time
	lastUse     map[string]lastUse
}

// lastUse is when an account's secret was last accepted, and the client
// address of that request when it is a bare IP address.
type lastUse struct {
	at time.Time
	ip string
}

// NewAccounts returns Accounts that know no account yet, and so decide
// nothing until the first Apply. revoke is called with every client ID whose
// account a later Apply removes or changes, so tokens minted for it are
// dropped; it is the checker's RevokeMachineClient, nil for none. now is the
// clock, nil for time.Now.
func NewAccounts(revoke func(clientID string), now func() time.Time) *Accounts {
	if revoke == nil {
		revoke = func(string) {}
	}
	if now == nil {
		now = time.Now
	}
	return &Accounts{revoke: revoke, now: now, lastUse: map[string]lastUse{}}
}

// Apply replaces the known accounts with index, the result of
// clusterspec.IndexServiceAccounts, and marks them confirmed now. Every
// client whose account is removed or differs in any way is revoked. The
// revocations run after the new accounts are in place, so a request that
// races one is verified against the new state, never re-cached under the
// old.
func (a *Accounts) Apply(index map[string]clusterspec.ServiceAccountSpec) {
	index = maps.Clone(index)
	if index == nil {
		index = map[string]clusterspec.ServiceAccountSpec{}
	}
	a.mu.Lock()
	changed := changedClients(a.index, index)
	a.index = index
	a.synced = true
	a.confirmedAt = a.now()
	for id := range a.lastUse {
		if _, ok := index[id]; !ok {
			delete(a.lastUse, id)
		}
	}
	a.mu.Unlock()
	for _, id := range changed {
		a.revoke(id)
	}
}

// changedClients returns, sorted, the client IDs of old that next removes or
// changes. Any difference counts: whatever it is, a disable, a rotation or
// a new expiry, a token minted under the old spec must not outlive it.
func changedClients(old, next map[string]clusterspec.ServiceAccountSpec) []string {
	var changed []string
	for id, spec := range old {
		if n, ok := next[id]; !ok || !reflect.DeepEqual(spec, n) {
			changed = append(changed, id)
		}
	}
	slices.Sort(changed)
	return changed
}

// Confirm marks the known accounts as confirmed now: the API server has
// confirmed desired state without a change.
func (a *Accounts) Confirm() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.confirmedAt = a.now()
}

// Verify implements app.CredentialVerifier. The secret's format and
// checksum are checked before anything else, so a junk secret costs no
// lookup and no hash. Accounts that were never read, or not confirmed
// within MaxStaleness, decide nothing: the error does not wrap
// app.ErrCredentialRefused, so the checker answers that it cannot decide.
func (a *Accounts) Verify(_ context.Context, c domain.ClientCredentials) (app.MachineIdentity, error) {
	secret := c.Secret()
	if !clusterspec.ValidServiceAccountSecret(secret) {
		return app.MachineIdentity{}, errMalformed
	}
	now := a.now()
	spec, err := a.lookup(c.ClientID, now)
	if err != nil {
		return app.MachineIdentity{}, err
	}
	if !spec.Accepts(secret, now) {
		return app.MachineIdentity{}, errRefused
	}
	a.recordUse(spec.ClientID, c.ClientIP, now)
	return app.MachineIdentity{ClientID: spec.ClientID}, nil
}

// lookup returns the account of clientID, if the accounts are fresh enough
// at now to decide on.
func (a *Accounts) lookup(clientID string, now time.Time) (clusterspec.ServiceAccountSpec, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case !a.synced:
		return clusterspec.ServiceAccountSpec{}, errNotSynced
	case now.Sub(a.confirmedAt) > MaxStaleness:
		return clusterspec.ServiceAccountSpec{}, errStale
	}
	spec, ok := a.index[clientID]
	if !ok {
		return clusterspec.ServiceAccountSpec{}, errRefused
	}
	return spec, nil
}

// recordUse records that clientID's secret was accepted at now from ip. The
// address is kept only when it is a bare IP address, the form the control
// plane stores; anything else in the header is not worth reporting. An
// account removed since it was looked up is not recorded, so last use is
// only ever held for known accounts.
func (a *Accounts) recordUse(clientID, ip string, now time.Time) {
	if addr, err := netip.ParseAddr(ip); err != nil || addr.Zone() != "" {
		ip = ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.index[clientID]; ok {
		a.lastUse[clientID] = lastUse{at: now, ip: ip}
	}
}

// LastUsed returns when and from where each known account was last used,
// sorted by client ID. An account not used since the gateway started is
// left out.
func (a *Accounts) LastUsed() []clusterspec.ServiceAccountStatus {
	a.mu.Lock()
	out := make([]clusterspec.ServiceAccountStatus, 0, len(a.lastUse))
	for id, u := range a.lastUse {
		if _, ok := a.index[id]; ok {
			out = append(out, clusterspec.ServiceAccountStatus{ClientID: id, LastUsedAt: u.at, LastUsedIP: u.ip})
		}
	}
	a.mu.Unlock()
	slices.SortFunc(out, func(x, y clusterspec.ServiceAccountStatus) int { return strings.Compare(x.ClientID, y.ClientID) })
	return out
}
