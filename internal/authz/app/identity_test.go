package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// --- fake identity store ---

// fakeStore is an in-memory catalog that records every call as
// "Method arg...". Methods in errs fail with that error.
type fakeStore struct {
	mu         sync.Mutex
	principals map[string]bool
	managed    []string
	assigned   map[string][]string
	errs       map[string]error
	calls      []string
	// block, when set, holds EnsurePrincipal until it is closed.
	block chan struct{}
}

func newFakeStore(managed ...string) *fakeStore {
	return &fakeStore{principals: map[string]bool{}, managed: managed, assigned: map[string][]string{}, errs: map[string]error{}}
}

// record logs a call and returns the error configured for its method.
func (f *fakeStore) record(method string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(append([]string{method}, args...), " "))
	return f.errs[method]
}

func (f *fakeStore) EnsurePrincipal(_ context.Context, name string) error {
	if err := f.record("EnsurePrincipal", name); err != nil {
		return err
	}
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.principals[name] = true
	return nil
}

func (f *fakeStore) ManagedRoles(_ context.Context) ([]string, error) {
	if err := f.record("ManagedRoles"); err != nil {
		return nil, err
	}
	return slices.Clone(f.managed), nil
}

func (f *fakeStore) AssignedRoles(_ context.Context, principal string) ([]string, error) {
	if err := f.record("AssignedRoles", principal); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.assigned[principal]), nil
}

func (f *fakeStore) AssignRole(_ context.Context, principal, role string) error {
	if err := f.record("AssignRole", principal, role); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Contains(f.assigned[principal], role) {
		f.assigned[principal] = append(f.assigned[principal], role)
	}
	return nil
}

func (f *fakeStore) RevokeRole(_ context.Context, principal, role string) error {
	if err := f.record("RevokeRole", principal, role); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assigned[principal] = slices.DeleteFunc(f.assigned[principal], func(r string) bool { return r == role })
	return nil
}

// takeCalls returns the calls recorded so far and forgets them.
func (f *fakeStore) takeCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

// writes is the calls that change the catalog.
func writes(calls []string) []string {
	return slices.DeleteFunc(slices.Clone(calls), func(c string) bool {
		return !strings.HasPrefix(c, "AssignRole ") && !strings.HasPrefix(c, "RevokeRole ")
	})
}

func (f *fakeStore) rolesOf(principal string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	roles := slices.Clone(f.assigned[principal])
	slices.Sort(roles)
	return roles
}

// fakeClock is a settable clock.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestSync(t *testing.T, store IdentityStore, clock *fakeClock) *IdentitySync {
	t.Helper()
	s, err := NewIdentitySync(store, 0, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustSync(t *testing.T, s *IdentitySync, subject string, groups ...string) {
	t.Helper()
	if err := s.Sync(context.Background(), subject, groups); err != nil {
		t.Fatalf("Sync: %v", err)
	}
}

func wantCalls(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("store calls = %q, want %q", got, want)
	}
}

// --- the sync ---

func TestIdentitySyncFirstSight(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	s := newTestSync(t, store, &fakeClock{t: now})

	mustSync(t, s, "user-42", "engineers", "analysts")

	wantCalls(t, store.takeCalls(),
		"EnsurePrincipal user-42",
		"ManagedRoles",
		"AssignedRoles user-42",
		"AssignRole user-42 analysts",
		"AssignRole user-42 engineers",
	)
	if !store.principals["user-42"] {
		t.Fatal("principal not created")
	}
}

func TestIdentitySyncGroupAdded(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	store.assigned["user-42"] = []string{"analysts"}
	s := newTestSync(t, store, &fakeClock{t: now})

	mustSync(t, s, "user-42", "analysts", "engineers")

	wantCalls(t, writes(store.takeCalls()), "AssignRole user-42 engineers")
	wantCalls(t, store.rolesOf("user-42"), "analysts", "engineers")
}

func TestIdentitySyncGroupRemoved(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	store.assigned["user-42"] = []string{"analysts", "engineers"}
	s := newTestSync(t, store, &fakeClock{t: now})

	mustSync(t, s, "user-42", "analysts")

	wantCalls(t, writes(store.takeCalls()), "RevokeRole user-42 engineers")
	wantCalls(t, store.rolesOf("user-42"), "analysts")
}

func TestIdentitySyncUnknownGroupIgnored(t *testing.T) {
	store := newFakeStore("analysts")
	s := newTestSync(t, store, &fakeClock{t: now})

	mustSync(t, s, "user-42", "analysts", "marketing")

	wantCalls(t, writes(store.takeCalls()), "AssignRole user-42 analysts")
}

// A token can neither grant nor take away a role the IdP does not manage,
// even when a group carries the role's name.
func TestIdentitySyncNeverTouchesUnmanagedRoles(t *testing.T) {
	store := newFakeStore("analysts")
	store.assigned["user-42"] = []string{"service_admin", "engine_trino", "analysts"}
	s := newTestSync(t, store, &fakeClock{t: now})

	mustSync(t, s, "user-42", "service_admin", "catalog_admin")

	wantCalls(t, writes(store.takeCalls()), "RevokeRole user-42 analysts")
	wantCalls(t, store.rolesOf("user-42"), "engine_trino", "service_admin")
}

func TestIdentitySyncNoGroupsRevokesManagedRoles(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	store.assigned["user-42"] = []string{"analysts", "engineers", "service_admin"}
	s := newTestSync(t, store, &fakeClock{t: now})

	mustSync(t, s, "user-42")

	wantCalls(t, writes(store.takeCalls()), "RevokeRole user-42 analysts", "RevokeRole user-42 engineers")
}

// Polaris unavailable fails closed: an error from any store method is
// returned, and the caches are emptied, so the next call asks the store for
// everything again.
func TestIdentitySyncPolarisUnavailableFailsClosed(t *testing.T) {
	for _, method := range []string{"EnsurePrincipal", "ManagedRoles", "AssignedRoles", "AssignRole", "RevokeRole"} {
		t.Run(method, func(t *testing.T) {
			store := newFakeStore("analysts", "engineers")
			store.assigned["user-42"] = []string{"engineers"} // to revoke
			outage := errors.New("polaris: 503 Service Unavailable")
			store.errs[method] = outage
			s := newTestSync(t, store, &fakeClock{t: now})

			err := s.Sync(context.Background(), "user-42", []string{"analysts"})
			if !errors.Is(err, outage) {
				t.Fatalf("Sync error = %v, want the store's error wrapped", err)
			}
			if strings.Contains(err.Error(), "user-42") || strings.Contains(err.Error(), "analysts") {
				t.Fatalf("error names the subject or groups: %v", err)
			}
			if len(s.principals) != 0 || s.managedOK {
				t.Fatalf("a failed sync left the caches: principals %v, managed roles cached %v", s.principals, s.managedOK)
			}

			delete(store.errs, method)
			store.takeCalls()
			mustSync(t, s, "user-42", "analysts")
			if calls := store.takeCalls(); len(calls) < 2 || calls[0] != "EnsurePrincipal user-42" || calls[1] != "ManagedRoles" {
				t.Fatalf("retry after a failure calls = %q, want it to start from the store", calls)
			}
			wantCalls(t, store.rolesOf("user-42"), "analysts")
		})
	}
}

func TestIdentitySyncEmptySubject(t *testing.T) {
	store := newFakeStore("analysts")
	s := newTestSync(t, store, &fakeClock{t: now})
	if err := s.Sync(context.Background(), "", []string{"analysts"}); err == nil {
		t.Fatal("empty subject synced")
	}
	wantCalls(t, store.takeCalls())
}

// --- every sync reads the assignments ---

// Another gateway replica can change a principal's assignments at any time,
// so no sync trusts an earlier one, even with the same groups within the TTL.
func TestIdentitySyncEveryCallReadsAssignments(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	clock := &fakeClock{t: now}
	s := newTestSync(t, store, clock)
	mustSync(t, s, "user-42", "analysts", "engineers")
	store.takeCalls()

	// Order and repeats in the claim do not change what is synced.
	mustSync(t, s, "user-42", "engineers", "analysts", "engineers")
	wantCalls(t, store.takeCalls(), "AssignedRoles user-42")

	clock.advance(DefaultIdentitySyncTTL - time.Second)
	mustSync(t, s, "user-42", "analysts", "engineers")
	wantCalls(t, store.takeCalls(), "AssignedRoles user-42")
}

// The two-replica case: between two syncs with the same groups, the
// assignments change behind this replica's back, and the second sync puts
// them right at once.
func TestIdentitySyncCorrectsOutOfBandChange(t *testing.T) {
	cases := []struct {
		name       string
		groups     []string
		outOfBand  []string
		wantWrites []string
	}{
		{name: "a role another replica assigned is revoked",
			outOfBand: []string{"probe-analysts"}, wantWrites: []string{"RevokeRole user-42 probe-analysts"}},
		{name: "a role revoked in Polaris is restored", groups: []string{"probe-analysts"},
			outOfBand: nil, wantWrites: []string{"AssignRole user-42 probe-analysts"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeStore("probe-analysts")
			s := newTestSync(t, store, &fakeClock{t: now})
			mustSync(t, s, "user-42", tc.groups...)
			store.mu.Lock()
			store.assigned["user-42"] = tc.outOfBand
			store.mu.Unlock()
			store.takeCalls()

			mustSync(t, s, "user-42", tc.groups...)

			wantCalls(t, writes(store.takeCalls()), tc.wantWrites...)
			wantCalls(t, store.rolesOf("user-42"), tc.groups...)
		})
	}
}

func TestIdentitySyncChangedGroups(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	s := newTestSync(t, store, &fakeClock{t: now})
	mustSync(t, s, "user-42", "analysts")
	store.takeCalls()

	mustSync(t, s, "user-42", "analysts", "engineers")

	wantCalls(t, writes(store.takeCalls()), "AssignRole user-42 engineers")
}

func TestIdentitySyncSubjectsAreIndependent(t *testing.T) {
	store := newFakeStore("analysts")
	s := newTestSync(t, store, &fakeClock{t: now})
	mustSync(t, s, "user-42", "analysts")
	store.takeCalls()

	mustSync(t, s, "user-43", "analysts")

	// The managed-role list is shared; the principal is not.
	wantCalls(t, store.takeCalls(), "EnsurePrincipal user-43", "AssignedRoles user-43", "AssignRole user-43 analysts")
	wantCalls(t, store.rolesOf("user-43"), "analysts")
}

// Polaris activates every assigned role when a token activates none, so
// [] then [finance] then [] must revoke finance on the second [].
func TestIdentitySyncEmptyGroupsAfterGrantRevokes(t *testing.T) {
	store := newFakeStore("finance")
	s := newTestSync(t, store, &fakeClock{t: now})

	mustSync(t, s, "user-42")
	mustSync(t, s, "user-42", "finance")
	wantCalls(t, store.rolesOf("user-42"), "finance")
	store.takeCalls()

	mustSync(t, s, "user-42")

	wantCalls(t, writes(store.takeCalls()), "RevokeRole user-42 finance")
	wantCalls(t, store.rolesOf("user-42"))
}

func TestIdentitySyncAlternatingGroupSetsAlwaysResync(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	s := newTestSync(t, store, &fakeClock{t: now})
	sets := [][]string{{"analysts"}, {"engineers"}}

	for i := range 6 {
		groups := sets[i%2]
		mustSync(t, s, "user-42", groups...)
		if len(writes(store.takeCalls())) == 0 {
			t.Fatalf("sync %d with %v wrote nothing", i, groups)
		}
		wantCalls(t, store.rolesOf("user-42"), groups...)
	}
}

// --- the caches of facts that are safe when stale ---

func countCalls(calls []string, call string) int {
	n := 0
	for _, c := range calls {
		if c == call {
			n++
		}
	}
	return n
}

// EnsurePrincipal runs once per subject within the TTL, again after it, and
// again after a failed sync, so a principal deleted out of band comes back.
func TestIdentitySyncEnsurePrincipalCachedForTTL(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	clock := &fakeClock{t: now}
	s := newTestSync(t, store, clock)
	const ensure = "EnsurePrincipal user-42"

	mustSync(t, s, "user-42", "analysts")
	clock.advance(DefaultIdentitySyncTTL - time.Second)
	mustSync(t, s, "user-42", "analysts")
	if n := countCalls(store.takeCalls(), ensure); n != 1 {
		t.Fatalf("EnsurePrincipal ran %d times within the TTL, want 1", n)
	}

	clock.advance(time.Second)
	mustSync(t, s, "user-42", "analysts")
	if n := countCalls(store.takeCalls(), ensure); n != 1 {
		t.Fatalf("EnsurePrincipal ran %d times after the TTL, want 1", n)
	}

	store.errs["AssignedRoles"] = errors.New("polaris: 404 principal not found")
	if err := s.Sync(context.Background(), "user-42", []string{"analysts"}); err == nil {
		t.Fatal("Sync succeeded despite the store error")
	}
	delete(store.errs, "AssignedRoles")
	if n := countCalls(store.takeCalls(), ensure); n != 0 {
		t.Fatalf("EnsurePrincipal ran %d times for a known principal, want 0", n)
	}
	mustSync(t, s, "user-42", "analysts")
	if n := countCalls(store.takeCalls(), ensure); n != 1 {
		t.Fatalf("EnsurePrincipal ran %d times after a failed sync, want 1", n)
	}
}

// ManagedRoles runs once within the TTL, for every subject, again after it,
// and again after a store error. A stale list only delays honouring a newly
// managed role until the TTL ends.
func TestIdentitySyncManagedRolesCachedForTTL(t *testing.T) {
	store := newFakeStore("analysts")
	clock := &fakeClock{t: now}
	s := newTestSync(t, store, clock)

	mustSync(t, s, "user-42", "analysts", "finance")
	store.managed = append(store.managed, "finance") // marked managed now
	clock.advance(DefaultIdentitySyncTTL - time.Second)
	mustSync(t, s, "user-43", "analysts", "finance")
	calls := store.takeCalls()
	if n := countCalls(calls, "ManagedRoles"); n != 1 {
		t.Fatalf("ManagedRoles ran %d times within the TTL, want 1", n)
	}
	wantCalls(t, writes(calls), "AssignRole user-42 analysts", "AssignRole user-43 analysts")

	clock.advance(time.Second)
	mustSync(t, s, "user-42", "analysts", "finance")
	calls = store.takeCalls()
	if n := countCalls(calls, "ManagedRoles"); n != 1 {
		t.Fatalf("ManagedRoles ran %d times after the TTL, want 1", n)
	}
	wantCalls(t, writes(calls), "AssignRole user-42 finance")

	store.errs["RevokeRole"] = errors.New("polaris: 503 Service Unavailable")
	if err := s.Sync(context.Background(), "user-42", []string{"analysts"}); err == nil {
		t.Fatal("Sync succeeded despite the store error")
	}
	delete(store.errs, "RevokeRole")
	if n := countCalls(store.takeCalls(), "ManagedRoles"); n != 0 {
		t.Fatalf("ManagedRoles ran %d times with the list cached, want 0", n)
	}
	mustSync(t, s, "user-42", "analysts")
	if n := countCalls(store.takeCalls(), "ManagedRoles"); n != 1 {
		t.Fatalf("ManagedRoles ran %d times after a store error, want 1", n)
	}
}

func TestIdentitySyncEvictsExpiredFirst(t *testing.T) {
	store := newFakeStore("analysts")
	clock := &fakeClock{t: now}
	s := newTestSync(t, store, clock)
	s.maxEntries = 2

	mustSync(t, s, "old")
	clock.advance(DefaultIdentitySyncTTL / 2)
	mustSync(t, s, "live")
	clock.advance(DefaultIdentitySyncTTL / 2) // "old" has expired, "live" has not
	mustSync(t, s, "new")
	store.takeCalls()

	mustSync(t, s, "live")
	mustSync(t, s, "new")
	for _, c := range store.takeCalls() {
		if strings.HasPrefix(c, "EnsurePrincipal ") {
			t.Fatalf("a live principal was evicted: %s", c)
		}
	}
	if len(s.principals) != 2 {
		t.Fatalf("cache holds %d principals, want 2", len(s.principals))
	}
}

func TestIdentitySyncStaysBoundedWhenNothingExpired(t *testing.T) {
	store := newFakeStore("analysts")
	s := newTestSync(t, store, &fakeClock{t: now})
	s.maxEntries = 3

	for _, subject := range []string{"a", "b", "c", "d", "e"} {
		mustSync(t, s, subject)
		if len(s.principals) > s.maxEntries {
			t.Fatalf("cache holds %d principals, bound is %d", len(s.principals), s.maxEntries)
		}
	}
	if _, ok := s.principals["e"]; !ok {
		t.Fatal("the newest principal was not cached")
	}
}

// --- concurrency ---

// Concurrent calls for one subject and group set run one sync; the others
// wait for it.
func TestIdentitySyncConcurrentMissesSyncOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newFakeStore("analysts")
		store.block = make(chan struct{})
		s := newTestSync(t, store, &fakeClock{t: now})
		const n = 8
		errs := make(chan error, n)
		call := func() { errs <- s.Sync(t.Context(), "user-42", []string{"analysts"}) }

		go call()
		synctest.Wait() // the leader is inside EnsurePrincipal
		for range n - 1 {
			go call()
		}
		synctest.Wait() // the rest are waiting on the leader
		close(store.block)

		for range n {
			if err := <-errs; err != nil {
				t.Fatalf("Sync: %v", err)
			}
		}
		if got := store.takeCalls(); len(writes(got)) != 1 || got[0] != "EnsurePrincipal user-42" || len(got) != 4 {
			t.Fatalf("store calls = %q, want one sync", got)
		}
	})
}

// Waiters share the leader's failure, and the failure empties the caches.
func TestIdentitySyncConcurrentMissesShareFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newFakeStore("analysts")
		outage := errors.New("polaris: connection refused")
		store.errs["AssignRole"] = outage
		store.block = make(chan struct{})
		s := newTestSync(t, store, &fakeClock{t: now})
		errs := make(chan error, 2)
		call := func() { errs <- s.Sync(t.Context(), "user-42", []string{"analysts"}) }

		go call()
		synctest.Wait()
		go call()
		synctest.Wait()
		close(store.block)

		for range 2 {
			if err := <-errs; !errors.Is(err, outage) {
				t.Fatalf("Sync error = %v, want the outage", err)
			}
		}
		if n := len(writes(store.takeCalls())); n != 1 {
			t.Fatalf("%d writes, want 1 shared attempt", n)
		}
		if len(s.principals) != 0 || s.managedOK || len(s.inflight) != 0 {
			t.Fatalf("state after failure: principals %v, managed cached %v, inflight %v", s.principals, s.managedOK, s.inflight)
		}
	})
}

// A waiter whose own request is cancelled stops waiting; the leader's sync
// still completes.
func TestIdentitySyncWaiterCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newFakeStore("analysts")
		store.block = make(chan struct{})
		s := newTestSync(t, store, &fakeClock{t: now})
		leader := make(chan error, 1)
		go func() { leader <- s.Sync(t.Context(), "user-42", []string{"analysts"}) }()
		synctest.Wait()

		ctx, cancel := context.WithCancel(t.Context())
		waiter := make(chan error, 1)
		go func() { waiter <- s.Sync(ctx, "user-42", []string{"analysts"}) }()
		synctest.Wait()
		cancel()
		if err := <-waiter; !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter error = %v, want context.Canceled", err)
		}

		close(store.block)
		if err := <-leader; err != nil {
			t.Fatalf("leader: %v", err)
		}
		if _, ok := s.principals["user-42"]; !ok {
			t.Fatalf("leader's principal not cached: %v", s.principals)
		}
		wantCalls(t, store.rolesOf("user-42"), "analysts")
	})
}

// A call with another group set waits for the subject's running sync instead
// of interleaving with it, then syncs its own set.
func TestIdentitySyncConcurrentGroupSetsSerialize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newFakeStore("finance")
		store.block = make(chan struct{})
		s := newTestSync(t, store, &fakeClock{t: now})
		errs := make(chan error, 2)

		go func() { errs <- s.Sync(t.Context(), "user-42", []string{"finance"}) }()
		synctest.Wait() // the leader is inside EnsurePrincipal
		go func() { errs <- s.Sync(t.Context(), "user-42", nil) }()
		synctest.Wait()
		wantCalls(t, store.takeCalls(), "EnsurePrincipal user-42")
		close(store.block)

		for range 2 {
			if err := <-errs; err != nil {
				t.Fatalf("Sync: %v", err)
			}
		}
		wantCalls(t, store.takeCalls(),
			"ManagedRoles", "AssignedRoles user-42", "AssignRole user-42 finance",
			"AssignedRoles user-42", "RevokeRole user-42 finance",
		)
		wantCalls(t, store.rolesOf("user-42"))
	})
}

// A call with another group set whose own request is cancelled while it waits
// gives up without touching the store.
func TestIdentitySyncWaiterForOtherGroupsCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newFakeStore("analysts")
		store.block = make(chan struct{})
		s := newTestSync(t, store, &fakeClock{t: now})
		leader := make(chan error, 1)
		go func() { leader <- s.Sync(t.Context(), "user-42", []string{"analysts"}) }()
		synctest.Wait()

		ctx, cancel := context.WithCancel(t.Context())
		waiter := make(chan error, 1)
		go func() { waiter <- s.Sync(ctx, "user-42", nil) }()
		synctest.Wait()
		cancel()
		if err := <-waiter; !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter error = %v, want context.Canceled", err)
		}

		close(store.block)
		if err := <-leader; err != nil {
			t.Fatalf("leader: %v", err)
		}
		wantCalls(t, writes(store.takeCalls()), "AssignRole user-42 analysts")
	})
}

// groupsKey carries a sync's groups to the store in its context, so the
// store can tell which sync is calling.
type groupsKey struct{}

// lastReader records, per principal, the groups of the sync that last read
// its assignments. Syncs of one principal never overlap, so that is the last
// sync to finish, and its groups are what the principal must end up holding.
type lastReader struct {
	*fakeStore
	mu   sync.Mutex
	last map[string][]string
}

func (r *lastReader) AssignedRoles(ctx context.Context, principal string) ([]string, error) {
	r.mu.Lock()
	r.last[principal], _ = ctx.Value(groupsKey{}).([]string)
	r.mu.Unlock()
	return r.fakeStore.AssignedRoles(ctx, principal)
}

// Under concurrent syncs of shifting group sets, each principal ends up with
// exactly the groups of the last sync to finish. Run with -race.
func TestIdentitySyncConcurrentLastSyncWins(t *testing.T) {
	store := &lastReader{fakeStore: newFakeStore("analysts", "engineers", "finance"), last: map[string][]string{}}
	s := newTestSync(t, store, &fakeClock{t: now})
	sets := [][]string{nil, {"finance"}, {"analysts", "engineers"}, {"engineers"}}
	subjects := []string{"user-42", "user-43"}

	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			groups := sets[(i/2)%len(sets)]
			ctx := context.WithValue(context.Background(), groupsKey{}, groups)
			if err := s.Sync(ctx, subjects[i%2], groups); err != nil {
				t.Errorf("Sync: %v", err)
			}
		})
	}
	wg.Wait()

	if len(s.inflight) != 0 {
		t.Fatalf("syncs left in flight: %v", s.inflight)
	}
	for _, subject := range subjects {
		if got, want := store.rolesOf(subject), store.last[subject]; !slices.Equal(got, want) {
			t.Errorf("%s holds %v, want the last sync's groups %v", subject, got, want)
		}
	}
}

func TestNewIdentitySync(t *testing.T) {
	cases := []struct {
		name    string
		store   IdentityStore
		ttl     time.Duration
		wantTTL time.Duration
		wantErr bool
	}{
		{name: "default ttl", store: newFakeStore(), wantTTL: DefaultIdentitySyncTTL},
		{name: "explicit ttl", store: newFakeStore(), ttl: time.Minute, wantTTL: time.Minute},
		{name: "negative ttl", store: newFakeStore(), ttl: -time.Second, wantErr: true},
		{name: "nil store", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewIdentitySync(tc.store, tc.ttl, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && (s.ttl != tc.wantTTL || s.now == nil || s.maxEntries != maxIdentitySyncEntries) {
				t.Fatalf("defaults not applied: ttl %v, now set %v, max %d", s.ttl, s.now != nil, s.maxEntries)
			}
		})
	}
}

func TestGroupsHash(t *testing.T) {
	cases := []struct {
		name  string
		a, b  []string
		equal bool
	}{
		{name: "order does not matter", equal: true, a: []string{"x", "y"}, b: []string{"y", "x"}},
		{name: "repeats do not matter", equal: true, a: []string{"x", "x", "y"}, b: []string{"y", "x"}},
		{name: "nil and empty are the same", equal: true, a: nil, b: []string{}},
		{name: "a group containing the separator is not two groups", a: []string{"x\x00y"}, b: []string{"x", "y"}},
		{name: "different groups differ", a: []string{"x"}, b: []string{"y"}},
		{name: "empty group is a group", a: []string{""}, b: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := groupsHash(tc.a) == groupsHash(tc.b); got != tc.equal {
				t.Fatalf("hashes equal = %v, want %v", got, tc.equal)
			}
		})
	}
}

// The caller's groups slice is never reordered by the hash computation.
func TestGroupsHashLeavesGroupsAlone(t *testing.T) {
	groups := []string{"y", "x", "y"}
	groupsHash(groups)
	if !slices.Equal(groups, []string{"y", "x", "y"}) {
		t.Fatalf("groups modified: %v", groups)
	}
}
