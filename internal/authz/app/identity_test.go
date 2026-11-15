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
// returned, and nothing is cached, so the next call tries again.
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
			if len(s.synced) != 0 {
				t.Fatalf("a failed sync was cached: %v", s.synced)
			}

			delete(store.errs, method)
			store.takeCalls()
			mustSync(t, s, "user-42", "analysts")
			if len(store.takeCalls()) == 0 {
				t.Fatal("retry after a failure made no store calls")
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

// --- the cache ---

func TestIdentitySyncCacheHitMakesNoStoreCalls(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	s := newTestSync(t, store, &fakeClock{t: now})
	mustSync(t, s, "user-42", "analysts", "engineers")
	store.takeCalls()

	// Order and repeats in the claim do not change the key.
	mustSync(t, s, "user-42", "engineers", "analysts", "engineers")

	wantCalls(t, store.takeCalls())
}

func TestIdentitySyncChangedGroupsBypassCache(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	s := newTestSync(t, store, &fakeClock{t: now})
	mustSync(t, s, "user-42", "analysts")
	store.takeCalls()

	mustSync(t, s, "user-42", "analysts", "engineers")

	wantCalls(t, writes(store.takeCalls()), "AssignRole user-42 engineers")
}

func TestIdentitySyncCacheIsPerSubject(t *testing.T) {
	store := newFakeStore("analysts")
	s := newTestSync(t, store, &fakeClock{t: now})
	mustSync(t, s, "user-42", "analysts")
	store.takeCalls()

	mustSync(t, s, "user-43", "analysts")

	wantCalls(t, writes(store.takeCalls()), "AssignRole user-43 analysts")
	wantCalls(t, store.rolesOf("user-43"), "analysts")
}

// An assignment revoked in Polaris out of band is restored once the cached
// success expires, and not before.
func TestIdentitySyncTTLExpiryResyncs(t *testing.T) {
	store := newFakeStore("analysts")
	clock := &fakeClock{t: now}
	s := newTestSync(t, store, clock)
	mustSync(t, s, "user-42", "analysts")
	store.assigned["user-42"] = nil
	store.takeCalls()

	clock.advance(DefaultIdentitySyncTTL - time.Second)
	mustSync(t, s, "user-42", "analysts")
	wantCalls(t, store.takeCalls())

	clock.advance(time.Second)
	mustSync(t, s, "user-42", "analysts")
	wantCalls(t, writes(store.takeCalls()), "AssignRole user-42 analysts")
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
	wantCalls(t, store.takeCalls())
	if len(s.synced) != 2 {
		t.Fatalf("cache holds %d entries, want 2", len(s.synced))
	}
}

func TestIdentitySyncStaysBoundedWhenNothingExpired(t *testing.T) {
	store := newFakeStore("analysts")
	s := newTestSync(t, store, &fakeClock{t: now})
	s.maxEntries = 3

	for _, subject := range []string{"a", "b", "c", "d", "e"} {
		mustSync(t, s, subject)
		if len(s.synced) > s.maxEntries {
			t.Fatalf("cache holds %d entries, bound is %d", len(s.synced), s.maxEntries)
		}
	}
	if _, ok := s.synced["e"]; !ok {
		t.Fatal("the newest success was not cached")
	}
}

// Concurrent misses for one key run one sync; the others wait for it.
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

// Waiters share the leader's failure, and the failure is not cached.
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
		if len(s.synced) != 0 || len(s.inflight) != 0 {
			t.Fatalf("state after failure: synced %v, inflight %v", s.synced, s.inflight)
		}
	})
}

// A waiter whose own request is cancelled stops waiting; the leader's sync
// still completes and is cached.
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
		if len(s.synced) != 1 {
			t.Fatalf("leader's success not cached: %v", s.synced)
		}
	})
}

// --- one cache entry per subject ---

// Polaris activates every assigned role when a token activates none, so a
// group set synced earlier is no cache hit once another set has synced since:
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
		if len(store.takeCalls()) == 0 {
			t.Fatalf("sync %d with %v was a cache hit", i, groups)
		}
		wantCalls(t, store.rolesOf("user-42"), groups...)
	}
}

func TestIdentitySyncSameGroupsWithinTTLIsAHit(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	clock := &fakeClock{t: now}
	s := newTestSync(t, store, clock)
	mustSync(t, s, "user-42", "analysts")
	mustSync(t, s, "user-42", "engineers")
	store.takeCalls()

	clock.advance(DefaultIdentitySyncTTL - time.Second)
	mustSync(t, s, "user-42", "engineers")

	wantCalls(t, store.takeCalls())
	if len(s.synced) != 1 {
		t.Fatalf("cache holds %d entries for one subject, want 1", len(s.synced))
	}
}

// A sync that fails part-way leaves Polaris matching neither group set, so it
// also forgets the success before it.
func TestIdentitySyncFailureForgetsLastSuccess(t *testing.T) {
	store := newFakeStore("analysts", "engineers")
	s := newTestSync(t, store, &fakeClock{t: now})
	mustSync(t, s, "user-42", "analysts")
	store.errs["AssignRole"] = errors.New("polaris: 503 Service Unavailable")
	if err := s.Sync(context.Background(), "user-42", []string{"engineers"}); err == nil {
		t.Fatal("Sync succeeded despite the outage")
	}
	delete(store.errs, "AssignRole")
	store.takeCalls()

	mustSync(t, s, "user-42", "analysts")

	wantCalls(t, writes(store.takeCalls()), "AssignRole user-42 analysts")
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
			"EnsurePrincipal user-42", "ManagedRoles", "AssignedRoles user-42", "RevokeRole user-42 finance",
		)
		wantCalls(t, store.rolesOf("user-42"))
		if got := s.synced["user-42"].groups; got != groupsHash(nil) {
			t.Fatalf("cached group set %q, want the empty set's", got)
		}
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

// Under concurrent syncs of shifting group sets, each subject's cache entry
// always names the group set its principal holds. Run with -race.
func TestIdentitySyncConcurrentCacheMatchesStore(t *testing.T) {
	store := newFakeStore("analysts", "engineers", "finance")
	s := newTestSync(t, store, &fakeClock{t: now})
	sets := [][]string{nil, {"finance"}, {"analysts", "engineers"}, {"engineers"}}
	subjects := []string{"user-42", "user-43"}

	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			if err := s.Sync(context.Background(), subjects[i%2], sets[(i/2)%len(sets)]); err != nil {
				t.Errorf("Sync: %v", err)
			}
		})
	}
	wg.Wait()

	if len(s.inflight) != 0 {
		t.Fatalf("syncs left in flight: %v", s.inflight)
	}
	for _, subject := range subjects {
		if got, want := s.synced[subject].groups, groupsHash(store.rolesOf(subject)); got != want {
			t.Errorf("%s: cached group set does not match the assigned roles %v", subject, store.rolesOf(subject))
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
