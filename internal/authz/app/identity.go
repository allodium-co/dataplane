package app

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// IdentityStore is the catalog's record of principals and their principal
// role assignments.
//
// It exists only because Polaris 1.5 authorizes nothing but principals stored
// in Polaris, through their principal-role assignments: the groups in a
// verified token grant nothing by themselves. Remove the sync and this port
// once Polaris authorizes principals from the token.
//
// An implementation needs Polaris's service_admin role, because Polaris 1.5
// has no narrower privilege for managing principals and their roles. Only
// roles the implementation reports from ManagedRoles are ever assigned or
// revoked through it; every other assignment is left as it is.
//
// Errors are logged, so they must not carry the store's own credential.
type IdentityStore interface {
	// EnsurePrincipal creates the principal if it is absent. A principal
	// that already exists is success.
	EnsurePrincipal(ctx context.Context, name string) error
	// ManagedRoles returns the names of the principal roles marked as
	// managed by the IdP. How a role is marked is the store's concern.
	ManagedRoles(ctx context.Context) ([]string, error)
	// AssignedRoles returns the names of every principal role assigned to
	// the principal, managed or not.
	AssignedRoles(ctx context.Context, principal string) ([]string, error)
	// AssignRole assigns role to principal. It is idempotent.
	AssignRole(ctx context.Context, principal, role string) error
	// RevokeRole revokes role from principal. It is idempotent: a role that
	// is not assigned is success.
	RevokeRole(ctx context.Context, principal, role string) error
}

// DefaultIdentitySyncTTL is how long a principal is trusted to exist, and the
// managed-role list to be current, when no TTL is configured. A sync's result
// is never cached, so the TTL does not delay correcting any assignment.
const DefaultIdentitySyncTTL = 5 * time.Minute

// maxIdentitySyncEntries bounds the set of principals known to exist, so a
// flood of distinct subjects cannot grow it without limit. Each entry is a
// subject and a time, so the bound costs well under a megabyte.
const maxIdentitySyncEntries = 10_000

// IdentitySync makes the catalog principal named by a token's subject exist
// and hold exactly the managed principal roles named by its groups.
//
// Every sync reads the principal's assignments from the store and applies
// the diff; whether a subject is in sync is never cached. Polaris activates
// every role assigned to a principal when a token activates none, so the
// assignments must match the current token, and the gateway runs several
// replicas, each with its own IdentitySync: any of them can change a
// principal's assignments behind another's back, so no replica's memory of
// "this subject is in sync" can be trusted. The cost is one read of the
// assignments per synced request: each catalog request and each warehouse
// statement.
//
// Only facts that are safe when stale are cached per replica, for the TTL:
//   - principals known to exist, so EnsurePrincipal is skipped for them. Any
//     failed sync forgets its subject, so a principal deleted out of band is
//     recreated on the subject's next request.
//   - the managed-role list. Any failed sync drops it. A stale list only
//     delays honouring a role newly marked as managed, or keeps honouring one
//     just unmarked, for up to the TTL.
//
// Syncs of one subject on one replica never interleave. Across replicas they
// can: the same user sending two tokens with different groups at the same
// moment to two replicas can briefly leave Polaris matching the other token,
// until that user's next request. That needs the user to have legitimately
// held both group sets moments apart.
type IdentitySync struct {
	store      IdentityStore
	ttl        time.Duration
	now        func() time.Time
	maxEntries int

	mu sync.Mutex
	// principals maps a subject whose principal is known to exist to when
	// that stops being trusted.
	principals map[string]time.Time
	// managed is the cached managed-role list, valid while managedOK is set
	// and until managedExpiry. Never modified once stored.
	managed       []string
	managedOK     bool
	managedExpiry time.Time
	// inflight holds the sync running for a subject. It is keyed by subject
	// alone, not by subject and group set, so two syncs of one principal never
	// interleave: one's read racing the other's writes could leave Polaris
	// matching neither group set.
	inflight map[string]*syncCall
}

// syncCall is one sync in progress, for the group set hashed in groups. err
// is written before done is closed and read only after.
type syncCall struct {
	groups string
	done   chan struct{}
	err    error
}

// NewIdentitySync returns an IdentitySync over store. A ttl of 0 means
// DefaultIdentitySyncTTL; now defaults to time.Now.
func NewIdentitySync(store IdentityStore, ttl time.Duration, now func() time.Time) (*IdentitySync, error) {
	if store == nil {
		return nil, errors.New("identity sync: a store is required")
	}
	if ttl < 0 {
		return nil, errors.New("identity sync: ttl must not be negative")
	}
	if ttl == 0 {
		ttl = DefaultIdentitySyncTTL
	}
	if now == nil {
		now = time.Now
	}
	return &IdentitySync{
		store:      store,
		ttl:        ttl,
		now:        now,
		maxEntries: maxIdentitySyncEntries,
		principals: map[string]time.Time{},
		inflight:   map[string]*syncCall{},
	}, nil
}

// Sync brings subject's principal in line with groups. After any error the
// next call tries again from the store.
//
// A call that finds a sync of the same subject running waits for it. It
// shares that sync's result when the group sets are the same; otherwise it
// syncs its own group set once that sync is done, so the call that arrived
// last decides the assignments.
//
// Errors wrap the store's error but never name the subject or the groups.
func (s *IdentitySync) Sync(ctx context.Context, subject string, groups []string) error {
	if subject == "" {
		return errors.New("identity sync: subject is empty")
	}
	hash := groupsHash(groups)
	for {
		call, lead := s.claim(subject, hash)
		if lead {
			return s.lead(ctx, subject, call, groups)
		}
		if call.groups == hash {
			return call.wait(ctx)
		}
		if err := call.settled(ctx); err != nil {
			return err
		}
	}
}

// claim returns the sync already running for subject (lead false), or
// registers a new one for the group set hashed in hash for the caller to
// lead (lead true).
func (s *IdentitySync) claim(subject, hash string) (call *syncCall, lead bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if running, ok := s.inflight[subject]; ok {
		return running, false
	}
	call = &syncCall{groups: hash, done: make(chan struct{})}
	s.inflight[subject] = call
	return call, true
}

// lead runs the sync for subject and publishes its result. The deferred
// finish runs even if the store panics, so waiters are never left blocked.
func (s *IdentitySync) lead(ctx context.Context, subject string, call *syncCall, groups []string) error {
	call.err = errors.New("identity sync: aborted")
	defer s.finish(subject, call)
	call.err = s.reconcile(ctx, subject, groups)
	return call.err
}

// finish ends subject's sync. A failure forgets what the caches say about
// the store, since the failure may be the first sign they are wrong.
func (s *IdentitySync) finish(subject string, call *syncCall) {
	s.mu.Lock()
	delete(s.inflight, subject)
	if call.err != nil {
		delete(s.principals, subject)
		s.managed, s.managedOK = nil, false
	}
	s.mu.Unlock()
	close(call.done)
}

// wait returns the result of a sync another caller is running. The work
// runs under the leader's context, so a leader cancelled mid-sync fails its
// waiters too; they deny and their clients retry.
func (c *syncCall) wait(ctx context.Context) error {
	if err := c.settled(ctx); err != nil {
		return err
	}
	return c.err
}

// settled waits until the sync is done, whatever its result, or ctx ends.
func (c *syncCall) settled(ctx context.Context) error {
	select {
	case <-c.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("identity sync: waiting for a sync in progress: %w", ctx.Err())
	}
}

// reconcile reads the principal's assignments from the store and applies the
// diff. The assignments are read fresh every time; only the principal's
// existence and the managed-role list may come from the caches.
func (s *IdentitySync) reconcile(ctx context.Context, subject string, groups []string) error {
	if err := s.ensurePrincipal(ctx, subject); err != nil {
		return fmt.Errorf("identity sync: ensure principal: %w", err)
	}
	managed, err := s.managedRoles(ctx)
	if err != nil {
		return fmt.Errorf("identity sync: list managed roles: %w", err)
	}
	assigned, err := s.store.AssignedRoles(ctx, subject)
	if err != nil {
		return fmt.Errorf("identity sync: list assigned roles: %w", err)
	}
	assign, revoke := roleChanges(groups, managed, assigned)
	return s.apply(ctx, subject, assign, revoke)
}

// ensurePrincipal creates subject's principal unless it is known to exist.
func (s *IdentitySync) ensurePrincipal(ctx context.Context, subject string) error {
	if s.principalKnown(subject) {
		return nil
	}
	if err := s.store.EnsurePrincipal(ctx, subject); err != nil {
		return err
	}
	s.rememberPrincipal(subject)
	return nil
}

func (s *IdentitySync) principalKnown(subject string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	expiry, ok := s.principals[subject]
	if ok && s.now().Before(expiry) {
		return true
	}
	delete(s.principals, subject)
	return false
}

// rememberPrincipal records that subject's principal exists, making room
// first when the set is full: expired entries go, then arbitrary ones.
// Dropping a live entry costs only a redundant, idempotent EnsurePrincipal.
func (s *IdentitySync) rememberPrincipal(subject string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.principals) >= s.maxEntries {
		s.evict(now)
	}
	s.principals[subject] = now.Add(s.ttl)
}

// evict makes room in s.principals. The caller holds s.mu.
func (s *IdentitySync) evict(now time.Time) {
	for k, expiry := range s.principals {
		if !now.Before(expiry) {
			delete(s.principals, k)
		}
	}
	for k := range s.principals {
		if len(s.principals) < s.maxEntries {
			return
		}
		delete(s.principals, k)
	}
}

// managedRoles returns the managed-role list, from the cache while it is
// within the TTL, else from the store.
func (s *IdentitySync) managedRoles(ctx context.Context) ([]string, error) {
	if managed, ok := s.cachedManaged(); ok {
		return managed, nil
	}
	managed, err := s.store.ManagedRoles(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.managed, s.managedOK, s.managedExpiry = managed, true, s.now().Add(s.ttl)
	s.mu.Unlock()
	return managed, nil
}

func (s *IdentitySync) cachedManaged() ([]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.managedOK && s.now().Before(s.managedExpiry) {
		return s.managed, true
	}
	return nil, false
}

// apply makes the writes. Revocations go before assignments, so a sync that
// fails part-way leaves the principal with fewer roles, not more.
func (s *IdentitySync) apply(ctx context.Context, subject string, assign, revoke []string) error {
	for _, role := range revoke {
		if err := s.store.RevokeRole(ctx, subject, role); err != nil {
			return fmt.Errorf("identity sync: revoke role: %w", err)
		}
	}
	for _, role := range assign {
		if err := s.store.AssignRole(ctx, subject, role); err != nil {
			return fmt.Errorf("identity sync: assign role: %w", err)
		}
	}
	return nil
}

// roleChanges is the diff restricted to managed roles. desired is the groups
// that name a managed role, current the managed roles assigned; a group with
// no managed role and an unmanaged assignment are both outside the diff, so
// a token can never grant or take away a role the IdP does not manage. Both
// results are sorted, for a deterministic order of writes.
func roleChanges(groups, managed, assigned []string) (assign, revoke []string) {
	isManaged := setOf(managed)
	desired := setOf(filter(groups, isManaged))
	current := setOf(filter(assigned, isManaged))
	return difference(desired, current), difference(current, desired)
}

func setOf(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	return set
}

func filter(names []string, keep map[string]bool) []string {
	var out []string
	for _, n := range names {
		if keep[n] {
			out = append(out, n)
		}
	}
	return out
}

// difference is the sorted members of a that are not in b.
func difference(a, b map[string]bool) []string {
	var out []string
	for n := range a {
		if !b[n] {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// groupsHash identifies a group set: a SHA-256 of the sorted, de-duplicated
// groups, so order and repeats in the claim do not matter. Each group is
// length-prefixed so no two group sets hash the same input.
func groupsHash(groups []string) string {
	sorted := slices.Clone(groups)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	h := sha256.New()
	for _, g := range sorted {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(g))))
		h.Write([]byte(g))
	}
	return hex.EncodeToString(h.Sum(nil))
}
