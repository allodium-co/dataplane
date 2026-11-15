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

// DefaultIdentitySyncTTL is how long a successful sync is trusted when no
// TTL is configured. It bounds how long a change made in Polaris out of band,
// such as a revoked assignment, goes uncorrected for a user whose groups have
// not changed.
const DefaultIdentitySyncTTL = 5 * time.Minute

// maxIdentitySyncEntries bounds the cache so a flood of distinct subjects
// cannot grow it without limit. Each entry is a subject, a hash and a time,
// so the bound costs about a megabyte.
const maxIdentitySyncEntries = 10_000

// IdentitySync makes the catalog principal named by a token's subject exist
// and hold exactly the managed principal roles named by its groups. It
// writes only on change: each subject's last successful sync is remembered
// for the TTL, and syncs for one subject never overlap.
//
// The cache holds one entry per subject, for the group set synced last, and
// never a history of group sets. Polaris activates every role assigned to a
// principal when a token activates none, so the assignments must always match
// the current token: a token whose group set differs from the one synced last
// syncs again, even if that same set synced moments before. Otherwise
// [] then [finance] then [] would hit the cache for the second [] and leave
// finance assigned, and active, for the rest of the TTL.
type IdentitySync struct {
	store      IdentityStore
	ttl        time.Duration
	now        func() time.Time
	maxEntries int

	mu sync.Mutex
	// synced maps a subject to its last successful sync.
	synced map[string]syncEntry
	// inflight holds the sync running for a subject. It is keyed by subject
	// alone, not by subject and group set, so two syncs of one principal never
	// interleave: one's reads racing the other's writes could leave Polaris
	// matching neither group set while the cache vouches for one of them.
	inflight map[string]*syncCall
}

// syncEntry is a subject's last successful sync: the hash of the group set it
// applied, and when that stops being trusted.
type syncEntry struct {
	groups string
	expiry time.Time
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
		synced:     map[string]syncEntry{},
		inflight:   map[string]*syncCall{},
	}, nil
}

// Sync brings subject's principal in line with groups, unless subject's last
// successful sync was for the same group set and is within the TTL. Only
// successes are remembered, and a failure also forgets the subject's earlier
// success, because a sync that stopped part-way leaves Polaris matching
// neither group set. So after any error the next call tries again.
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
		switch {
		case call == nil:
			return nil
		case lead:
			return s.lead(ctx, subject, call, groups)
		case call.groups == hash:
			return call.wait(ctx)
		}
		if err := call.settled(ctx); err != nil {
			return err
		}
	}
}

// claim decides what a call for subject and the group set hashed in hash
// does: wait for the sync already running for subject (lead false), lead a
// sync it has just registered (lead true), or nothing (a nil call) when the
// subject's last sync is for hash and fresh. A running sync is checked first
// because it is about to replace the cached entry.
func (s *IdentitySync) claim(subject, hash string) (call *syncCall, lead bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if running, ok := s.inflight[subject]; ok {
		return running, false
	}
	if s.fresh(subject, hash) {
		return nil, false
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

func (s *IdentitySync) finish(subject string, call *syncCall) {
	s.mu.Lock()
	delete(s.inflight, subject)
	if call.err == nil {
		s.remember(subject, call.groups)
	} else {
		delete(s.synced, subject)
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

// fresh reports whether subject's last sync was for the group set hashed in
// hash and is within the TTL. An expired entry is dropped; one for another
// group set stays until the sync that replaces it finishes. The caller holds
// s.mu.
func (s *IdentitySync) fresh(subject, hash string) bool {
	entry, ok := s.synced[subject]
	if !ok {
		return false
	}
	if !s.now().Before(entry.expiry) {
		delete(s.synced, subject)
		return false
	}
	return entry.groups == hash
}

// remember records a success for subject, replacing its earlier entry. A new
// subject makes room first when the cache is full: expired entries go, then
// arbitrary ones. Dropping a live entry costs only a redundant, idempotent
// sync. The caller holds s.mu.
func (s *IdentitySync) remember(subject, hash string) {
	now := s.now()
	if _, ok := s.synced[subject]; !ok && len(s.synced) >= s.maxEntries {
		s.evict(now)
	}
	s.synced[subject] = syncEntry{groups: hash, expiry: now.Add(s.ttl)}
}

func (s *IdentitySync) evict(now time.Time) {
	for k, entry := range s.synced {
		if !now.Before(entry.expiry) {
			delete(s.synced, k)
		}
	}
	for k := range s.synced {
		if len(s.synced) < s.maxEntries {
			return
		}
		delete(s.synced, k)
	}
}

// reconcile reads the principal's state from the store and applies the diff.
// It reads the assignments fresh every time: a cached sync result is the
// only thing ever trusted, never a cached assignment list.
func (s *IdentitySync) reconcile(ctx context.Context, subject string, groups []string) error {
	if err := s.store.EnsurePrincipal(ctx, subject); err != nil {
		return fmt.Errorf("identity sync: ensure principal: %w", err)
	}
	managed, err := s.store.ManagedRoles(ctx)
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
