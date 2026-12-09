package app

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
	"time"
)

// IdentityStore is the catalog's record of principals and their principal
// role assignments.
//
// It exists only because Polaris authorizes nothing but principals stored in
// Polaris, through their principal-role assignments: the groups in a verified
// token grant nothing by themselves. Remove the sync and this port once
// Polaris authorizes principals from the token.
//
// An implementation needs Polaris's service_admin role, because Polaris has
// no narrower privilege for managing principals and their roles. Only roles
// the implementation reports from ManagedRoles, and CatalogAdminPrincipalRole,
// are ever assigned or revoked through it, and CreateManagedRole only ever
// creates managed roles; every other role and assignment is left as it is.
//
// Errors are logged, so they must not carry the store's own credential.
type IdentityStore interface {
	// EnsurePrincipal creates the principal if it is absent. A principal
	// that already exists is success.
	EnsurePrincipal(ctx context.Context, name string) error
	// ManagedRoles returns the names of the principal roles marked as
	// managed by the IdP. How a role is marked is the store's concern.
	ManagedRoles(ctx context.Context) ([]string, error)
	// CreateManagedRole creates principal role name, marked as managed and
	// with no grants, and reports whether it did. A role that already exists
	// is false when it is marked, and ErrRoleNotManaged when it is not; an
	// unmarked role is never marked by it.
	CreateManagedRole(ctx context.Context, name string) (bool, error)
	// AssignedRoles returns the names of every principal role assigned to
	// the principal, managed or not.
	AssignedRoles(ctx context.Context, principal string) ([]string, error)
	// AssignRole assigns role to principal. It is idempotent.
	AssignRole(ctx context.Context, principal, role string) error
	// RevokeRole revokes role from principal. It is idempotent: a role that
	// is not assigned is success.
	RevokeRole(ctx context.Context, principal, role string) error
}

// ErrRoleNotManaged is IdentityStore.CreateManagedRole's answer for a
// principal role that exists and is not marked as managed by the IdP.
var ErrRoleNotManaged = errors.New("identity sync: the principal role exists and is not managed")

// groupNamePattern and reservedGroupNames are the one rule for which IdP
// groups may stand for a principal role, applied by the identity sync and by
// the gateway's groups endpoint alike.
//
// The Polaris chart's OIDC principal-roles mapper filters the token's groups
// with a regular expression that must stay equal to this rule. Polaris turns
// each group the filter passes into a requested PRINCIPAL_ROLE:<group> and
// refuses the whole token when one of them is not granted, and the sync
// grants only the groups this rule passes. A group the filter passes and this
// rule rejects would lock its members out of the catalog; a group this rule
// passes and the filter drops would be assigned and never activated.
var groupNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// reservedGroupNames are the Polaris and chart principal roles the Polaris
// chart refuses as catalog.adminGroup. A group of one of these names would
// share that role's name, and so its grants; and the Polaris bootstrap deletes
// trino-catalog-reader wherever it finds it, which would take the group's
// role with it.
var reservedGroupNames = []string{"service_admin", "ALL", "trino-catalog-reader", "spark-catalog-writer"}

// ValidGroupName reports whether name may name an IdP group's principal
// role: the shape the data-plane module accepts for catalog_admin_group,
// and none of reservedGroupNames.
func ValidGroupName(name string) bool {
	return groupNamePattern.MatchString(name) && !slices.Contains(reservedGroupNames, name)
}

// CatalogAdminPrincipalRole is the principal role that holds the catalog's
// catalog_admin catalog role. The sync assigns it to exactly the principals
// whose token holds the platform's catalog admin role.
//
// The Polaris chart's bootstrap job creates the role under this name, and the
// chart's OIDC principal-roles mapper passes exactly this name from the
// token's allodium_roles claim; both must stay equal to it. The colon keeps
// it out of reach of groups: ValidGroupName rejects it, so no group, and no
// role the groups endpoint creates, can be or claim it. The bootstrap job
// marks it as a platform role, never as managed by the IdP, so ManagedRoles
// and the groups list never show it.
const CatalogAdminPrincipalRole = "catalog:admin"

// Identity is what a verified token says about its principal's principal
// roles.
type Identity struct {
	// Groups is the token's groups claim.
	Groups []string
	// CatalogAdmin is whether the token's allodium_roles claim holds the
	// platform's catalog admin role, and so whether the principal holds
	// CatalogAdminPrincipalRole. It comes from that claim alone, never from
	// Groups.
	CatalogAdmin bool
	// WorkspaceSession is whether the token is a signed-in user's workspace
	// token, whose roles are the user's whole set: its allodium_roles names
	// the workspace viewer role, which every such token carries, and it was
	// not minted for a notebook kernel. Only such a token's lack of the
	// catalog admin role says the user has lost it. A kernel's token carries
	// only what its client's scope lets through, and so says nothing about
	// the catalog admin role either way.
	WorkspaceSession bool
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
// and hold exactly the managed principal roles named by its groups, and makes
// every group that passes ValidGroupName such a role. It also makes the
// principal hold CatalogAdminPrincipalRole exactly while the user holds the
// platform's catalog admin role: assigned when the token's roles name it,
// revoked when a workspace session's token lacks it. Any other token, a
// notebook kernel's, leaves the assignment as it is: it requests no catalog
// admin role from Polaris, so the assignment is not active on its requests,
// and revoking would break the same user's concurrent browser requests,
// whose tokens do request it. The one exception
// is a token whose groups name CatalogAdminPrincipalRole, which Polaris reads
// as a request for it: that revokes, so a group of that name can never
// activate an assignment its member no longer holds. That role is never
// created by the sync; a store without it fails the sync of every token that
// holds the role.
//
// Polaris turns each group in a token into a requested principal role and
// answers 401 when any requested role is not assigned to the principal. So a
// group with no role is given one: the sync creates it, marked as managed and
// with no grants, which grants nothing until someone grants the role
// something. A group whose name belongs to a principal role that is not
// marked is never assigned, since that would hand the role's grants to
// whoever is in the group; the sync leaves it out and succeeds, and Polaris
// then refuses that user's token, which fails closed. Groups that fail
// ValidGroupName are ignored, as Polaris's mapper ignores them.
//
// Every sync reads the principal's assignments from the store and applies
// the diff; whether a subject is in sync is never cached. Roles that left
// the token are revoked, so a group's grants reach exactly its current
// members, and the gateway runs several replicas, each with its own
// IdentitySync: any of them can change a principal's assignments behind
// another's back, so no replica's memory of "this subject is in sync" can be
// trusted. The cost is one read of the assignments per synced request: each
// catalog request and each warehouse statement.
//
// Only facts that are safe when stale are cached per replica, for the TTL:
//   - principals known to exist, so EnsurePrincipal is skipped for them. Any
//     failed sync forgets its subject, so a principal deleted out of band is
//     recreated on the subject's next request.
//   - the managed-role list, with the roles this replica's syncs created or
//     found marked added to it. Any failed sync drops it. A stale list only
//     costs a redundant CreateManagedRole for a role marked elsewhere, or
//     keeps honouring a role just unmarked, for up to the TTL.
//
// Creating a group's role can race across replicas; the loser finds the role
// marked, which is the same outcome.
//
// Syncs of one subject on one replica never interleave. Across replicas they
// can: the same user sending two tokens with different groups, or one with
// the catalog admin role and one without, at the same moment to two replicas
// can briefly leave Polaris matching the other token, until that user's next
// request. That needs the user to have legitimately held both moments apart.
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
	// and until managedExpiry. Never modified once stored: adding a role
	// stores a new slice.
	managed       []string
	managedOK     bool
	managedExpiry time.Time
	// inflight holds the sync running for a subject. It is keyed by subject
	// alone, not by subject and identity, so two syncs of one principal never
	// interleave: one's read racing the other's writes could leave Polaris
	// matching neither token.
	inflight map[string]*syncCall
}

// syncCall is one sync in progress, for the identity hashed in identity. err
// is written before done is closed and read only after.
type syncCall struct {
	identity string
	done     chan struct{}
	err      error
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

// Sync brings subject's principal in line with id. After any error the next
// call tries again from the store.
//
// A call that finds a sync of the same subject running waits for it. It
// shares that sync's result when the identities are the same; otherwise it
// syncs its own identity once that sync is done, so the call that arrived
// last decides the assignments.
//
// Errors wrap the store's error but never name the subject or the groups.
func (s *IdentitySync) Sync(ctx context.Context, subject string, id Identity) error {
	if subject == "" {
		return errors.New("identity sync: subject is empty")
	}
	hash := identityHash(id)
	for {
		call, lead := s.claim(subject, hash)
		if lead {
			return s.lead(ctx, subject, call, id)
		}
		if call.identity == hash {
			return call.wait(ctx)
		}
		if err := call.settled(ctx); err != nil {
			return err
		}
	}
}

// claim returns the sync already running for subject (lead false), or
// registers a new one for the identity hashed in hash for the caller to
// lead (lead true).
func (s *IdentitySync) claim(subject, hash string) (call *syncCall, lead bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if running, ok := s.inflight[subject]; ok {
		return running, false
	}
	call = &syncCall{identity: hash, done: make(chan struct{})}
	s.inflight[subject] = call
	return call, true
}

// lead runs the sync for subject and publishes its result. The deferred
// finish runs even if the store panics, so waiters are never left blocked.
func (s *IdentitySync) lead(ctx context.Context, subject string, call *syncCall, id Identity) error {
	call.err = errors.New("identity sync: aborted")
	defer s.finish(subject, call)
	call.err = s.reconcile(ctx, subject, id)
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

// reconcile creates the roles id's groups lack, reads the principal's
// assignments from the store and applies the diff, CatalogAdminPrincipalRole
// included. The assignments are read fresh every time; only the principal's
// existence and the managed-role list may come from the caches.
func (s *IdentitySync) reconcile(ctx context.Context, subject string, id Identity) error {
	groups := slices.DeleteFunc(slices.Clone(id.Groups), func(g string) bool { return !ValidGroupName(g) })
	if err := s.ensurePrincipal(ctx, subject); err != nil {
		return fmt.Errorf("identity sync: ensure principal: %w", err)
	}
	managed, err := s.managedRoles(ctx)
	if err != nil {
		return fmt.Errorf("identity sync: list managed roles: %w", err)
	}
	managed, err = s.ensureGroupRoles(ctx, groups, managed)
	if err != nil {
		return fmt.Errorf("identity sync: create group role: %w", err)
	}
	assigned, err := s.store.AssignedRoles(ctx, subject)
	if err != nil {
		return fmt.Errorf("identity sync: list assigned roles: %w", err)
	}
	assign, revoke := roleChanges(groups, managed, assigned)
	adminAssign, adminRevoke := catalogAdminChange(id, assigned)
	return s.apply(ctx, subject, append(assign, adminAssign...), append(revoke, adminRevoke...))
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

// ensureGroupRoles creates a managed role for each of groups that has none
// in managed, and returns managed with every role it created or found marked
// added. A group whose role exists unmarked is left out, so it is never
// assigned. Any other store error is returned.
func (s *IdentitySync) ensureGroupRoles(ctx context.Context, groups, managed []string) ([]string, error) {
	var added []string
	for _, g := range missingRoles(groups, managed) {
		_, err := s.store.CreateManagedRole(ctx, g)
		if errors.Is(err, ErrRoleNotManaged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		added = append(added, g)
	}
	if len(added) == 0 {
		return managed, nil
	}
	s.addManaged(added)
	return append(slices.Clone(managed), added...), nil
}

// missingRoles is the sorted, de-duplicated groups not in managed.
func missingRoles(groups, managed []string) []string {
	return difference(setOf(groups), setOf(managed))
}

// addManaged adds names to the cached managed-role list, so later syncs on
// this replica treat them as managed without waiting for the TTL. A list
// dropped by a failed sync meanwhile stays dropped: the next sync reads it
// from the store, where the roles are.
func (s *IdentitySync) addManaged(names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.managedOK {
		return
	}
	merged := slices.Clone(s.managed)
	for _, n := range names {
		if !slices.Contains(merged, n) {
			merged = append(merged, n)
		}
	}
	s.managed = merged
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
// that name a managed role, current the managed roles assigned; a group whose
// role is not managed and an unmanaged assignment are both outside the diff, so
// a token can never grant or take away a role the IdP does not manage. Both
// results are sorted, for a deterministic order of writes.
//
// CatalogAdminPrincipalRole is outside this diff even if it were marked as
// managed: only catalogAdminChange decides it, so no group can.
func roleChanges(groups, managed, assigned []string) (assign, revoke []string) {
	isManaged := setOf(managed)
	delete(isManaged, CatalogAdminPrincipalRole)
	desired := setOf(filter(groups, isManaged))
	current := setOf(filter(assigned, isManaged))
	return difference(desired, current), difference(current, desired)
}

// catalogAdminChange is the diff for CatalogAdminPrincipalRole: desired when
// id holds the catalog admin role, current when it is among assigned, and no
// change at all when id does not decide it (see catalogAdminWanted).
func catalogAdminChange(id Identity, assigned []string) (assign, revoke []string) {
	desired, decided := catalogAdminWanted(id)
	if !decided {
		return nil, nil
	}
	current := slices.Contains(assigned, CatalogAdminPrincipalRole)
	switch {
	case desired && !current:
		return []string{CatalogAdminPrincipalRole}, nil
	case !desired && current:
		return nil, []string{CatalogAdminPrincipalRole}
	}
	return nil, nil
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

// catalogAdminWanted reports whether id's principal should hold
// CatalogAdminPrincipalRole, and whether id decides that at all. Roles that
// name the catalog admin role want it; a workspace session's roles without
// it do not. Otherwise only a group named like the role decides, against
// it: Polaris reads that group as a request for the role, which must not
// find a stale assignment. id.Groups is read unfiltered, since ValidGroupName rejects that
// name and Polaris's filter passes it.
func catalogAdminWanted(id Identity) (want, decided bool) {
	switch {
	case id.CatalogAdmin:
		return true, true
	case id.WorkspaceSession:
		return false, true
	case slices.Contains(id.Groups, CatalogAdminPrincipalRole):
		return false, true
	}
	return false, false
}

// identityHash identifies an Identity: groupsHash of its groups, prefixed
// with whether it is a workspace session's and holds the catalog admin role. Two
// identities that differ only in those hash apart, so concurrent syncs of
// them never share a result.
func identityHash(id Identity) string {
	return fmt.Sprintf("session=%t,catalog-admin=%t:%s", id.WorkspaceSession, id.CatalogAdmin, groupsHash(id.Groups))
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
