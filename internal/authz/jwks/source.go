// Package jwks is the auth gateway's key source: the issuer's public signing
// keys, either pinned in configuration (static) or fetched from the issuer's
// jwks_uri and cached (live). It implements app.KeySource and
// app.KeyRefresher.
package jwks

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	// fetchTimeout bounds one jwks_uri fetch, connect to last byte. A request
	// waiting on a first fetch waits at most this long.
	fetchTimeout = 5 * time.Second
	// maxBodyBytes caps the jwks_uri response. A real key set is a few KiB;
	// the cap stops a misbehaving endpoint from exhausting the sidecar's
	// memory.
	maxBodyBytes = 1 << 20
	// cacheTTL is how long a fetched set is used before it is refetched. A
	// key the issuer publishes in between is picked up sooner, by
	// RefreshKeySet, once a token signed with it arrives.
	cacheTTL = 5 * time.Minute
	// maxStale is how long the last good set keeps being served while every
	// refetch fails. Past it the source errors and the checker denies with
	// 503 (fail closed): a key revoked at the issuer must stop verifying
	// eventually, even if the issuer is unreachable.
	maxStale = time.Hour
	// retryInterval is both how often the background loop checks the cache
	// and how long after a failed fetch the next one may start, so an
	// unreachable issuer gets one attempt per interval rather than one per
	// request.
	retryInterval = 15 * time.Second
	// forcedRefreshInterval is the least time between two fetches forced by
	// RefreshKeySet, across all callers. A forced fetch is triggered by a
	// token whose kid is unknown, which any client can send, so this caps
	// what made-up kids can cost the issuer at one fetch per interval, while
	// a key the issuer rotates in is picked up within the interval instead
	// of cacheTTL.
	forcedRefreshInterval = 30 * time.Second
)

// Source supplies the issuer's public signing keys. Build one with NewStatic
// or NewLive; the zero value is not usable.
type Source struct {
	// static is the pinned set; nil in live mode.
	static *jose.JSONWebKeySet

	uri    string
	client *http.Client
	now    func() time.Time
	poll   time.Duration

	// cached is the last good fetch; nil until the first one succeeds. It is
	// read without the lock so requests never wait while the set is fresh.
	cached atomic.Pointer[snapshot]
	// mu serialises fetches: at most one is in flight at any time.
	mu sync.Mutex
	// failedAt is when the last fetch failed; guarded by mu.
	failedAt time.Time
	// forcedAt is when RefreshKeySet last fetched; guarded by mu.
	forcedAt time.Time

	keySetChanges  atomic.Uint64
	publishedKeys  atomic.Int64
	lastChangeUnix atomic.Int64
}

type snapshot struct {
	set       jose.JSONWebKeySet
	fetchedAt time.Time
}

// NewStatic returns a Source serving the key set in raw: a JWKS document
// ({"keys":[…]}) or a bare array of keys. It fails when no public
// asymmetric key remains after filtering.
func NewStatic(raw string) (*Source, error) {
	set, err := Parse([]byte(raw))
	if err != nil {
		return nil, err
	}
	return &Source{static: &set}, nil
}

// NewLive returns a Source that fetches uri with client and caches the
// result. uri must be https. client should come from NewHTTPClient; a nil
// now defaults to time.Now. Call Start to fetch in the background before the
// first request needs the keys.
func NewLive(uri string, client *http.Client, now func() time.Time) (*Source, error) {
	if err := ValidateURI(uri); err != nil {
		return nil, err
	}
	if client == nil {
		return nil, errors.New("jwks: an http client is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Source{uri: uri, client: client, now: now, poll: retryInterval}, nil
}

// ValidateURI accepts only an absolute https URI. The keys decide which
// tokens are trusted, so fetching them over plain http would let anyone on
// the path mint valid tokens.
func ValidateURI(uri string) error {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("jwks: uri %q must be an absolute https:// URL", uri)
	}
	return nil
}

// NewHTTPClient returns the client for live fetches. A non-empty caPEM is
// added to the system roots, so an issuer behind a private CA or a
// TLS-intercepting proxy is trusted without dropping the publicly trusted
// CAs; empty caPEM keeps the system roots alone.
func NewHTTPClient(caPEM []byte) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool, err := systemPlus(caPEM)
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool
	}
	return newTLSHTTPClient(tlsCfg), nil
}

func NewPrivateCAHTTPClient(caPEM []byte) (*http.Client, error) {
	pool, err := privateOnly(caPEM)
	if err != nil {
		return nil, err
	}
	return newTLSHTTPClient(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}), nil
}

func newTLSHTTPClient(tlsCfg *tls.Config) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg
	return &http.Client{Timeout: fetchTimeout, Transport: transport}
}

// Start runs the background refresh until ctx is done: one fetch now, then
// a cache check every retryInterval. The first fetch is not on the start-up
// path, so an issuer that is briefly unreachable makes the gateway unready
// instead of crash-looping. A static Source has nothing to refresh.
func (s *Source) Start(ctx context.Context) {
	if s.static != nil {
		return
	}
	go s.loop(ctx)
}

func (s *Source) loop(ctx context.Context) {
	ticker := time.NewTicker(s.poll)
	defer ticker.Stop()
	for {
		_, _ = s.KeySet(ctx) // failures are logged by refresh
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Ready reports whether the source holds a usable set: always for static,
// and for live a set fetched less than maxStale ago.
func (s *Source) Ready() bool {
	if s.static != nil {
		return true
	}
	return s.cached.Load().usable(s.now())
}

// KeySet returns the current set. A live source refetches once the cached
// set is older than cacheTTL; while it refetches, or when the refetch fails,
// other callers get the previous set until it is maxStale old.
func (s *Source) KeySet(ctx context.Context) (jose.JSONWebKeySet, error) {
	if s.static != nil {
		return *s.static, nil
	}
	if c := s.cached.Load(); c.fresh(s.now()) {
		return c.set, nil
	}
	return s.refresh(ctx)
}

// RefreshKeySet returns a newly fetched set even while the cached one is
// fresh, for a token whose kid the cached set lacks. Forced fetches are
// rate-limited to one per forcedRefreshInterval across all callers and
// respect the failure backoff; when one is not allowed, RefreshKeySet
// behaves like KeySet. A fetch that fails falls back to the cached set while
// it is usable, so the token is denied for its signature rather than for an
// outage. A static Source has nothing to refresh and returns its pinned set.
func (s *Source) RefreshKeySet(ctx context.Context) (jose.JSONWebKeySet, error) {
	if s.static != nil {
		return *s.static, nil
	}
	c := s.cached.Load()
	if !s.lock(c) {
		return c.set, nil
	}
	defer s.mu.Unlock()
	return s.forceLocked(ctx, c)
}

// refresh fetches under mu when the cached set is stale.
func (s *Source) refresh(ctx context.Context) (jose.JSONWebKeySet, error) {
	c := s.cached.Load()
	if !s.lock(c) {
		return c.set, nil
	}
	defer s.mu.Unlock()
	return s.refreshLocked(ctx)
}

// lock takes mu for a fetch and reports whether it did. A caller that
// already has a usable set c to fall back on does not queue behind a fetch
// in flight: it gets false and serves c. Only a caller with nothing usable
// waits for the fetch.
func (s *Source) lock(c *snapshot) bool {
	if c.usable(s.now()) {
		return s.mu.TryLock()
	}
	s.mu.Lock()
	return true
}

func (s *Source) refreshLocked(ctx context.Context) (jose.JSONWebKeySet, error) {
	now := s.now()
	c := s.cached.Load()
	if c.fresh(now) {
		return c.set, nil // another caller refreshed while this one waited
	}
	return s.fetchLocked(ctx, c, now)
}

// forceLocked fetches regardless of freshness. It does not when another
// caller stored a set after this one read seen, since that set is already
// newer than the one the caller is retrying; and it falls back to the
// ordinary TTL refresh when a forced fetch ran within forcedRefreshInterval
// or the last fetch failed within retryInterval.
func (s *Source) forceLocked(ctx context.Context, seen *snapshot) (jose.JSONWebKeySet, error) {
	if c := s.cached.Load(); c != seen {
		return c.set, nil // another caller fetched while this one waited
	}
	now := s.now()
	if s.inBackoff(now) || s.forcedRecently(now) {
		return s.refreshLocked(ctx)
	}
	s.forcedAt = now
	return s.fetchLocked(ctx, seen, now)
}

func (s *Source) forcedRecently(now time.Time) bool {
	return !s.forcedAt.IsZero() && now.Sub(s.forcedAt) < forcedRefreshInterval
}

func (s *Source) inBackoff(now time.Time) bool {
	return !s.failedAt.IsZero() && now.Sub(s.failedAt) < retryInterval
}

// fetchLocked fetches unless the failure backoff applies, and stores a good
// result. On failure it serves c while c is usable.
func (s *Source) fetchLocked(ctx context.Context, c *snapshot, now time.Time) (jose.JSONWebKeySet, error) {
	if s.inBackoff(now) {
		return c.fallback(now, errors.New("jwks: issuer key set fetch failed recently"))
	}
	set, err := s.fetch(ctx)
	if err != nil {
		s.failedAt = now
		slog.WarnContext(ctx, "jwks: fetch failed", "uri", s.uri, "err", err, "serving_stale", c.usable(now))
		return c.fallback(now, err)
	}
	s.failedAt = time.Time{}
	s.recordKeySet(ctx, c, set, now)
	s.cached.Store(&snapshot{set: set, fetchedAt: now})
	return set, nil
}

func (s *Source) KeySetChanges() uint64 {
	return s.keySetChanges.Load()
}

func (s *Source) WriteMetrics(w io.Writer, prefix string) {
	_, _ = fmt.Fprintf(w,
		"# HELP %s_keyset_changes_total Number of issuer JWKS key set changes observed.\n"+
			"# TYPE %s_keyset_changes_total counter\n"+
			"%s_keyset_changes_total %d\n"+
			"# HELP %s_keys Number of usable public signing keys currently cached.\n"+
			"# TYPE %s_keys gauge\n"+
			"%s_keys %d\n"+
			"# HELP %s_last_change_timestamp_seconds Unix timestamp of the last observed JWKS key set change.\n"+
			"# TYPE %s_last_change_timestamp_seconds gauge\n"+
			"%s_last_change_timestamp_seconds %d\n",
		prefix, prefix, prefix, s.keySetChanges.Load(),
		prefix, prefix, prefix, s.publishedKeys.Load(),
		prefix, prefix, prefix, s.lastChangeUnix.Load(),
	)
}

type keySetDiff struct {
	added     []string
	removed   []string
	changed   []string
	published []string
}

func (d keySetDiff) hasChanges() bool {
	return len(d.added) > 0 || len(d.removed) > 0 || len(d.changed) > 0
}

func (s *Source) recordKeySet(ctx context.Context, prev *snapshot, next jose.JSONWebKeySet, now time.Time) {
	s.publishedKeys.Store(int64(len(next.Keys)))
	if prev == nil {
		return
	}
	diff := diffKeySets(prev.set, next)
	if !diff.hasChanges() {
		return
	}
	s.keySetChanges.Add(1)
	s.lastChangeUnix.Store(now.Unix())
	slog.WarnContext(ctx, "jwks: issuer key set changed",
		"uri", s.uri,
		"added_kids", diff.added,
		"removed_kids", diff.removed,
		"changed_kids", diff.changed,
		"published_kids", diff.published,
	)
}

func diffKeySets(prev, next jose.JSONWebKeySet) keySetDiff {
	oldFP := keyFingerprints(prev)
	newFP := keyFingerprints(next)
	var d keySetDiff
	for kid, fp := range newFP {
		d.published = append(d.published, kid)
		prevFP, existed := oldFP[kid]
		if !existed {
			d.added = append(d.added, kid)
		} else if prevFP != fp {
			d.changed = append(d.changed, kid)
		}
	}
	for kid := range oldFP {
		if _, exists := newFP[kid]; !exists {
			d.removed = append(d.removed, kid)
		}
	}
	slices.Sort(d.added)
	slices.Sort(d.removed)
	slices.Sort(d.changed)
	slices.Sort(d.published)
	return d
}

func keyFingerprints(set jose.JSONWebKeySet) map[string]string {
	out := make(map[string]string, len(set.Keys))
	for _, k := range set.Keys {
		fp := keyThumbprint(k)
		id := k.KeyID
		if id == "" {
			id = fp
		}
		out[id] = fp
	}
	return out
}

func keyThumbprint(k jose.JSONWebKey) string {
	sum, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(sum)
}

// fetch GETs the key set. It runs detached from the caller's cancellation,
// bounded by fetchTimeout instead, so a request that gives up does not fail
// the fetch every other waiter is relying on.
func (s *Source) fetch(ctx context.Context) (jose.JSONWebKeySet, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.uri, http.NoBody)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("jwks: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json, application/jwk-set+json")
	resp, err := s.client.Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("jwks: fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return jose.JSONWebKeySet{}, fmt.Errorf("jwks: fetch: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("jwks: read: %w", err)
	}
	if len(body) > maxBodyBytes {
		return jose.JSONWebKeySet{}, fmt.Errorf("jwks: response exceeds %d bytes", maxBodyBytes)
	}
	return Parse(body)
}

func (c *snapshot) fresh(now time.Time) bool {
	return c != nil && now.Sub(c.fetchedAt) < cacheTTL
}

func (c *snapshot) usable(now time.Time) bool {
	return c != nil && now.Sub(c.fetchedAt) < maxStale
}

// fallback serves the cached set while it is usable, else err.
func (c *snapshot) fallback(now time.Time, err error) (jose.JSONWebKeySet, error) {
	if c.usable(now) {
		return c.set, nil
	}
	return jose.JSONWebKeySet{}, err
}

// Parse decodes a JWKS document or a bare key array and keeps only public
// asymmetric keys. Each key is decoded on its own, so one key of a type this
// gateway cannot use does not discard the rest of the set. It fails when
// nothing usable remains: an empty set would deny every request while
// looking healthy.
func Parse(raw []byte) (jose.JSONWebKeySet, error) {
	entries, err := splitKeys(raw)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	var set jose.JSONWebKeySet
	for _, e := range entries {
		var k jose.JSONWebKey
		if json.Unmarshal(e, &k) == nil && usableKey(k) {
			set.Keys = append(set.Keys, k)
		}
	}
	if len(set.Keys) == 0 {
		return jose.JSONWebKeySet{}, errors.New("jwks: no public asymmetric signing key in the key set")
	}
	return set, nil
}

// splitKeys accepts a full JWKS document or a bare array, the two shapes
// onboarding may deliver.
func splitKeys(raw []byte) ([]json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(raw))
	var entries []json.RawMessage
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &entries); err != nil {
			return nil, fmt.Errorf("jwks: invalid key array: %w", err)
		}
		return entries, nil
	}
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil, fmt.Errorf("jwks: invalid key set document: %w", err)
	}
	return doc.Keys, nil
}

// usableKey keeps public RSA, EC and Ed25519 signing keys. Symmetric keys
// are dropped because a shared secret has no place in a published set, and
// private keys because a set carrying one is misconfigured and must not be
// trusted silently. Encryption keys never verify a signature.
func usableKey(k jose.JSONWebKey) bool {
	if k.Use == "enc" || !k.Valid() {
		return false
	}
	switch k.Key.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
		return true
	default:
		return false
	}
}
