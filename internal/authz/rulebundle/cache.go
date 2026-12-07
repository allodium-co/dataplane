package rulebundle

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/allodium-co/dataplane/internal/authz/rulestore"
)

// The refresher's defaults. Every replica reads the store at most once per
// DefaultPoll, however many sidecars poll it, so a saved rule reaches the
// warehouses within about a second plus the sidecars' own delay. Every
// DefaultReissue it issues the bundle afresh, valid for DefaultValidity: a
// sidecar that has not heard from a replica for DefaultValidity holds rules
// that may have changed since, and its policy refuses the tables they
// cover. DefaultValidity is three reissues, so one or two missed polls do
// not refuse anything.
const (
	DefaultPoll         = time.Second
	DefaultReissue      = 20 * time.Second
	DefaultValidity     = 60 * time.Second
	DefaultQueryTimeout = 10 * time.Second
	// errorLogInterval spaces the refresher's store-failure logs, so a
	// Postgres outage logs once a minute rather than once a second.
	errorLogInterval = time.Minute
)

// Source returns every stored rule of a catalog. *rulestore.Store satisfies
// it.
type Source interface {
	ListCatalog(ctx context.Context, catalog string) ([]rulestore.Record, error)
}

// CacheConfig configures a Cache. Zero durations, and a nil Now or Log,
// take the defaults.
type CacheConfig struct {
	Source  Source
	Catalog string
	// SaltKey is the catalog's key for the sha-256-query-local mask, from
	// the SaltKey function.
	SaltKey string

	Poll         time.Duration
	Reissue      time.Duration
	Validity     time.Duration
	QueryTimeout time.Duration
	Now          func() time.Time
	Log          *slog.Logger
}

// snapshot is one issued bundle: never changed once published.
type snapshot struct {
	revision string
	etag     string
	body     []byte
}

// Cache holds the catalog's current bundle, rebuilt by Run from the store.
// Requests read it and never the store, so the store's load does not grow
// with the number of warehouses, and a store outage serves the last good
// bundle until it expires in the sidecars.
type Cache struct {
	cfg CacheConfig

	mu      sync.Mutex
	cur     *snapshot
	changed chan struct{} // closed and replaced when cur changes
	// stopped is closed when Run returns: no bundle will follow, so held
	// long polls are answered rather than kept from a server's shutdown.
	stopped chan struct{}

	// Run's own state; nothing else touches it.
	inputs     [sha256.Size]byte
	issued     time.Time
	validUntil time.Time
	lastErrLog time.Time

	failures atomic.Uint64
}

// NewCache returns a Cache that holds no bundle until Run first reads the
// store.
func NewCache(cfg CacheConfig) *Cache {
	cfg.Poll = orDefault(cfg.Poll, DefaultPoll)
	cfg.Reissue = orDefault(cfg.Reissue, DefaultReissue)
	cfg.Validity = orDefault(cfg.Validity, DefaultValidity)
	cfg.QueryTimeout = orDefault(cfg.QueryTimeout, DefaultQueryTimeout)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Cache{cfg: cfg, changed: make(chan struct{}), stopped: make(chan struct{})}
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// Run reads the store at once and then every Poll, until ctx is done. It is
// called once.
func (c *Cache) Run(ctx context.Context) {
	defer close(c.stopped)
	tick := time.NewTicker(c.cfg.Poll)
	defer tick.Stop()
	for {
		c.refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Failures is how many store reads have failed since the Cache was made.
func (c *Cache) Failures() uint64 {
	return c.failures.Load()
}

// current is the bundle being served, nil before the first good read, and
// a channel closed when it is replaced.
func (c *Cache) current() (*snapshot, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur, c.changed
}

// refresh reads the store once and publishes a new bundle when the rules
// changed or the bundle is due to be reissued. A failed read changes
// nothing, not even the validity: a bundle is never vouched for longer
// than its rules were last read.
func (c *Cache) refresh(ctx context.Context) {
	qctx, cancel := context.WithTimeout(ctx, c.cfg.QueryTimeout)
	defer cancel()
	recs, err := c.cfg.Source.ListCatalog(qctx, c.cfg.Catalog)
	switch {
	case ctx.Err() != nil:
		// Shutting down: a read cut short is not the store's failure.
	case err != nil:
		c.failed(err)
	default:
		c.update(recs, c.cfg.Now())
	}
}

// failed counts a failed store read and logs it, at most once per
// errorLogInterval.
func (c *Cache) failed(err error) {
	n := c.failures.Add(1)
	now := c.cfg.Now()
	if !c.lastErrLog.IsZero() && now.Sub(c.lastErrLog) < errorLogInterval {
		return
	}
	c.lastErrLog = now
	c.cfg.Log.Warn("authz: the rule store failed; serving the last good rule bundle",
		"err", err, "failures", n, "have_bundle", c.has())
}

func (c *Cache) has() bool {
	cur, _ := c.current()
	return cur != nil
}

// update builds and publishes the bundle for recs when they differ from the
// last read or the bundle is due to be reissued at now.
func (c *Cache) update(recs []rulestore.Record, now time.Time) {
	inputs := fingerprint(recs)
	reissue := c.issued.IsZero() || now.Sub(c.issued) >= c.cfg.Reissue
	if !reissue && inputs == c.inputs {
		return
	}
	if reissue {
		c.issued, c.validUntil = now, now.Add(c.cfg.Validity)
	}
	if c.build(recs) {
		c.inputs = inputs
	}
}

// build publishes the bundle for recs unless it is the one served, and
// reports whether recs are now served; when not, the next read tries again.
func (c *Cache) build(recs []rulestore.Record) bool {
	doc := Build(recs, c.cfg.SaltKey, c.validUntil)
	if cur, _ := c.current(); cur != nil && cur.revision == doc.Revision {
		return true
	}
	body, err := Archive(doc)
	if err != nil {
		c.cfg.Log.Error("authz: the rule bundle cannot be archived", "err", err)
		return false
	}
	c.publish(&snapshot{revision: doc.Revision, etag: `"` + doc.Revision + `"`, body: body})
	return true
}

// fingerprint hashes what Build reads of recs, in ID order, each field
// length-prefixed so no two record sets hash alike by running fields
// together. Version and author stamps are left out: they change nothing
// the policy reads.
func fingerprint(recs []rulestore.Record) [sha256.Size]byte {
	h := sha256.New()
	field := func(s string) {
		_ = binary.Write(h, binary.BigEndian, uint64(len(s)))
		_, _ = io.WriteString(h, s)
	}
	for _, r := range sortedByID(recs) {
		field(r.ID)
		field(r.Catalog)
		field(strconv.Itoa(len(r.Namespace)))
		for _, n := range r.Namespace {
			field(n)
		}
		field(r.Table)
		field(r.Kind)
		field(string(r.Body))
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// publish makes s the bundle served and wakes every request waiting for a
// change.
func (c *Cache) publish(s *snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cur = s
	close(c.changed)
	c.changed = make(chan struct{})
}
