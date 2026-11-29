package app

import (
	"sync"
	"time"
)

const (
	// ToolActivityRetention is how long a tool session's last activity is
	// kept. It outlasts the longest idle timeout the agent can be set to,
	// eight hours, so a session the agent may still be timing is never
	// forgotten while it is idle; one older than that has been stopped or
	// is about to be.
	ToolActivityRetention = 9 * time.Hour
	// toolActivityMaxEntries caps the sessions remembered, so a stream of
	// requests naming ever new session IDs cannot grow the gateway's memory
	// without bound. It is far above the tool sessions one data plane runs
	// at once.
	toolActivityMaxEntries = 4096
)

// ActivityRecorder remembers, per tool session ID, the last time a request
// to the session's hosts was admitted. It is in memory and per replica:
// each gateway replica sees only the requests Envoy sent it, and a reader
// takes the latest time across replicas. It is safe for concurrent use.
type ActivityRecorder struct {
	retention  time.Duration
	maxEntries int

	mu   sync.Mutex
	last map[string]time.Time
}

// NewActivityRecorder returns a recorder that keeps an entry for retention
// and at most maxEntries entries.
func NewActivityRecorder(retention time.Duration, maxEntries int) *ActivityRecorder {
	return &ActivityRecorder{retention: retention, maxEntries: maxEntries, last: map[string]time.Time{}}
}

// Record notes activity on sessionID at t, keeping the latest time seen
// for it. A new session ID on a full recorder first drops the entries
// expired at t and, if none were, the oldest one: the session least likely
// to still be running.
func (r *ActivityRecorder) Record(sessionID string, t time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prev, ok := r.last[sessionID]
	if ok {
		if t.After(prev) {
			r.last[sessionID] = t
		}
		return
	}
	if len(r.last) >= r.maxEntries {
		r.makeRoom(t)
	}
	r.last[sessionID] = t
}

// makeRoom frees at least one entry. The caller holds mu.
func (r *ActivityRecorder) makeRoom(now time.Time) {
	r.pruneExpired(now)
	if len(r.last) < r.maxEntries {
		return
	}
	r.evictOldest()
}

// pruneExpired drops every entry older than the retention at now. The
// caller holds mu.
func (r *ActivityRecorder) pruneExpired(now time.Time) {
	for id, t := range r.last {
		if r.expired(t, now) {
			delete(r.last, id)
		}
	}
}

// evictOldest drops the entry with the earliest time. The caller holds mu.
func (r *ActivityRecorder) evictOldest() {
	var oldestID string
	var oldest time.Time
	for id, t := range r.last {
		if oldestID == "" || t.Before(oldest) {
			oldestID, oldest = id, t
		}
	}
	delete(r.last, oldestID)
}

func (r *ActivityRecorder) expired(t, now time.Time) bool {
	return now.Sub(t) > r.retention
}

// Snapshot returns each remembered session's last activity at now, in Unix
// seconds, dropping the entries that have expired. The map is the
// caller's and never nil.
func (r *ActivityRecorder) Snapshot(now time.Time) map[string]int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneExpired(now)
	out := make(map[string]int64, len(r.last))
	for id, t := range r.last {
		out[id] = t.Unix()
	}
	return out
}
