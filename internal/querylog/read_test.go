package querylog

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/allodium-co/dataplane/internal/pgtest"
)

// seeded is one row the read tests store. An empty id is a NULL query_id.
type seeded struct {
	id, user, warehouse, state, text string
	age                              time.Duration
}

// seedRows are two users' queries on two warehouses. Alice's texts hold a
// literal % and _ next to texts the unescaped pattern would also match, and
// four of her rows, plus one of Bob's, share one recorded_at, one of them
// with no query id, so pages split inside a tie.
var seedRows = []seeded{
	{"a-01", "alice", "wh-1", "FINISHED", "SELECT 'alice' AS one", time.Minute},
	{"a-02", "alice", "wh-2", "FAILED", "SELECT 100% FROM alice_t", 2 * time.Minute},
	{"a-03", "alice", "wh-1", "FINISHED", "SELECT 1000 FROM alice_t", 3 * time.Minute},
	{"a-04", "alice", "wh-1", "FINISHED", "SELECT a_b FROM alice_t", 4 * time.Minute},
	{"a-05", "alice", "wh-2", "FINISHED", "SELECT axb FROM alice_t", 5 * time.Minute},
	{"a-06", "alice", "wh-1", "FINISHED", "SELECT tie", 6 * time.Minute},
	{"a-07", "alice", "wh-1", "FINISHED", "SELECT tie", 6 * time.Minute},
	{"a-08", "alice", "wh-1", "FINISHED", "SELECT tie", 6 * time.Minute},
	{"", "alice", "wh-1", "FINISHED", "SELECT no_id", 6 * time.Minute},
	{"a-old", "alice", "wh-1", "FINISHED", "SELECT ancient", 10 * 24 * time.Hour},
	{"b-01", "bob", "wh-1", "FINISHED", "SELECT bob_secret FROM payroll", 90 * time.Second},
	{"b-02", "bob", "wh-2", "FAILED", "SELECT bob_secret FROM payroll_failed", 150 * time.Second},
	{"b-03", "bob", "wh-1", "FINISHED", "SELECT 100% FROM bob_t", 7 * time.Minute},
	{"b-04", "bob", "wh-1", "FINISHED", "SELECT tie", 6 * time.Minute},
}

// Default-window orders, newest first, a NULL query id as "".
var (
	aliceOrder = []string{"a-01", "a-02", "a-03", "a-04", "a-05", "a-08", "a-07", "a-06", ""}
	allOrder   = []string{"a-01", "b-01", "a-02", "b-02", "a-03", "a-04", "a-05", "b-04", "a-08", "a-07", "a-06", "", "b-03"}
)

// readStore is the store as the read Deployment sees it: installed by the
// real Setup, seeded by the writer, read through a pool logged in as
// query_log_reader with its own password. It returns the pool and the
// instant the rows' ages count back from. Setup runs as if 20 days ago, so
// partitions exist from that month on and every seeded row has one.
func readStore(t *testing.T) (*pgxpool.Pool, time.Time) {
	t.Helper()
	resetInstall(t)
	admin := pgtest.Admin(t)
	admin.Database = ""
	if _, err := Setup(t.Context(), admin, setupConfig(), time.Now().AddDate(0, 0, -20)); err != nil {
		t.Fatalf("setup: %v", err)
	}
	base := time.Now().UTC().Truncate(time.Millisecond)
	w := pgtest.MustConnect(t, WriterRole, writerPassword, Database)
	for _, r := range seedRows {
		var id any
		if r.id != "" {
			id = r.id
		}
		if _, err := w.Exec(t.Context(), `INSERT INTO query_log.records
  (recorded_at, query_id, user_name, warehouse_id, query_state, query_text) VALUES ($1, $2, $3, $4, $5, $6)`,
			base.Add(-r.age), id, r.user, r.warehouse, r.state, r.text); err != nil {
			t.Fatalf("seed %s: %v", r.id, err)
		}
	}
	return pool(t, pgtest.Config(t, ReaderRole, readerPassword, Database)), base
}

// recordedAt is the seeded row id's recorded_at.
func recordedAt(t *testing.T, base time.Time, id string) time.Time {
	t.Helper()
	for _, r := range seedRows {
		if r.id == id {
			return base.Add(-r.age)
		}
	}
	t.Fatalf("no seeded row %q", id)
	return time.Time{}
}

func TestEscapeLike(t *testing.T) {
	for in, want := range map[string]string{
		"plain":   "plain",
		"100%":    `100\%`,
		"a_b":     `a\_b`,
		`c:\temp`: `c:\\temp`,
		`\%_`:     `\\\%\_`,
		"":        "",
		"日本語_%":   `日本語\_\%`,
	} {
		if got := escapeLike(in); got != want {
			t.Errorf("escapeLike(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCursorRoundTrip(t *testing.T) {
	for _, c := range []Cursor{
		{RecordedAt: time.Date(2026, 11, 29, 10, 0, 0, 123456000, time.UTC), QueryID: "20261129_100000_00001_abcde"},
		{RecordedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), QueryID: ""},
	} {
		got, err := decodeCursor(encodeCursor(c))
		if err != nil || !got.RecordedAt.Equal(c.RecordedAt) || got.QueryID != c.QueryID {
			t.Errorf("round trip of %+v = %+v, %v", c, got, err)
		}
	}
}

func TestDecodeCursorRefusesWhatItDidNotWrite(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, s := range map[string]string{
		"not base64url":     "!!!",
		"padded base64":     base64.URLEncoding.EncodeToString([]byte(`{"r":"2026-11-29T10:00:00Z","q":"xy"}`)),
		"not JSON":          enc("not json"),
		"JSON array":        enc(`["2026-11-29T10:00:00Z","x"]`),
		"no time":           enc(`{"q":"x"}`),
		"no query id":       enc(`{"r":"2026-11-29T10:00:00Z"}`),
		"null time":         enc(`{"r":null,"q":"x"}`),
		"time not RFC 3339": enc(`{"r":"yesterday","q":"x"}`),
		"unknown key":       enc(`{"r":"2026-11-29T10:00:00Z","q":"x","user":"bob"}`),
		"trailing value":    enc(`{"r":"2026-11-29T10:00:00Z","q":"x"}{}`),
		"NUL in query id":   enc(`{"r":"2026-11-29T10:00:00Z","q":"a\u0000b"}`),
		"too long":          enc(`{"r":"2026-11-29T10:00:00Z","q":"` + strings.Repeat("x", maxCursorBytes) + `"}`),
		"empty":             "",
	} {
		if _, err := decodeCursor(s); !errors.Is(err, errBadCursor) {
			t.Errorf("%s: err = %v, want errBadCursor", name, err)
		}
	}
}

// Every filter is a bind argument; the SQL text never holds a value from
// the request, and the own scope's condition is there whatever the filter.
func TestBuildQuery(t *testing.T) {
	from := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	after := &Cursor{RecordedAt: to.Add(-time.Hour), QueryID: "q-9"}
	every := Filter{User: "bob'; DROP TABLE x; --", Subject: "sub-bob", Warehouse: "wh-1", State: "FAILED", Text: "100%_",
		From: from, To: to, Limit: 50, After: after}
	const cols = "SELECT " + selectColumns + " FROM query_log.records WHERE "
	const order = " ORDER BY recorded_at DESC, coalesce(query_id, '') DESC LIMIT "
	// A row with a subject is the caller's by its subject alone; one recorded
	// without a subject holds the caller's sub as its user name.
	const ownedByAlice = "(user_id = $3 OR (user_id IS NULL AND user_name = $3))"
	for _, tc := range []struct {
		name     string
		scope    Scope
		filter   Filter
		wantSQL  string
		wantArgs []any
	}{
		{
			name:     "own, no filter",
			scope:    Scope{Subject: "alice"},
			filter:   Filter{From: from, To: to, Limit: 10},
			wantSQL:  cols + "recorded_at >= $1 AND recorded_at < $2 AND " + ownedByAlice + order + "$4",
			wantArgs: []any{from, to, "alice", 11},
		},
		{
			name:     "all, no filter",
			scope:    Scope{All: true, Subject: "admin"},
			filter:   Filter{From: from, To: to, Limit: 10},
			wantSQL:  cols + "recorded_at >= $1 AND recorded_at < $2" + order + "$3",
			wantArgs: []any{from, to, 11},
		},
		{
			name:   "own, every filter",
			scope:  Scope{Subject: "alice"},
			filter: every,
			wantSQL: cols + "recorded_at >= $1 AND recorded_at < $2 AND " + ownedByAlice +
				" AND (user_name = $4 OR user_id = $4) AND (user_id = $5 OR (user_id IS NULL AND user_name = $5))" +
				" AND warehouse_id = $6 AND query_state = $7 AND query_text ILIKE $8 ESCAPE '\\'" +
				" AND (recorded_at, coalesce(query_id, '')) < ($9, $10)" + order + "$11",
			wantArgs: []any{from, to, "alice", "bob'; DROP TABLE x; --", "sub-bob", "wh-1", "FAILED", `%100\%\_%`,
				after.RecordedAt, "q-9", 51},
		},
		{
			name:     "all, the subject filter",
			scope:    Scope{All: true, Subject: "admin"},
			filter:   Filter{Subject: "admin", From: from, To: to, Limit: 10},
			wantSQL:  cols + "recorded_at >= $1 AND recorded_at < $2 AND (user_id = $3 OR (user_id IS NULL AND user_name = $3))" + order + "$4",
			wantArgs: []any{from, to, "admin", 11},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sql, args, err := buildQuery(tc.scope, tc.filter)
			if err != nil {
				t.Fatal(err)
			}
			if sql != tc.wantSQL {
				t.Errorf("sql:\n got %s\nwant %s", sql, tc.wantSQL)
			}
			if !reflect.DeepEqual(args, tc.wantArgs) {
				t.Errorf("args:\n got %#v\nwant %#v", args, tc.wantArgs)
			}
		})
	}
}

// A scope naming no one is never run as "everyone".
func TestReaderRefusesAnEmptyScope(t *testing.T) {
	_, err := NewReader(nil).Queries(t.Context(), Scope{}, Filter{Limit: 1})
	if !errors.Is(err, errNoScope) {
		t.Fatalf("err = %v, want errNoScope", err)
	}
}

func TestPageOf(t *testing.T) {
	at := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	id := func(s string) *string { return &s }
	recs := []QueryRecord{
		{QueryID: id("q-3"), RecordedAt: at},
		{QueryID: nil, RecordedAt: at.Add(-time.Second)},
		{QueryID: id("q-1"), RecordedAt: at.Add(-2 * time.Second)},
	}
	if p := pageOf(Scope{Subject: "alice"}, nil, 5); p.Scope != "own" || p.Queries == nil || len(p.Queries) != 0 || p.NextCursor != "" {
		t.Errorf("empty page = %+v, want own, [] and no cursor", p)
	}
	if p := pageOf(Scope{All: true}, recs, 3); len(p.Queries) != 3 || p.NextCursor != "" || p.Scope != "all" {
		t.Errorf("exact page = %+v, want 3 rows and no cursor", p)
	}
	p := pageOf(Scope{All: true}, recs, 2)
	c, err := decodeCursor(p.NextCursor)
	if len(p.Queries) != 2 || err != nil || !c.RecordedAt.Equal(at.Add(-time.Second)) || c.QueryID != "" {
		t.Errorf("short page = %d rows, cursor %+v, %v; want 2 rows ending at the NULL id", len(p.Queries), c, err)
	}
}

// probingBeginner records what the server says of the transaction each
// read runs in, just before its SELECT.
type probingBeginner struct {
	db                ReadTxBeginner
	timeout, readOnly string
}

func (p *probingBeginner) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	tx, err := p.db.BeginTx(ctx, opts)
	return &probingTx{Tx: tx, p: p}, err
}

type probingTx struct {
	pgx.Tx
	p *probingBeginner
}

func (t *probingTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	err := t.Tx.QueryRow(ctx, "SELECT current_setting('statement_timeout'), current_setting('transaction_read_only')").
		Scan(&t.p.timeout, &t.p.readOnly)
	if err != nil {
		return nil, err
	}
	return t.Tx.Query(ctx, sql, args...)
}

// Every read is bounded by the server and cannot write, whatever role runs
// it.
func TestReaderRunsReadOnlyUnderATimeout(t *testing.T) {
	db, base := readStore(t)
	probe := &probingBeginner{db: db}
	page, err := NewReader(probe).Queries(t.Context(), Scope{Subject: "alice"},
		Filter{From: base.Add(-time.Hour), To: base, Limit: 1})
	if err != nil || len(page.Queries) != 1 {
		t.Fatalf("Queries = %+v, %v", page, err)
	}
	if probe.timeout != "10s" || probe.readOnly != "on" {
		t.Errorf("statement_timeout %q, transaction_read_only %q; want 10s and on", probe.timeout, probe.readOnly)
	}
}

// The subject parameter is the Subject filter, taken once and checked like
// every text filter; it never changes the scope.
func TestParseFilterSubject(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	f, bad := parseFilter("subject=2f0c5c1e-alice&user=alice%40acme.test", now)
	if bad != nil || f.Subject != "2f0c5c1e-alice" || f.User != "alice@acme.test" {
		t.Errorf("parseFilter = %+v, %+v; want subject 2f0c5c1e-alice and user alice@acme.test", f, bad)
	}
	for name, raw := range map[string]string{
		"twice":     "subject=a&subject=a",
		"empty":     "subject=",
		"too long":  "subject=" + strings.Repeat("x", maxFilterBytes+1),
		"NUL":       "subject=a%00b",
		"not UTF-8": "subject=%FF",
	} {
		if _, bad := parseFilter(raw, now); bad == nil || bad.name != "subject" {
			t.Errorf("%s: parseFilter refused %+v, want the subject parameter", name, bad)
		}
	}
}
