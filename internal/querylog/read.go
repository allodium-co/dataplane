package querylog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Read limits. A page is at most MaxLimit rows and a time window at most
// MaxWindow long, so one request reads a bounded slice of at most four
// monthly partitions.
const (
	DefaultLimit  = 50
	MaxLimit      = 500
	DefaultWindow = 7 * 24 * time.Hour
	MaxWindow     = 93 * 24 * time.Hour
)

// statementTimeout bounds every read on the server side, so a filter that
// scans more than expected is cancelled by Postgres instead of holding a
// connection; the client sees a 503.
const statementTimeout = "SET LOCAL statement_timeout = '10s'"

// Scope is whose queries a read may return. It is decided from the
// caller's verified token alone, never from the request's filters or
// cursor.
type Scope struct {
	// All is true only for a caller who reads every user's queries
	// (Caller.SeesAll).
	All bool
	// Subject is the caller's sub, which the query log records as each
	// query's user_id, and as its user_name on rows recorded before Trino
	// ran queries as the username. Unless All, every read has
	// ownedBy(Subject) ANDed in.
	Subject string
}

// name is the scope as the response states it.
func (s Scope) name() string {
	if s.All {
		return "all"
	}
	return "own"
}

// errNoScope is a read with neither All nor a subject. It is refused rather
// than run unscoped.
var errNoScope = errors.New("querylog: a read needs a subject or the all scope")

// Filter narrows a read. Empty strings and a nil After mean no filter on
// that column. The window is on recorded_at, the storage time and the
// partition key, so partitions outside it are never scanned; it is within
// seconds of the query's end, except for records the Collector replayed
// after an outage.
type Filter struct {
	// User matches user_name or user_id exactly, so a client may name a
	// user by username or by subject: the workspace's pages name a user by
	// subject, and must find that user's queries whichever column holds it.
	// It never widens a read, since the scope is ANDed in on its own.
	User string
	// Subject matches the queries ownedBy it, as the own scope does, so a
	// caller who reads every user's queries can ask for their own alone.
	Subject string
	// Warehouse matches warehouse_id exactly.
	Warehouse string
	// State matches query_state exactly: FINISHED or FAILED.
	State string
	// Text is a case-insensitive substring of query_text, matched
	// literally.
	Text string
	// From is inclusive, To exclusive.
	From, To time.Time
	// Limit is the page size.
	Limit int
	// After is the previous page's last row: only rows after it in the
	// read's order are returned.
	After *Cursor
}

// Cursor is the position of a row in the read's order, recorded_at
// descending then query_id descending, with a NULL query_id read as the
// empty string.
type Cursor struct {
	RecordedAt time.Time `json:"r"`
	QueryID    string    `json:"q"`
}

// maxCursorBytes bounds an encoded cursor. One the service wrote is well
// under it: a timestamp and a Trino query id.
const maxCursorBytes = 1024

// errBadCursor is a cursor this service did not write.
var errBadCursor = errors.New("querylog: cursor is not one this service wrote")

// encodeCursor is c as base64url JSON. It is opaque to clients.
func encodeCursor(c Cursor) string {
	b, _ := json.Marshal(c) // a time and a string always marshal
	return base64.RawURLEncoding.EncodeToString(b)
}

// decodeCursor reads a cursor encodeCursor wrote: base64url of one JSON
// object with both keys and nothing else.
func decodeCursor(s string) (Cursor, error) {
	if len(s) > maxCursorBytes {
		return Cursor{}, errBadCursor
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return Cursor{}, errBadCursor
	}
	var raw cursorJSON
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil || dec.More() {
		return Cursor{}, errBadCursor
	}
	return raw.cursor()
}

// cursorJSON is a cursor as decoded, with a missing key told apart from an
// empty one.
type cursorJSON struct {
	R *time.Time `json:"r"`
	Q *string    `json:"q"`
}

// cursor requires both keys. A query id holding NUL, which Postgres cannot
// take as text, is refused here rather than failing the query.
func (c cursorJSON) cursor() (Cursor, error) {
	if c.R == nil || c.Q == nil || strings.ContainsRune(*c.Q, 0) {
		return Cursor{}, errBadCursor
	}
	return Cursor{RecordedAt: c.R.UTC(), QueryID: *c.Q}, nil
}

// QueryRecord is one query as the read API returns it. A NULL column is
// JSON null. The attributes column is never returned: it holds whatever the
// Collector could not map, which the API makes no promise about.
type QueryRecord struct {
	QueryID             *string    `json:"query_id"`
	User                *string    `json:"user"`
	Subject             *string    `json:"subject"`
	WarehouseID         *string    `json:"warehouse_id"`
	QueryText           *string    `json:"query_text"`
	State               *string    `json:"state"`
	QueryType           *string    `json:"query_type"`
	Operation           *string    `json:"operation"`
	Namespace           *string    `json:"namespace"`
	ErrorType           *string    `json:"error_type"`
	ErrorCode           *string    `json:"error_code"`
	ErrorMessage        *string    `json:"error_message"`
	StartedAt           *time.Time `json:"started_at"`
	EndedAt             *time.Time `json:"ended_at"`
	RecordedAt          time.Time  `json:"recorded_at"`
	ReturnedRows        *int64     `json:"returned_rows"`
	OutputBytes         *int64     `json:"output_bytes"`
	ReadRows            *int64     `json:"read_rows"`
	ReadBytes           *int64     `json:"read_bytes"`
	WrittenRows         *int64     `json:"written_rows"`
	WrittenBytes        *int64     `json:"written_bytes"`
	TablesRead          []string   `json:"tables_read"`
	TablesWritten       []string   `json:"tables_written"`
	TablesReadTruncated bool       `json:"tables_read_truncated"`
}

// selectColumns are QueryRecord's columns in its field order.
const selectColumns = "query_id, user_name, user_id, warehouse_id, query_text, query_state, query_type, operation, namespace, " +
	"error_type, status_code, error_message, started_at, ended_at, recorded_at, returned_rows, output_bytes, " +
	"read_rows, read_bytes, written_rows, written_bytes, tables_read, tables_written, tables_read_truncated"

func scanRecord(row pgx.CollectableRow) (QueryRecord, error) {
	var r QueryRecord
	err := row.Scan(&r.QueryID, &r.User, &r.Subject, &r.WarehouseID, &r.QueryText, &r.State, &r.QueryType, &r.Operation,
		&r.Namespace, &r.ErrorType, &r.ErrorCode, &r.ErrorMessage, &r.StartedAt, &r.EndedAt, &r.RecordedAt,
		&r.ReturnedRows, &r.OutputBytes, &r.ReadRows, &r.ReadBytes, &r.WrittenRows, &r.WrittenBytes,
		&r.TablesRead, &r.TablesWritten, &r.TablesReadTruncated)
	r.RecordedAt = r.RecordedAt.UTC()
	r.StartedAt = utc(r.StartedAt)
	r.EndedAt = utc(r.EndedAt)
	return r, err
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// Page is one page of a read, as the API returns it.
type Page struct {
	Scope   string        `json:"scope"`
	Queries []QueryRecord `json:"queries"`
	// NextCursor is set only when there is a next page.
	NextCursor string `json:"next_cursor,omitempty"`
}

// pageOf turns the up to limit+1 rows a read fetched into a page: the extra
// row only tells there is a next page, which starts after the page's last
// row.
func pageOf(scope Scope, recs []QueryRecord, limit int) Page {
	p := Page{Scope: scope.name(), Queries: recs}
	if p.Queries == nil {
		p.Queries = []QueryRecord{}
	}
	if len(recs) > limit {
		p.Queries = recs[:limit]
		last := p.Queries[limit-1]
		c := Cursor{RecordedAt: last.RecordedAt}
		if last.QueryID != nil {
			c.QueryID = *last.QueryID
		}
		p.NextCursor = encodeCursor(c)
	}
	return p
}

// sqlArgs collects bind arguments; bind returns the placeholder for v.
// Every value from a request reaches Postgres this way, never in the SQL
// text.
type sqlArgs []any

func (a *sqlArgs) bind(v any) string {
	*a = append(*a, v)
	return "$" + strconv.Itoa(len(*a))
}

// buildQuery is the SELECT for one page and its bind arguments. The scope's
// condition is added independently of the filter and the cursor, so neither
// can widen it.
func buildQuery(scope Scope, f Filter) (string, []any, error) {
	if !scope.All && scope.Subject == "" {
		return "", nil, errNoScope
	}
	var args sqlArgs
	conds := whereClauses(scope, f, &args)
	sql := "SELECT " + selectColumns + " FROM query_log.records WHERE " + strings.Join(conds, " AND ") +
		" ORDER BY recorded_at DESC, coalesce(query_id, '') DESC LIMIT " + args.bind(f.Limit+1)
	return sql, args, nil
}

func whereClauses(scope Scope, f Filter, args *sqlArgs) []string {
	conds := []string{"recorded_at >= " + args.bind(f.From), "recorded_at < " + args.bind(f.To)}
	if !scope.All {
		conds = append(conds, ownedBy(scope.Subject, args))
	}
	conds = append(conds, userClauses(f, args)...)
	for _, eq := range []struct{ column, value string }{
		{"warehouse_id", f.Warehouse}, {"query_state", f.State},
	} {
		if eq.value != "" {
			conds = append(conds, eq.column+" = "+args.bind(eq.value))
		}
	}
	if f.Text != "" {
		conds = append(conds, "query_text ILIKE "+args.bind("%"+escapeLike(f.Text)+"%")+` ESCAPE '\'`)
	}
	if f.After != nil {
		conds = append(conds, "(recorded_at, coalesce(query_id, '')) < ("+
			args.bind(f.After.RecordedAt)+", "+args.bind(f.After.QueryID)+")")
	}
	return conds
}

// ownedBy is the condition for the queries of the user whose sub is
// subject. Rows recorded before Trino ran queries as the username have no
// user_id and hold the sub in user_name; a row with a user_id is matched on
// it alone, so a username that happens to equal someone's sub never makes
// that user's row theirs.
func ownedBy(subject string, args *sqlArgs) string {
	sub := args.bind(subject)
	return "(user_id = " + sub + " OR (user_id IS NULL AND user_name = " + sub + "))"
}

// userClauses are the conditions of the filters that name a user.
func userClauses(f Filter, args *sqlArgs) []string {
	var conds []string
	if f.User != "" {
		v := args.bind(f.User)
		conds = append(conds, "(user_name = "+v+" OR user_id = "+v+")")
	}
	if f.Subject != "" {
		conds = append(conds, ownedBy(f.Subject, args))
	}
	return conds
}

// likeEscaper makes s match itself literally in a LIKE pattern whose escape
// character is a backslash.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func escapeLike(s string) string { return likeEscaper.Replace(s) }

// ReadTxBeginner is what Reader needs of a database handle; *pgx.Conn and
// *pgxpool.Pool both satisfy it.
type ReadTxBeginner interface {
	BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error)
}

// Reader reads query_log.records as query_log_reader.
type Reader struct {
	db ReadTxBeginner
}

// NewReader returns a Reader over db, a pool or connection logged in as the
// reader.
func NewReader(db ReadTxBeginner) *Reader {
	return &Reader{db: db}
}

// Queries returns one page of scope's queries matching f, newest first.
// It runs in a READ ONLY transaction under statementTimeout. Every error is
// the database's, or errNoScope.
func (r *Reader) Queries(ctx context.Context, scope Scope, f Filter) (Page, error) {
	sql, args, err := buildQuery(scope, f)
	if err != nil {
		return Page{}, err
	}
	var recs []QueryRecord
	err = pgx.BeginTxFunc(ctx, r.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, statementTimeout); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, sql, args...) // CollectRows reports the error
		recs, err = pgx.CollectRows(rows, scanRecord)
		return err
	})
	if err != nil {
		return Page{}, err
	}
	return pageOf(scope, recs, f.Limit), nil
}
