package rulestore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The two kinds of rule, as the kind column holds them.
const (
	KindRowFilter  = "row_filter"
	KindColumnMask = "column_mask"
)

// The three actions a history row records.
const (
	ActionCreate = "create"
	ActionUpdate = "update"
	ActionDelete = "delete"
)

// History page sizes. A page is bounded so one request reads a bounded
// slice of the trail however long it grows.
const (
	DefaultHistoryLimit = 100
	MaxHistoryLimit     = 500
)

// Pool settings. The verifier answers ext_authz for every browser request
// and touches the store only on the rules API, so a few connections are
// plenty, and a Postgres that hangs costs a request its timeout rather than
// a connection held open.
const (
	maxConns         = 4
	connectTimeout   = 5 * time.Second
	statementTimeout = 10 * time.Second
)

var (
	// ErrNotFound is a rule that does not exist in the catalog named, whether
	// it exists in another one or nowhere.
	ErrNotFound = errors.New("rulestore: rule not found")
	// ErrVersionConflict is a write naming a version other than the stored
	// one: someone changed the rule since the caller read it.
	ErrVersionConflict = errors.New("rulestore: rule version conflict")
	// ErrDuplicateMask is a second mask for a column that has one.
	ErrDuplicateMask = errors.New("rulestore: column already has a mask")

	// errInvalid is a record or actor the caller should never have passed:
	// the rules API validates every rule before it reaches the store.
	errInvalid = errors.New("rulestore: invalid input")
)

// maskIndex is the unique index that holds a table to one mask per column;
// a violation of it is ErrDuplicateMask.
const maskIndex = "rules_one_mask_per_column"

// Config is where the store's Postgres is and who the verifier logs in as.
// TLS follows libpq's PGSSLMODE and its companions, as every other
// connection to this Postgres does.
type Config struct {
	Host     string
	Port     int
	Database string
	User     string
	// PasswordFile is read on every new connection, so a rotated Secret
	// mounted there takes effect without a restart.
	PasswordFile string
}

// Key names one Iceberg table.
type Key struct {
	Catalog   string
	Namespace []string
	Table     string
}

// Record is one stored rule.
type Record struct {
	ID string
	Key
	// Kind is KindRowFilter or KindColumnMask.
	Kind string
	// MaskKey is the masked column's normalized key, set exactly when Kind
	// is KindColumnMask.
	MaskKey string
	// Body is the rule, opaque to the store. Postgres normalizes it as jsonb,
	// so what is read back may differ from what was written in key order and
	// whitespace.
	Body    json.RawMessage
	Version int64
	// UpdatedAt is the Postgres time of the last write, the At of the rule's
	// latest Change.
	UpdatedAt time.Time
	UpdatedBy string
}

// Actor is who made a change, from their verified token.
type Actor struct {
	Subject string
	Name    string
}

// Change is one row of the history, written by the database, never by the
// caller: At is the start of the statement that made the change, and
// Seq orders changes. Previous is nil on a create, New on a delete.
type Change struct {
	Seq      int64
	RuleID   string
	Key      Key
	Action   string
	Actor    Actor
	At       time.Time
	Previous json.RawMessage
	New      json.RawMessage
}

// HistoryQuery narrows History. Zero values mean no filter.
type HistoryQuery struct {
	// Key is one table's history; its Catalog is ignored.
	Key *Key
	// RuleID is one rule's history.
	RuleID string
	// Before returns changes older than this seq, for the next page.
	Before int64
	// Limit is the page size, DefaultHistoryLimit when 0 and at most
	// MaxHistoryLimit.
	Limit int
}

// ReplaceResult is what ReplaceCatalog did, and the catalog's rules after.
type ReplaceResult struct {
	Created, Updated, Deleted, Unchanged int
	Rules                                []Record
}

// Store reads and writes rules as the verifier role.
type Store struct {
	pool *pgxpool.Pool
}

// Open returns a Store over a pool that has not connected yet and connects
// only when a method needs it: the verifier starts and stays ready with
// Postgres down, and only the rules API fails until it is back.
func Open(cfg Config) (*Store, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	pc, err := pgxpool.ParseConfig(cfg.url())
	if err != nil {
		return nil, fmt.Errorf("rulestore: open: %w", err)
	}
	pc.MaxConns = maxConns
	pc.MinConns = 0
	pc.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(statementTimeout.Milliseconds(), 10)
	pc.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = strconv.FormatInt(statementTimeout.Milliseconds(), 10)
	pc.BeforeConnect = passwordFrom(cfg.PasswordFile)
	pool, err := pgxpool.NewWithConfig(context.Background(), pc)
	if err != nil {
		return nil, fmt.Errorf("rulestore: open: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (cfg Config) validate() error {
	if cfg.Host == "" || cfg.Database == "" || cfg.User == "" || cfg.PasswordFile == "" {
		return errors.New("rulestore: open: host, database, user and password file are all required")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return errors.New("rulestore: open: port is not a TCP port")
	}
	return nil
}

// url is cfg as a connection URL, without a password: that is read from the
// file on each connect.
func (cfg Config) url() string {
	u := url.URL{
		Scheme:   "postgres",
		User:     url.User(cfg.User),
		Host:     net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Path:     "/" + cfg.Database,
		RawQuery: url.Values{"connect_timeout": {strconv.Itoa(int(connectTimeout.Seconds()))}}.Encode(),
	}
	return u.String()
}

// passwordFrom sets each new connection's password from path. A trailing
// newline, which an editor or a shell adds, is not part of it.
func passwordFrom(path string) func(context.Context, *pgx.ConnConfig) error {
	return func(_ context.Context, cc *pgx.ConnConfig) error {
		b, err := os.ReadFile(path) //nolint:gosec // the path is the deployment's own mount, not user input
		if err != nil {
			// The rules API logs this on every failed request, so keep the
			// cause (missing, permission denied) and drop the mount path.
			var pathErr *fs.PathError
			if errors.As(err, &pathErr) {
				err = pathErr.Err
			}
			return fmt.Errorf("rulestore: read password file: %w", err)
		}
		pw := strings.TrimRight(string(b), "\r\n")
		if pw == "" {
			return errors.New("rulestore: password file is empty")
		}
		cc.Password = pw
		return nil
	}
}

// Close closes the pool's connections.
func (s *Store) Close() {
	s.pool.Close()
}

// ruleColumns are a Record's columns in scanRecord's order.
const ruleColumns = "id::text, catalog, namespace, table_name, kind, coalesce(mask_key, ''), body, version, updated_at, updated_by"

// ruleOrder lists rules table by table, row filters before masks, masks by
// column; row filters of one table are in id order, which is stable but not
// the order they were created in.
const ruleOrder = " ORDER BY namespace, table_name, kind DESC, mask_key, id"

type scanner interface {
	Scan(dest ...any) error
}

func scanRecord(row scanner) (Record, error) {
	var r Record
	err := row.Scan(&r.ID, &r.Catalog, &r.Namespace, &r.Table, &r.Kind, &r.MaskKey, &r.Body, &r.Version, &r.UpdatedAt, &r.UpdatedBy)
	return r, err
}

func collectRecord(row pgx.CollectableRow) (Record, error) { return scanRecord(row) }

// List returns one table's rules.
func (s *Store) List(ctx context.Context, k Key) ([]Record, error) {
	rows, _ := s.pool.Query(ctx, "SELECT "+ruleColumns+" FROM access_rules.rules WHERE catalog = $1 AND namespace = $2 AND table_name = $3"+ruleOrder,
		k.Catalog, namespace(k.Namespace), k.Table) // CollectRows reports the error
	recs, err := pgx.CollectRows(rows, collectRecord)
	return recs, dbError("list", err)
}

// ListCatalog returns every rule in a catalog.
func (s *Store) ListCatalog(ctx context.Context, catalog string) ([]Record, error) {
	recs, err := listCatalog(ctx, s.pool, catalog)
	return recs, dbError("list catalog", err)
}

// HasAnyRule reports whether any catalog has a rule. It reads no rule,
// only whether one exists.
func (s *Store) HasAnyRule(ctx context.Context) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM access_rules.rules)").Scan(&exists)
	return exists, dbError("has any rule", err)
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func listCatalog(ctx context.Context, q querier, catalog string) ([]Record, error) {
	rows, _ := q.Query(ctx, "SELECT "+ruleColumns+" FROM access_rules.rules WHERE catalog = $1"+ruleOrder, catalog) // CollectRows reports the error
	return pgx.CollectRows(rows, collectRecord)
}

// Get returns one rule of a catalog.
func (s *Store) Get(ctx context.Context, catalog, id string) (Record, error) {
	if !validID(id) {
		return Record{}, ErrNotFound
	}
	r, err := scanRecord(s.pool.QueryRow(ctx, "SELECT "+ruleColumns+" FROM access_rules.rules WHERE catalog = $1 AND id = $2::uuid", catalog, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	return r, dbError("get", err)
}

// Create stores a new rule at version 1, with a new ID, updated by the
// actor now, and its creation is recorded. The record's ID, Version,
// UpdatedAt and UpdatedBy are ignored.
func (s *Store) Create(ctx context.Context, r Record, a Actor) (Record, error) {
	if err := validateWrite(r, a); err != nil {
		return Record{}, err
	}
	var out Record
	err := s.write(ctx, r.Catalog, a, "create", func(tx pgx.Tx) error {
		var err error
		out, err = insertRule(ctx, tx, r, a)
		return err
	})
	return out, err
}

// Update replaces a rule's body and mask key if its stored version is
// expectedVersion and raises the version by one; the change is recorded. A
// rule's table and kind never change.
func (s *Store) Update(ctx context.Context, catalog, id string, expectedVersion int64, body json.RawMessage, maskKey string, a Actor) (Record, error) {
	if !validID(id) {
		return Record{}, ErrNotFound
	}
	if err := validateBody(body, a); err != nil {
		return Record{}, err
	}
	var out Record
	err := s.write(ctx, catalog, a, "update", func(tx pgx.Tx) error {
		prev, err := lockRule(ctx, tx, catalog, id, expectedVersion)
		if err != nil {
			return err
		}
		if err := validateKind(prev.Kind, maskKey); err != nil {
			return err
		}
		out, err = updateRule(ctx, tx, prev, body, maskKey, a)
		return err
	})
	return out, err
}

// Delete removes a rule if its stored version is expectedVersion; the
// removal is recorded.
func (s *Store) Delete(ctx context.Context, catalog, id string, expectedVersion int64, a Actor) error {
	if !validID(id) {
		return ErrNotFound
	}
	if a.Subject == "" {
		return fmt.Errorf("%w: a change needs an actor subject", errInvalid)
	}
	return s.write(ctx, catalog, a, "delete", func(tx pgx.Tx) error {
		prev, err := lockRule(ctx, tx, catalog, id, expectedVersion)
		if err != nil {
			return err
		}
		return deleteRule(ctx, tx, prev)
	})
}

// ReplaceCatalog makes the catalog's rules desired, in one transaction: all
// of it or, on any error, none of it. A stored mask is matched to the
// desired mask for the same table and column, and updated when their
// bodies differ; a stored row filter is matched to a desired one for the
// same table with an equal body. Bodies are compared as Postgres
// normalizes them, so key order and whitespace never count as a change.
// Stored rules left unmatched are deleted and desired ones left unmatched
// created. Only what changes gets a history row, so importing the export
// of an unchanged catalog writes nothing. Every desired record's Catalog
// must be catalog.
func (s *Store) ReplaceCatalog(ctx context.Context, catalog string, desired []Record, a Actor) (ReplaceResult, error) {
	if err := validateDesired(catalog, desired, a); err != nil {
		return ReplaceResult{}, err
	}
	var res ReplaceResult
	err := s.write(ctx, catalog, a, "replace catalog", func(tx pgx.Tx) error {
		stored, err := listCatalog(ctx, tx, catalog)
		if err != nil {
			return err
		}
		normalized, err := normalizeBodies(ctx, tx, desired)
		if err != nil {
			return err
		}
		if res, err = applyPlan(ctx, tx, diffCatalog(stored, normalized), a); err != nil {
			return err
		}
		res.Rules, err = listCatalog(ctx, tx, catalog)
		return err
	})
	return res, err
}

// History returns a catalog's changes, newest first.
func (s *Store) History(ctx context.Context, catalog string, q HistoryQuery) ([]Change, error) {
	if q.RuleID != "" && !validID(q.RuleID) {
		return []Change{}, nil
	}
	var ns, table, ruleID any
	if q.Key != nil {
		ns, table = namespace(q.Key.Namespace), q.Key.Table
	}
	if q.RuleID != "" {
		ruleID = q.RuleID
	}
	rows, _ := s.pool.Query(ctx, `SELECT seq, rule_id::text, catalog, namespace, table_name, action,
  actor_subject, actor_name, at, previous, new
FROM access_rules.history
WHERE catalog = $1
  AND ($2::text[] IS NULL OR (namespace = $2 AND table_name = $3::text))
  AND ($4::uuid IS NULL OR rule_id = $4)
  AND ($5::bigint <= 0 OR seq < $5)
ORDER BY seq DESC
LIMIT $6`, catalog, ns, table, ruleID, q.Before, historyLimit(q.Limit)) // CollectRows reports the error
	changes, err := pgx.CollectRows(rows, scanChange)
	return changes, dbError("history", err)
}

func historyLimit(n int) int {
	if n <= 0 {
		return DefaultHistoryLimit
	}
	return min(n, MaxHistoryLimit)
}

func scanChange(row pgx.CollectableRow) (Change, error) {
	var c Change
	err := row.Scan(&c.Seq, &c.RuleID, &c.Key.Catalog, &c.Key.Namespace, &c.Key.Table, &c.Action,
		&c.Actor.Subject, &c.Actor.Name, &c.At, &c.Previous, &c.New)
	return c, err
}

// write runs fn in a transaction that first takes the catalog's advisory
// lock, so writes to one catalog take turns: a version check, or the check
// for an existing mask, then sees every write committed before it. Advisory
// locks are per database, so the key space is this store's alone; a hash
// collision between two catalogs only makes them take turns too.
//
// The same statement names the actor to the trigger that writes each
// change's history row, in settings local to this transaction, so they
// never carry over to the next transaction on the pooled connection.
func (s *Store) write(ctx context.Context, catalog string, a Actor, op string, fn func(pgx.Tx) error) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0)),
  set_config('access_rules.actor_subject', $2, true), set_config('access_rules.actor_name', $3, true)`,
			catalog, a.Subject, a.Name); err != nil {
			return err
		}
		return fn(tx)
	})
	return dbError(op, err)
}

// lockRule reads a rule for a write, locking its row, and checks its
// version.
func lockRule(ctx context.Context, tx pgx.Tx, catalog, id string, expectedVersion int64) (Record, error) {
	r, err := scanRecord(tx.QueryRow(ctx, "SELECT "+ruleColumns+" FROM access_rules.rules WHERE catalog = $1 AND id = $2::uuid FOR UPDATE", catalog, id))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Record{}, ErrNotFound
	case err != nil:
		return Record{}, err
	case r.Version != expectedVersion:
		return Record{}, ErrVersionConflict
	}
	return r, nil
}

// The writes below leave history to the table's trigger, which records
// each one with the actor write named and the changing statement's start.
// A rule's updated_at is that same statement_timestamp(), read in the same
// statement as the trigger's, so it matches its latest history row.

func insertRule(ctx context.Context, tx pgx.Tx, r Record, a Actor) (Record, error) {
	return scanRecord(tx.QueryRow(ctx, `INSERT INTO access_rules.rules
  (id, catalog, namespace, table_name, kind, mask_key, body, version, updated_at, updated_by)
  VALUES (gen_random_uuid(), $1, $2, $3, $4, NULLIF($5, ''), $6, 1, statement_timestamp(), $7)
  RETURNING `+ruleColumns,
		r.Catalog, namespace(r.Namespace), r.Table, r.Kind, r.MaskKey, r.Body, a.Name))
}

func updateRule(ctx context.Context, tx pgx.Tx, prev Record, body json.RawMessage, maskKey string, a Actor) (Record, error) {
	return scanRecord(tx.QueryRow(ctx, `UPDATE access_rules.rules
  SET body = $2, mask_key = NULLIF($3, ''), version = version + 1, updated_at = statement_timestamp(), updated_by = $4
  WHERE id = $1::uuid
  RETURNING `+ruleColumns, prev.ID, body, maskKey, a.Name))
}

func deleteRule(ctx context.Context, tx pgx.Tx, prev Record) error {
	_, err := tx.Exec(ctx, "DELETE FROM access_rules.rules WHERE id = $1::uuid", prev.ID)
	return err
}

// namespace is ns as a bind argument: never nil, which pgx would send as
// NULL, so the root namespace compares equal to itself.
func namespace(ns []string) []string {
	if ns == nil {
		return []string{}
	}
	return ns
}

// normalizeBodies returns desired with every body as Postgres renders it as
// jsonb, the form stored bodies are read back in, so equal bodies compare
// equal byte for byte.
func normalizeBodies(ctx context.Context, tx pgx.Tx, desired []Record) ([]Record, error) {
	raw := make([]string, len(desired))
	for i, d := range desired {
		raw[i] = string(d.Body)
	}
	rows, _ := tx.Query(ctx, "SELECT b::jsonb::text FROM unnest($1::text[]) WITH ORDINALITY AS t(b, i) ORDER BY i", raw) // CollectRows reports the error
	bodies, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make([]Record, len(desired))
	for i, d := range desired {
		d.Body = json.RawMessage(bodies[i])
		out[i] = d
	}
	return out, nil
}

// replacePlan is what ReplaceCatalog writes.
type replacePlan struct {
	deletes   []Record
	updates   []planUpdate
	creates   []Record
	unchanged int
}

type planUpdate struct {
	prev Record
	body json.RawMessage
}

// diffCatalog matches each desired rule to at most one stored rule. See
// ReplaceCatalog.
func diffCatalog(stored, desired []Record) replacePlan {
	var p replacePlan
	matched := make([]bool, len(stored))
	for _, d := range desired {
		i := matchStored(stored, matched, d)
		switch {
		case i < 0:
			p.creates = append(p.creates, d)
			continue
		case bytes.Equal(stored[i].Body, d.Body):
			p.unchanged++
		default:
			p.updates = append(p.updates, planUpdate{prev: stored[i], body: d.Body})
		}
		matched[i] = true
	}
	for i, r := range stored {
		if !matched[i] {
			p.deletes = append(p.deletes, r)
		}
	}
	return p
}

// matchStored is the index of the first unmatched stored rule d replaces or
// keeps, or -1: a mask for the same column, or a row filter with an equal
// body on the same table.
func matchStored(stored []Record, matched []bool, d Record) int {
	for i, r := range stored {
		if matched[i] || !sameTarget(r, d) {
			continue
		}
		if d.Kind == KindColumnMask || bytes.Equal(r.Body, d.Body) {
			return i
		}
	}
	return -1
}

func sameTarget(a, b Record) bool {
	return a.Kind == b.Kind && a.MaskKey == b.MaskKey && a.Table == b.Table && slices.Equal(a.Namespace, b.Namespace)
}

// applyPlan writes a plan: deletes, then updates, then creates, so a
// created mask never meets one the plan removes.
func applyPlan(ctx context.Context, tx pgx.Tx, p replacePlan, a Actor) (ReplaceResult, error) {
	for _, r := range p.deletes {
		if err := deleteRule(ctx, tx, r); err != nil {
			return ReplaceResult{}, err
		}
	}
	for _, u := range p.updates {
		if _, err := updateRule(ctx, tx, u.prev, u.body, u.prev.MaskKey, a); err != nil {
			return ReplaceResult{}, err
		}
	}
	for _, r := range p.creates {
		if _, err := insertRule(ctx, tx, r, a); err != nil {
			return ReplaceResult{}, err
		}
	}
	return ReplaceResult{Created: len(p.creates), Updated: len(p.updates), Deleted: len(p.deletes), Unchanged: p.unchanged}, nil
}

// validateDesired checks every record ReplaceCatalog is to write.
func validateDesired(catalog string, desired []Record, a Actor) error {
	if a.Subject == "" {
		return fmt.Errorf("%w: a change needs an actor subject", errInvalid)
	}
	for _, d := range desired {
		if d.Catalog != catalog {
			return fmt.Errorf("%w: a desired rule is for another catalog", errInvalid)
		}
		if err := validateWrite(d, a); err != nil {
			return err
		}
	}
	return nil
}

// validateWrite checks a record Create or ReplaceCatalog is to store.
// Its errors never name the catalog or table, which end up in logs.
func validateWrite(r Record, a Actor) error {
	if r.Catalog == "" || r.Table == "" {
		return fmt.Errorf("%w: a rule needs a catalog and a table", errInvalid)
	}
	if err := validateKind(r.Kind, r.MaskKey); err != nil {
		return err
	}
	return validateBody(r.Body, a)
}

// validateKind checks that a mask key is set exactly for a column mask.
func validateKind(kind, maskKey string) error {
	switch {
	case kind == KindColumnMask && maskKey != "", kind == KindRowFilter && maskKey == "":
		return nil
	case kind == KindColumnMask || kind == KindRowFilter:
		return fmt.Errorf("%w: a mask key is set exactly for a column mask", errInvalid)
	}
	return fmt.Errorf("%w: unknown rule kind", errInvalid)
}

func validateBody(body json.RawMessage, a Actor) error {
	if a.Subject == "" {
		return fmt.Errorf("%w: a change needs an actor subject", errInvalid)
	}
	if !json.Valid(body) {
		return fmt.Errorf("%w: a rule body must be JSON", errInvalid)
	}
	return nil
}

// validID reports whether id is a UUID in the canonical form Postgres
// returns. Anything else names no rule, and is refused before it reaches
// Postgres, whose error for a malformed UUID quotes it.
func validID(id string) bool {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return false
	}
	_, err := hex.DecodeString(id[:8] + id[9:13] + id[14:18] + id[19:23] + id[24:])
	return err == nil
}

// dbError gives an error from Postgres or the pool the operation's name
// and maps the mask index's violation to ErrDuplicateMask. A sentinel
// passes through. A Postgres error keeps only its message and SQLSTATE,
// never its detail, which can quote a row; a data exception's message can
// quote a value, so of those only the SQLSTATE is kept.
func dbError(op string, err error) error {
	if passesThrough(err) {
		return err
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return fmt.Errorf("rulestore: %s: %w", op, err)
	}
	if pgErr.Code == "23505" && pgErr.ConstraintName == maskIndex {
		return ErrDuplicateMask
	}
	msg := pgErr.Message
	if strings.HasPrefix(pgErr.Code, "22") {
		msg = "invalid value"
	}
	return fmt.Errorf("rulestore: %s: %s (SQLSTATE %s)", op, msg, pgErr.Code)
}

// passesThrough reports whether err is nil or already one of the store's
// own errors.
func passesThrough(err error) bool {
	return err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrVersionConflict) || errors.Is(err, errInvalid)
}
