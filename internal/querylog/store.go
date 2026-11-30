package querylog

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// insertColumns are the columns the writer sets, in insertSQL's order:
// every attribute-backed column, then severity and attributes. recorded_at
// is left to its default.
var insertColumns = func() []string {
	names := make([]string, 0, len(columns)+2)
	for _, c := range columns {
		names = append(names, c.name)
	}
	return append(names, "severity", "attributes")
}()

// insertSQL is a plain INSERT with no RETURNING: the writer may INSERT into
// query_log.records and nothing else, not even read back what it wrote. It
// inserts 0 rows, without an error, when the table's trigger finds the
// same record already stored.
var insertSQL = func() string {
	params := make([]string, len(insertColumns))
	for i := range params {
		params[i] = "$" + strconv.Itoa(i+1)
	}
	return "INSERT INTO query_log.records (" + strings.Join(insertColumns, ", ") +
		") VALUES (" + strings.Join(params, ", ") + ")"
}()

// Store inserts rows into query_log.records as the writer role.
type Store struct {
	db TxBeginner
}

// NewStore returns a Store that writes through db, a pool or connection
// logged in as the writer.
func NewStore(db TxBeginner) *Store {
	return &Store{db: db}
}

// Insert stores every row in one transaction: all of them once it returns
// nil, none of them otherwise. A row identical to one already stored, from
// an earlier delivery or earlier in the same batch, is skipped by the
// database rather than refused, so a redelivered batch commits and returns
// nil like a new one. Every error is the database's (unreachable, refusing
// the login, or refusing a row), so the caller can tell the Collector to
// send the batch again.
func (s *Store) Insert(ctx context.Context, rows []Row) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for _, r := range rows {
			b.Queue(insertSQL, r.args()...)
		}
		return tx.SendBatch(ctx, b).Close()
	})
}

// args are the row's values in insertColumns' order. A missing column is
// nil, which is NULL.
func (r Row) args() []any {
	args := make([]any, len(insertColumns))
	for i, name := range insertColumns {
		args[i] = r[name]
	}
	return args
}

// errorClass names what kind of failure err is without its message, which
// can quote the values being inserted: the SQLSTATE of an error the server
// sent, or the kind of failure reaching it.
func errorClass(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return "sqlstate " + pgErr.Code
	}
	return clientErrorClass(err)
}

func clientErrorClass(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, new(*pgconn.ConnectError)):
		return "connect"
	case errors.As(err, &netErr):
		return "network"
	}
	return fmt.Sprintf("%T", err)
}
