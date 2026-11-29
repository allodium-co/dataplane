package querylog

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Retention is counted in whole months. The upper limit only guards against
// a typo keeping data for centuries; ten years is beyond any audit need the
// store serves.
const (
	MinRetentionMonths     = 1
	MaxRetentionMonths     = 120
	DefaultRetentionMonths = 12
)

// monthsAhead is how many monthly partitions exist from now's month on: the
// current one and the next two. There is no DEFAULT partition, so an INSERT
// for a month without one fails; keeping two spare months means a retention
// run that fails for weeks still never blocks the writer.
const monthsAhead = 3

// boundLayout writes a partition bound with an explicit UTC offset, so the
// bound means the same instant whatever the session's TimeZone is.
const boundLayout = "2006-01-02 15:04:05+00"

// Result names the partitions a run created and dropped, sorted.
type Result struct {
	Created []string
	Dropped []string
}

// TxBeginner is what Maintain needs of a database handle; *pgx.Conn and
// *pgxpool.Pool both satisfy it.
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// ValidateRetention rejects a retention outside MinRetentionMonths to
// MaxRetentionMonths.
func ValidateRetention(months int) error {
	if months < MinRetentionMonths || months > MaxRetentionMonths {
		return fmt.Errorf("querylog: retention must be %d to %d months, got %d", MinRetentionMonths, MaxRetentionMonths, months)
	}
	return nil
}

// Maintain keeps query_log.records' monthly partitions: it creates the
// partitions for now's month and the next two where missing, then drops
// every partition named records_YYYYMM whose upper bound is at or before
// now minus retentionMonths, so a row is kept at least retentionMonths and
// at most about one month more. Months are UTC. It never deletes rows and
// never touches a partition with any other name. It runs in one transaction,
// as the table's owner.
func Maintain(ctx context.Context, db TxBeginner, retentionMonths int, now time.Time) (Result, error) {
	if err := ValidateRetention(retentionMonths); err != nil {
		return Result{}, err
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("querylog: maintain: begin: %w", err)
	}
	// After a successful Commit this is a no-op.
	defer func() { _ = tx.Rollback(ctx) }()
	res, err := maintainTx(ctx, tx, retentionMonths, now.UTC())
	if err != nil {
		return Result{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Result{}, fmt.Errorf("querylog: maintain: commit: %w", err)
	}
	return res, nil
}

func maintainTx(ctx context.Context, tx pgx.Tx, retentionMonths int, now time.Time) (Result, error) {
	// The lock conflicts with itself, so the setup Job and the retention
	// CronJob running at once take turns instead of both creating the same
	// partition. The session settings make pg_get_expr print bounds the way
	// expiredPartitions parses them.
	if _, err := tx.Exec(ctx, `SET LOCAL TimeZone = 'UTC';
SET LOCAL DateStyle = 'ISO, YMD';
LOCK TABLE query_log.records IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return Result{}, fmt.Errorf("querylog: maintain: lock query_log.records: %w", err)
	}
	created, err := createPartitions(ctx, tx, now)
	if err != nil {
		return Result{}, err
	}
	dropped, err := dropExpired(ctx, tx, monthsBefore(now, retentionMonths))
	if err != nil {
		return Result{}, err
	}
	return Result{Created: created, Dropped: dropped}, nil
}

// createPartitions creates the missing partitions from now's month on and
// returns their names.
func createPartitions(ctx context.Context, db conn, now time.Time) ([]string, error) {
	names, err := queryStrings(ctx, db, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
WHERE i.inhparent = 'query_log.records'::regclass`)
	if err != nil {
		return nil, fmt.Errorf("querylog: maintain: list partitions: %w", err)
	}
	existing := make(map[string]bool, len(names))
	for _, n := range names {
		existing[n] = true
	}
	var created []string
	first := monthStart(now)
	for i := range monthsAhead {
		from := first.AddDate(0, i, 0)
		name := PartitionName(from)
		if existing[name] {
			continue
		}
		if err := execFormat(ctx, db,
			"CREATE TABLE query_log.%I PARTITION OF query_log.records FOR VALUES FROM (%L) TO (%L)",
			name, from.Format(boundLayout), from.AddDate(0, 1, 0).Format(boundLayout)); err != nil {
			return nil, fmt.Errorf("querylog: maintain: create partition %s: %w", name, err)
		}
		created = append(created, name)
	}
	return created, nil
}

// dropExpired drops the records_YYYYMM partitions whose upper bound is at or
// before cutoff and returns their names. The bound is read from the
// partition itself, not from its name. A DEFAULT or MAXVALUE bound reads as
// NULL and is never dropped.
func dropExpired(ctx context.Context, db conn, cutoff time.Time) ([]string, error) {
	names, err := queryStrings(ctx, db, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
WHERE i.inhparent = 'query_log.records'::regclass
  AND c.relname ~ '^records_[0-9]{6}$'
  AND (regexp_match(pg_get_expr(c.relpartbound, c.oid), 'TO \(''([^'']*)''\)'))[1]::timestamptz <= $1
ORDER BY c.relname`, cutoff)
	if err != nil {
		return nil, fmt.Errorf("querylog: maintain: list expired partitions: %w", err)
	}
	for _, name := range names {
		if err := execFormat(ctx, db, "DROP TABLE query_log.%I", name); err != nil {
			return nil, fmt.Errorf("querylog: maintain: drop partition %s: %w", name, err)
		}
	}
	return names, nil
}

// PartitionName is the name of the partition holding month's rows,
// records_YYYYMM, in UTC.
func PartitionName(month time.Time) string {
	return "records_" + month.UTC().Format("200601")
}

// monthStart is midnight UTC on the first of t's month.
func monthStart(t time.Time) time.Time {
	y, m, _ := t.UTC().Date()
	return time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
}

// monthsBefore is t moved back n calendar months, its day clamped to the
// length of the target month (31 May minus three months is 28 February, not
// 3 March), so the cutoff never runs ahead of n whole months.
func monthsBefore(t time.Time, n int) time.Time {
	t = t.UTC()
	first := monthStart(t).AddDate(0, -n, 0)
	day := min(t.Day(), first.AddDate(0, 1, -1).Day())
	clock := t.Sub(time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC))
	return first.AddDate(0, 0, day-1).Add(clock)
}
