package querylog

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/allodium-co/dataplane/internal/pgtest"
)

func TestMain(m *testing.M) {
	os.Exit(pgtest.Main(m))
}

// storePassword is every store role's password in tests that build the
// store without Setup.
const storePassword = "store-test-pw"

// newStore is a fresh database holding the store's table, as Setup leaves
// it but without partitions, and a connection to it as the maintainer.
func newStore(t *testing.T) *pgx.Conn {
	t.Helper()
	admin := pgtest.AdminConn(t, "postgres")
	for _, role := range []string{WriterRole, ReaderRole, MaintainerRole} {
		if err := ensureRole(t.Context(), admin, role, storePassword); err != nil {
			t.Fatal(err)
		}
	}
	db := pgtest.Database(t, MaintainerRole)
	c := pgtest.MustConnect(t, MaintainerRole, storePassword, db)
	if _, err := c.Exec(t.Context(), schemaSQL); err != nil {
		t.Fatalf("apply schema: %v", err)
	}
	return c
}

// partitions lists query_log.records' children by name.
func partitions(t *testing.T, c conn) []string {
	t.Helper()
	names, err := queryStrings(t.Context(), c, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
WHERE i.inhparent = 'query_log.records'::regclass ORDER BY c.relname`)
	if err != nil {
		t.Fatalf("list partitions: %v", err)
	}
	return names
}

// rowCounts counts query_log.records' rows by the partition holding them.
func rowCounts(t *testing.T, c *pgx.Conn) map[string]int {
	t.Helper()
	rows, err := c.Query(t.Context(), `SELECT p.relname, count(*)::int FROM query_log.records r
JOIN pg_class p ON p.oid = r.tableoid GROUP BY p.relname`)
	if err != nil {
		t.Fatalf("count rows: %v", err)
	}
	counts := map[string]int{}
	var name string
	var n int
	_, err = pgx.ForEachRow(rows, []any{&name, &n}, func() error {
		counts[name] = n
		return nil
	})
	if err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return counts
}

// monthNames is records_YYYYMM for every month from first to last.
func monthNames(first, last time.Time) []string {
	var names []string
	for m := monthStart(first); !m.After(last); m = m.AddDate(0, 1, 0) {
		names = append(names, PartitionName(m))
	}
	return names
}

func month(y int, m time.Month) time.Time { return time.Date(y, m, 1, 0, 0, 0, 0, time.UTC) }

// insertAt stores one row recorded at ts and returns the partition it went to.
// ts is also its query ID, since the store keeps one row per query.
func insertAt(t *testing.T, c *pgx.Conn, ts string) string {
	t.Helper()
	var part string
	err := c.QueryRow(t.Context(), `WITH ins AS (
  INSERT INTO query_log.records (recorded_at, query_id) VALUES ($1::text::timestamptz, $1::text) RETURNING tableoid)
SELECT relname FROM pg_class WHERE oid = (SELECT tableoid FROM ins)`, ts).Scan(&part)
	if err != nil {
		t.Fatalf("insert row at %s: %v", ts, err)
	}
	return part
}

// requireCode fails the test unless err carries SQLSTATE code.
func requireCode(t *testing.T, err error, code, what string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("%s: want SQLSTATE %s, got %v", what, code, err)
	}
	if pgErr.Code != code {
		t.Fatalf("%s: want SQLSTATE %s, got %s (%s)", what, code, pgErr.Code, pgErr.Message)
	}
}

func TestMaintainRetention(t *testing.T) {
	ctx := t.Context()
	c := newStore(t)

	// Monthly runs from January 2025 to August 2026, keeping everything,
	// leave partitions for January 2025 to October 2026.
	for m := month(2025, time.January); !m.After(month(2026, time.August)); m = m.AddDate(0, 1, 0) {
		if _, err := Maintain(ctx, c, MaxRetentionMonths, m.AddDate(0, 0, 14)); err != nil {
			t.Fatalf("maintain at %s: %v", m.Format("2006-01"), err)
		}
	}
	if got, want := partitions(t, c), monthNames(month(2025, time.January), month(2026, time.October)); !slices.Equal(got, want) {
		t.Fatalf("partitions before retention:\n got %v\nwant %v", got, want)
	}

	// Two children retention must leave alone: a name that is not
	// records_YYYYMM, with an old bound, and a records_YYYYMM name whose
	// bound is in the future. Retention goes by the bound, not the name.
	if _, err := c.Exec(ctx, `
CREATE TABLE query_log.records_archive PARTITION OF query_log.records
  FOR VALUES FROM ('2020-01-01 00:00:00+00') TO ('2020-02-01 00:00:00+00');
CREATE TABLE query_log.records_200001 PARTITION OF query_log.records
  FOR VALUES FROM ('2030-01-01 00:00:00+00') TO ('2030-02-01 00:00:00+00')`); err != nil {
		t.Fatalf("attach extra children: %v", err)
	}

	// Months are UTC whatever the server's time zone (pgtest's is not UTC).
	for ts, want := range map[string]string{
		"2026-07-31 23:59:59.999+00": "records_202607",
		"2026-08-01 00:00:00+00":     "records_202608",
	} {
		if got := insertAt(t, c, ts); got != want {
			t.Errorf("row at %s went to %s, want %s", ts, got, want)
		}
	}
	for _, ts := range []string{
		"2025-01-10 00:00:00+00", "2025-03-10 12:00:00+00", "2025-03-11 12:00:00+00",
		"2026-08-20 08:00:00+00", "2026-08-31 23:00:00+00",
		"2026-10-05 10:00:00+00", "2026-10-06 10:00:00+00", "2026-10-31 23:59:59+00",
		"2020-01-15 00:00:00+00", "2030-01-15 00:00:00+00",
	} {
		insertAt(t, c, ts)
	}
	before := rowCounts(t, c)

	now := time.Date(2026, time.November, 29, 10, 0, 0, 0, time.UTC)
	res, err := Maintain(ctx, c, 3, now)
	if err != nil {
		t.Fatalf("maintain: %v", err)
	}

	t.Run("drops partitions whose upper bound is at or before now minus N months", func(t *testing.T) {
		// Cutoff 2026-08-29: records_202607 ends 2026-08-01 and goes,
		// records_202608 ends 2026-09-01 and stays.
		if want := monthNames(month(2025, time.January), month(2026, time.July)); !slices.Equal(res.Dropped, want) {
			t.Errorf("dropped:\n got %v\nwant %v", res.Dropped, want)
		}
	})

	t.Run("creates now's month and the next two", func(t *testing.T) {
		if want := []string{"records_202611", "records_202612", "records_202701"}; !slices.Equal(res.Created, want) {
			t.Errorf("created %v, want %v", res.Created, want)
		}
		var bound, owner string
		if err := c.QueryRow(ctx, `SELECT pg_get_expr(relpartbound, oid), pg_get_userbyid(relowner)
FROM pg_class WHERE oid = 'query_log.records_202612'::regclass`).Scan(&bound, &owner); err != nil {
			t.Fatal(err)
		}
		// The connection's TimeZone is the server's, not UTC, so the bound
		// prints in that zone: 2026-12-01 00:00 UTC is 2026-11-30 19:00-05.
		if want := "FOR VALUES FROM ('2026-11-30 19:00:00-05') TO ('2026-12-31 19:00:00-05')"; bound != want {
			t.Errorf("records_202612 bound %q, want %q", bound, want)
		}
		if owner != MaintainerRole {
			t.Errorf("records_202612 owned by %s, want %s", owner, MaintainerRole)
		}
	})

	t.Run("leaves other children and kept rows alone", func(t *testing.T) {
		want := append([]string{"records_200001"}, monthNames(month(2026, time.August), month(2027, time.January))...)
		want = append(want, "records_archive")
		if got := partitions(t, c); !slices.Equal(got, want) {
			t.Errorf("partitions after retention:\n got %v\nwant %v", got, want)
		}
		after := rowCounts(t, c)
		for _, kept := range []string{"records_202608", "records_202610", "records_archive", "records_200001"} {
			if after[kept] != before[kept] || after[kept] == 0 {
				t.Errorf("%s holds %d rows, held %d", kept, after[kept], before[kept])
			}
		}
		for name := range after {
			if strings.HasPrefix(name, "records_2025") || name == "records_202607" {
				t.Errorf("rows left in dropped partition %s", name)
			}
		}
	})

	t.Run("a second run changes nothing", func(t *testing.T) {
		again, err := Maintain(ctx, c, 3, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(again.Created) != 0 || len(again.Dropped) != 0 {
			t.Errorf("second run created %v, dropped %v", again.Created, again.Dropped)
		}
	})

	t.Run("no default partition catches a month without one", func(t *testing.T) {
		_, err := c.Exec(ctx, "INSERT INTO query_log.records (recorded_at) VALUES ('2040-01-01 00:00:00+00')")
		requireCode(t, err, "23514", "insert into a month without a partition")
	})
}

func TestMaintainNowLandsInCurrentMonth(t *testing.T) {
	c := newStore(t)
	before := time.Now()
	if _, err := Maintain(t.Context(), c, DefaultRetentionMonths, before); err != nil {
		t.Fatal(err)
	}
	var part string
	if err := c.QueryRow(t.Context(), `WITH ins AS (
  INSERT INTO query_log.records (query_id) VALUES ('q') RETURNING tableoid)
SELECT relname FROM pg_class WHERE oid = (SELECT tableoid FROM ins)`).Scan(&part); err != nil {
		t.Fatalf("insert without recorded_at: %v", err)
	}
	// The month can turn between the two clocks; either side is right.
	if after := time.Now(); part != PartitionName(before) && part != PartitionName(after) {
		t.Errorf("row went to %s, want %s", part, PartitionName(before))
	}
}

func TestMaintainRejectsRetentionOutOfRange(t *testing.T) {
	c := newStore(t)
	for _, n := range []int{0, 121, -1} {
		if _, err := Maintain(t.Context(), c, n, time.Now()); err == nil {
			t.Errorf("retention %d accepted", n)
		}
	}
	if got := partitions(t, c); len(got) != 0 {
		t.Errorf("rejected runs created %v", got)
	}
}

func TestValidateRetention(t *testing.T) {
	for _, tc := range []struct {
		months int
		ok     bool
	}{
		{-1, false}, {0, false}, {1, true}, {12, true}, {120, true}, {121, false},
	} {
		if err := ValidateRetention(tc.months); (err == nil) != tc.ok {
			t.Errorf("ValidateRetention(%d) = %v, want ok=%v", tc.months, err, tc.ok)
		}
	}
}

func TestMonthsBefore(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		in   time.Time
		n    int
		want time.Time
	}{
		{"same day", time.Date(2026, 11, 29, 10, 30, 0, 0, time.UTC), 3, time.Date(2026, 8, 29, 10, 30, 0, 0, time.UTC)},
		{"across a year", time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC), 1, time.Date(2025, 12, 15, 0, 0, 0, 0, time.UTC)},
		{"clamped to February", time.Date(2026, 5, 31, 6, 0, 0, 0, time.UTC), 3, time.Date(2026, 2, 28, 6, 0, 0, 0, time.UTC)},
		{"clamped to a leap February", time.Date(2024, 5, 31, 0, 0, 0, 0, time.UTC), 3, time.Date(2024, 2, 29, 0, 0, 0, 0, time.UTC)},
		{"clamped to a 30-day month", time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC), 1, time.Date(2026, 2, 28, 0, 0, 0, 0, time.UTC)},
		{"ten years", time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC), 120, time.Date(2016, 11, 29, 0, 0, 0, 0, time.UTC)},
		// 20:00 on 30 Nov in New York is 01:00 UTC on 1 December.
		{"counted in UTC", time.Date(2026, 11, 30, 20, 0, 0, 0, ny), 1, time.Date(2026, 11, 1, 1, 0, 0, 0, time.UTC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := monthsBefore(tc.in, tc.n); !got.Equal(tc.want) {
				t.Errorf("monthsBefore(%s, %d) = %s, want %s", tc.in, tc.n, got, tc.want)
			}
		})
	}
}

func TestPartitionName(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[time.Time]string{
		time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC):    "records_202611",
		time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC): "records_202612",
		time.Date(2026, 11, 30, 20, 0, 0, 0, ny):        "records_202612",
	} {
		if got := PartitionName(in); got != want {
			t.Errorf("PartitionName(%s) = %s, want %s", in, got, want)
		}
	}
}
