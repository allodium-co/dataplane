-- The query-log store, applied by Setup as query_log_maintainer in database
-- query_history, so the maintainer owns the schema, the table and every
-- partition it later creates. Every statement is safe to repeat: Setup runs
-- this on every install and upgrade. Partitions are created and dropped by
-- Maintain, never here.

CREATE SCHEMA IF NOT EXISTS query_log;

-- One row per finished Trino query, as the Collector exports it. The service
-- INSERTs only; it never sets recorded_at. Delivery is at least once, so the
-- trigger below skips a record whose query is already stored.
CREATE TABLE IF NOT EXISTS query_log.records (
  -- Storage time, not the query's end time, is the partition key: a record
  -- the Collector replays late must never route to a partition retention
  -- already dropped, since that INSERT would fail forever and block the
  -- Collector's queue.
  recorded_at            timestamptz NOT NULL DEFAULT now(),
  query_id               text,         -- trino.query.id
  db_system              text,         -- db.system.name
  query_text             text,         -- db.query.text
  operation              text,         -- db.operation.name
  namespace              text,         -- db.namespace
  user_name              text,         -- user.name
  user_id                text,         -- user.id
  warehouse_id           text,         -- allodium.warehouse.id
  query_state            text,         -- trino.query.state
  query_type             text,         -- trino.query.type
  severity               text,         -- the log record's severity_text
  error_type             text,         -- error.type
  status_code            text,         -- db.response.status_code
  error_message          text,         -- trino.error.message
  started_at             timestamptz,  -- trino.query.start_time (ISO-8601 string)
  ended_at               timestamptz,  -- trino.query.end_time (ISO-8601 string)
  returned_rows          bigint,       -- db.response.returned_rows
  output_bytes           bigint,       -- trino.query.output_bytes
  read_rows              bigint,       -- trino.query.read_rows
  read_bytes             bigint,       -- trino.query.read_bytes
  written_rows           bigint,       -- trino.query.written_rows
  written_bytes          bigint,       -- trino.query.written_bytes
  tables_read            text[],       -- trino.query.tables_read (array)
  tables_written         text[],       -- trino.query.tables_written (array)
  tables_read_truncated  boolean NOT NULL DEFAULT false,  -- trino.query.tables_read_truncated
  attributes             jsonb NOT NULL DEFAULT '{}'      -- {"log": {unmapped log attrs}, "resource": {resource attrs}}
) PARTITION BY RANGE (recorded_at);

-- CREATE TABLE IF NOT EXISTS leaves the table of an earlier install as it
-- was, so a column the table gained after its first release is also added
-- here. Added to the partitioned parent, it reaches every partition, and
-- the rows already stored hold NULL in it.
ALTER TABLE query_log.records ADD COLUMN IF NOT EXISTS user_id text;

CREATE INDEX IF NOT EXISTS records_user_recorded_at_idx ON query_log.records (user_name, recorded_at);
CREATE INDEX IF NOT EXISTS records_user_id_recorded_at_idx ON query_log.records (user_id, recorded_at);
CREATE INDEX IF NOT EXISTS records_warehouse_recorded_at_idx ON query_log.records (warehouse_id, recorded_at);
-- Not unique: a unique index on a partitioned table must include the
-- partition key, and a redelivery is stored later than the first copy, so
-- (query_id, recorded_at) would never collide. It serves the trigger's
-- lookup. Created on the parent, it is built on every partition, including
-- the ones Maintain creates later.
CREATE INDEX IF NOT EXISTS records_query_id_idx ON query_log.records (query_id);

-- Trino's event listener posts an event again after a timeout and the
-- Collector replays its disk queue after a restart, so the service is sent
-- records it already stored. This keeps one row per query: a record is
-- skipped when a row in any partition has the same query_id and
-- warehouse_id and the same query text, user name, subject, state, start
-- and end time, and its INSERT reports 0 rows rather than failing, so the
-- rest of the batch commits. Records without a query ID are all kept. The
-- advisory lock makes two transactions delivering the same query take
-- turns: the second waits for the first to end, and its lookup then sees
-- the first's committed row. A hash collision between two queries only
-- makes them take turns too.
--
-- The content is compared, not the query ID alone, so a row the writer
-- inserts ahead of time under a predicted query ID cannot suppress the real
-- record: it would need that query's exact text and its end time to the
-- millisecond. A redelivery is the same event, so every compared column
-- matches. Only columns taken from the event are compared, never
-- attributes, which carry what the pipeline adds and could differ between
-- deliveries of one event.
--
-- SECURITY DEFINER runs the lookup as the owner, the maintainer, so the
-- writer keeps INSERT alone and never needs SELECT; search_path is pinned so
-- nothing the inserting session sets can redirect a name in the body. The
-- writer still learns from an insert's row count whether an identical
-- record is stored.
CREATE OR REPLACE FUNCTION query_log.skip_stored_query() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.query_id IS NULL THEN
    RETURN NEW;
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.query_id, 0));
  IF EXISTS (SELECT 1 FROM query_log.records
             WHERE query_id = NEW.query_id
               AND warehouse_id IS NOT DISTINCT FROM NEW.warehouse_id
               AND ended_at IS NOT DISTINCT FROM NEW.ended_at
               AND started_at IS NOT DISTINCT FROM NEW.started_at
               AND query_text IS NOT DISTINCT FROM NEW.query_text
               AND user_name IS NOT DISTINCT FROM NEW.user_name
               AND user_id IS NOT DISTINCT FROM NEW.user_id
               AND query_state IS NOT DISTINCT FROM NEW.query_state) THEN
    RETURN NULL;
  END IF;
  RETURN NEW;
END
$$;
-- A trigger runs its function without checking EXECUTE, so no role needs
-- it, and no role can call it directly.
REVOKE ALL ON FUNCTION query_log.skip_stored_query() FROM PUBLIC;

-- Created on the parent, so Postgres clones it to every partition, present
-- and future.
CREATE OR REPLACE TRIGGER records_skip_stored_query BEFORE INSERT ON query_log.records
  FOR EACH ROW EXECUTE FUNCTION query_log.skip_stored_query();

-- Grants are reset to exactly these on every run, so a privilege added by
-- hand does not survive an upgrade. Privileges on the parent are all a role
-- needs: Postgres checks INSERT and SELECT through the parent only, so the
-- partitions carry no grants and a role that addresses one directly is
-- refused.
REVOKE ALL ON SCHEMA query_log FROM PUBLIC, query_log_writer, query_log_reader;
GRANT USAGE ON SCHEMA query_log TO query_log_writer, query_log_reader;
REVOKE ALL ON query_log.records FROM PUBLIC, query_log_writer, query_log_reader;
-- The writer appends and can never read, change or remove a row: a stolen
-- writer password can add audit rows but not read or erase them.
GRANT INSERT ON query_log.records TO query_log_writer;
GRANT SELECT ON query_log.records TO query_log_reader;
