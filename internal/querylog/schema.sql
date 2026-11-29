-- The query-log store, applied by Setup as query_log_maintainer in database
-- query_history, so the maintainer owns the schema, the table and every
-- partition it later creates. Every statement is safe to repeat: Setup runs
-- this on every install and upgrade. Partitions are created and dropped by
-- Maintain, never here.

CREATE SCHEMA IF NOT EXISTS query_log;

-- One row per finished Trino query, as the Collector exports it. The service
-- INSERTs only; it never sets recorded_at.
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

CREATE INDEX IF NOT EXISTS records_user_recorded_at_idx ON query_log.records (user_name, recorded_at);
CREATE INDEX IF NOT EXISTS records_warehouse_recorded_at_idx ON query_log.records (warehouse_id, recorded_at);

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
