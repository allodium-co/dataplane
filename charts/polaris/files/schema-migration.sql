-- Creates polaris_schema and brings Polaris's JDBC tables to the schema
-- version the chart's Polaris needs. The schema-bootstrap Job runs this file
-- with psql through a container command, and test/polarisschema runs it
-- against Postgres. Read the polaris.schemaSQL comment in
-- templates/_helpers.tpl before editing: it says why this exists, how the DO
-- body must be quoted, and that the target version moves with appVersion.
CREATE SCHEMA IF NOT EXISTS polaris_schema;
DO $migrate$
DECLARE
  v integer;
BEGIN
  IF to_regclass('polaris_schema.version') IS NULL THEN
    RETURN;
  END IF;
  SELECT version_value INTO v FROM polaris_schema.version WHERE version_key = 'version';
  IF v IS NULL THEN
    RAISE EXCEPTION 'polaris_schema.version holds no schema version, so the Polaris schema cannot be migrated. Restore the database from a backup or drop polaris_schema to start empty.';
  END IF;
  IF v < 4 THEN
    RAISE EXCEPTION 'Polaris schema version % is older than the oldest this chart migrates (4). Bring it to version 4 by hand, following Polaris''s upgrade notes, then retry.', v;
  END IF;
  IF v > 6 THEN
    RAISE EXCEPTION 'Polaris schema version % is newer than this Polaris uses (6): a newer Polaris already wrote this database. Downgrading is not supported: run the Polaris release that wrote it, or restore a backup taken before it ran.', v;
  END IF;
  IF v = 4 THEN
    ALTER TABLE polaris_schema.events ALTER COLUMN catalog_id DROP NOT NULL;
    UPDATE polaris_schema.events SET catalog_id = NULL WHERE catalog_id = '__realm__';
    DROP TABLE IF EXISTS polaris_schema.idempotency_records;
    UPDATE polaris_schema.version SET version_value = 5 WHERE version_key = 'version';
    v := 5;
  END IF;
  IF v = 5 THEN
    DROP INDEX IF EXISTS polaris_schema.idx_locations;
    CREATE INDEX idx_locations ON polaris_schema.entities USING btree (realm_id, catalog_id, location_without_scheme) WHERE location_without_scheme IS NOT NULL;
    UPDATE polaris_schema.version SET version_value = 6 WHERE version_key = 'version';
    v := 6;
  END IF;
  RAISE NOTICE 'Polaris schema at version %', v;
END
$migrate$;
