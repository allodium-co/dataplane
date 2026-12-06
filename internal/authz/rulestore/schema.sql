-- The access-rule store, applied by Setup in database access_rules under
-- SET ROLE access_rules_owner, so that role, which cannot log in, owns the
-- schema, both tables and the trigger function, and the verifier, which
-- does log in, owns nothing and holds only the grants at the end. Every
-- statement is safe to repeat: Setup runs this on every install and
-- upgrade.

CREATE SCHEMA IF NOT EXISTS access_rules;

-- One row per rule in force. The rule itself is body, opaque to the store;
-- the other columns are what the store indexes, locks and checks on.
CREATE TABLE IF NOT EXISTS access_rules.rules (
  id          uuid PRIMARY KEY,
  catalog     text NOT NULL,
  -- An Iceberg namespace is a list of levels, so it is kept as one array
  -- and compared whole, never joined into a string a dot could make
  -- ambiguous.
  namespace   text[] NOT NULL,
  table_name  text NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('row_filter', 'column_mask')),
  -- The masked column, normalized by the caller, so the unique index below
  -- can hold a table to one mask per column. A table may have several row
  -- filters, so they have none.
  mask_key    text,
  body        jsonb NOT NULL,
  -- Raised by one on every update; a write that names a stale version is
  -- refused, so two editors cannot silently overwrite each other.
  version     bigint NOT NULL CHECK (version > 0),
  updated_at  timestamptz NOT NULL,
  updated_by  text NOT NULL,
  CONSTRAINT rules_mask_key_iff_column_mask CHECK ((kind = 'column_mask') = (mask_key IS NOT NULL))
);

-- The store takes a per-catalog lock and checks for an existing mask before
-- it writes one; this is the backstop should that check ever be bypassed.
CREATE UNIQUE INDEX IF NOT EXISTS rules_one_mask_per_column
  ON access_rules.rules (catalog, namespace, table_name, mask_key) WHERE mask_key IS NOT NULL;
-- Listing one table's rules, and, by its prefix, one catalog's.
CREATE INDEX IF NOT EXISTS rules_by_table ON access_rules.rules (catalog, namespace, table_name);

-- The audit trail: one row per create, update or delete, written by the
-- trigger below in the same transaction as the change it records. It has
-- no foreign key to rules, because a deleted rule's history must outlive
-- it.
CREATE TABLE IF NOT EXISTS access_rules.history (
  seq            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  rule_id        uuid NOT NULL,
  catalog        text NOT NULL,
  namespace      text[] NOT NULL,
  table_name     text NOT NULL,
  action         text NOT NULL CHECK (action IN ('create', 'update', 'delete')),
  actor_subject  text NOT NULL,
  actor_name     text NOT NULL,
  at             timestamptz NOT NULL,
  previous       jsonb,
  new            jsonb,
  CONSTRAINT history_previous_iff_not_create CHECK ((action = 'create') = (previous IS NULL)),
  CONSTRAINT history_new_iff_not_delete CHECK ((action = 'delete') = (new IS NULL))
);

-- Reading a catalog's history newest first, a page at a time.
CREATE INDEX IF NOT EXISTS history_by_catalog ON access_rules.history (catalog, seq DESC);

-- Every change to a rule writes its history row here, so no role that may
-- change a rule can do it unrecorded, and none needs, or has, any write
-- privilege on history. The trigger, not the caller, decides the row: the
-- time is the changing statement's own start, statement_timestamp(), and
-- seq comes from the identity, so a change can be neither backdated nor
-- slotted between older ones. Not now(): that is the transaction's start,
-- and a session that holds a transaction open would stamp a later change
-- with an earlier time. The actor
-- is the one input it takes from the session: the store sets
-- access_rules.actor_subject and access_rules.actor_name with
-- set_config(..., true), local to the writing transaction, and a write
-- without a subject is refused. A pooled session keeps a placeholder
-- setting defined, as the empty string, after the transaction that set it,
-- so empty is refused as well as unset.
--
-- What this does not stop: whoever holds the verifier's password sets those
-- settings in its own session, so it can still change a rule under a forged
-- actor. It can no longer change a rule without a history row, nor edit,
-- delete or backdate one.
--
-- A rule's id, table and kind are what its history is keyed and read by,
-- so an update that changes them is refused, as the store never does.
--
-- SECURITY DEFINER runs it as the owner, which may insert into history;
-- search_path is pinned, and every name in the body is qualified, so
-- nothing the writing session sets can redirect one.
CREATE OR REPLACE FUNCTION access_rules.record_change() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  subject text := pg_catalog.current_setting('access_rules.actor_subject', true);
  actor   text := coalesce(pg_catalog.current_setting('access_rules.actor_name', true), '');
BEGIN
  IF subject IS NULL OR subject = '' THEN
    RAISE EXCEPTION 'access_rules: a rule change needs access_rules.actor_subject set in its transaction';
  END IF;
  IF TG_OP = 'INSERT' THEN
    INSERT INTO access_rules.history
      (rule_id, catalog, namespace, table_name, action, actor_subject, actor_name, at, previous, new)
      VALUES (NEW.id, NEW.catalog, NEW.namespace, NEW.table_name, 'create', subject, actor, pg_catalog.statement_timestamp(), NULL, NEW.body);
  ELSIF TG_OP = 'UPDATE' THEN
    IF (NEW.id, NEW.catalog, NEW.namespace, NEW.table_name, NEW.kind)
       IS DISTINCT FROM (OLD.id, OLD.catalog, OLD.namespace, OLD.table_name, OLD.kind) THEN
      RAISE EXCEPTION 'access_rules: a rule''s id, table and kind never change';
    END IF;
    INSERT INTO access_rules.history
      (rule_id, catalog, namespace, table_name, action, actor_subject, actor_name, at, previous, new)
      VALUES (NEW.id, NEW.catalog, NEW.namespace, NEW.table_name, 'update', subject, actor, pg_catalog.statement_timestamp(), OLD.body, NEW.body);
  ELSE
    INSERT INTO access_rules.history
      (rule_id, catalog, namespace, table_name, action, actor_subject, actor_name, at, previous, new)
      VALUES (OLD.id, OLD.catalog, OLD.namespace, OLD.table_name, 'delete', subject, actor, pg_catalog.statement_timestamp(), OLD.body, NULL);
  END IF;
  RETURN NULL;
END
$$;
-- A trigger runs its function without checking EXECUTE, so no role needs
-- it, and no role can call it directly.
REVOKE ALL ON FUNCTION access_rules.record_change() FROM PUBLIC;

CREATE OR REPLACE TRIGGER rules_record_change AFTER INSERT OR UPDATE OR DELETE ON access_rules.rules
  FOR EACH ROW EXECUTE FUNCTION access_rules.record_change();

-- Grants are reset to exactly these on every run, so a privilege added by
-- hand, or one an older version of this file gave, does not survive an
-- upgrade.
REVOKE ALL ON SCHEMA access_rules FROM PUBLIC, access_rules_verifier;
GRANT USAGE ON SCHEMA access_rules TO access_rules_verifier;
REVOKE ALL ON access_rules.rules, access_rules.history FROM PUBLIC, access_rules_verifier;
GRANT SELECT, INSERT, UPDATE, DELETE ON access_rules.rules TO access_rules_verifier;
-- The verifier only reads the audit trail; the trigger writes it.
GRANT SELECT ON access_rules.history TO access_rules_verifier;
