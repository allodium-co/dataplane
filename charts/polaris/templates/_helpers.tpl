{{/*
Expand the name of the chart.
*/}}
{{- define "polaris.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "polaris.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Chart label used in helm.sh/chart.
*/}}
{{- define "polaris.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels applied to every resource.
*/}}
{{- define "polaris.labels" -}}
helm.sh/chart: {{ include "polaris.chart" . }}
{{ include "polaris.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels — used in matchLabels and pod template labels.
*/}}
{{- define "polaris.selectorLabels" -}}
app.kubernetes.io/name: {{ include "polaris.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
In-cluster base URL for the Polaris API (port 8181).
*/}}
{{- define "polaris.apiUrl" -}}
{{- printf "http://%s:%d" (include "polaris.fullname" .) (.Values.service.apiPort | int) }}
{{- end }}

{{/*
Polaris's config file, mounted at /deployments/config, which Quarkus reads as
config/application.properties under Polaris's working directory. Feature
flags go here rather than in the environment: Quarkus maps an environment
variable onto polaris.features."<FLAG>" only when some config source already
names that flag, and Polaris's own defaults name only a few. Naming the flag
here also lets an operator override it from extraEnv as
POLARIS_FEATURES__<FLAG>_. The deployment annotates its pod with a hash of
this, since Polaris reads the file only at start.
*/}}
{{- define "polaris.applicationProperties" -}}
{{- if not (kindIs "bool" .Values.dropWithPurge) }}
{{- fail "dropWithPurge must be true or false" }}
{{- end -}}
polaris.features."DROP_WITH_PURGE_ENABLED"={{ .Values.dropWithPurge }}
{{ end -}}

{{/*
SQL the schema-bootstrap Job runs with psql, as Polaris's own role, before the
admin tool. Polaris never migrates its JDBC schema itself: it refuses the first
request to a realm whose recorded schema version is not the one it was built
for, and its admin tool neither creates the schema nor upgrades tables that
already exist. So this creates polaris_schema (the admin tool's bootstrap
creates the tables in it), and on a database an older Polaris left behind,
brings the tables to the version the pinned Polaris needs, one version step at
a time, before the new Polaris starts. A fresh database is left to the
bootstrap, which creates the current tables.

The target version (6) belongs to appVersion: a Polaris that ships a new schema
version needs its step added here and the bound below raised with it. A
version outside the supported range fails the Job, and with it the install or
upgrade, rather than letting Polaris start on tables it cannot use: below 4 is
older than any Polaris this chart has shipped, above 6 means a newer Polaris
already wrote the database (a downgrade).

Polaris's role owns its database and every table the bootstrap created, so no
step needs a superuser. psql runs it as one statement batch, so a failed step
leaves the database as it was.

It reaches psql through a container command, where Kubernetes reads $(NAME)
as a variable and $$ as an escaped $. So the function body is quoted with a
named tag, $migrate$, never $$, and nothing here may contain $$ or $(.
*/}}
{{- define "polaris.schemaSQL" -}}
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
{{- end }}
