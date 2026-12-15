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

{{- define "polaris.jobVersionSuffix" -}}
{{- regexReplaceAll "[^a-z0-9-]+" (lower .Chart.Version) "-" | trimAll "-" -}}
{{- end }}

{{- define "polaris.versionedJobName" -}}
{{- $base := index . 0 -}}
{{- $root := index . 1 -}}
{{- $ver := include "polaris.jobVersionSuffix" $root -}}
{{- $rev := int ($root.Release.Revision | default 1) -}}
{{- $revSuffix := "" -}}
{{- if gt $rev 1 -}}
{{- $revSuffix = printf "-r%d" $rev -}}
{{- end -}}
{{- $suffix := printf "-%s%s" $ver $revSuffix -}}
{{- $maxBase := sub 63 (len $suffix) -}}
{{- if lt (int $maxBase) 1 -}}
{{- printf "%s%s" ($base | trunc 1 | trimSuffix "-") $suffix | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s%s" ($base | trunc (int $maxBase) | trimSuffix "-") $suffix -}}
{{- end -}}
{{- end }}

{{- define "polaris.schemaVersion" -}}
6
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
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $drop := .Values.dropWithPurge -}}
{{- if gt (len $install) 0 -}}
{{- $cat := $install.catalog | default dict -}}
{{- if hasKey $cat "dropWithPurge" -}}
{{- $drop = $cat.dropWithPurge -}}
{{- end -}}
{{- end -}}
{{- if not (kindIs "bool" $drop) }}
{{- fail "dropWithPurge must be true or false" }}
{{- end -}}
polaris.features."DROP_WITH_PURGE_ENABLED"={{ $drop }}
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

The SQL lives in files/schema-migration.sql rather than here so that
test/polarisschema runs the very text this renders against a real Postgres:
Polaris's v4 and v5 schemas migrated by it must equal a fresh database of the
pinned Polaris, and a refused version must leave the database untouched. The
file is rendered as it is, header comment included.

The target version (6) belongs to appVersion: a Polaris that ships a new schema
version needs its step added to the file and the bound there raised with it,
and its schema vendored into test/polarisschema/testdata. A version outside
the supported range fails the Job, and with it the install or upgrade, rather
than letting Polaris start on tables it cannot use: below 4 is older than any
Polaris this chart has shipped, above 6 means a newer Polaris already wrote
the database (a downgrade).

Polaris's role owns its database and every table the bootstrap created, so no
step needs a superuser. psql runs it as one statement batch, so a failed step
leaves the database as it was.

It reaches psql through a container command, where Kubernetes reads $(NAME)
as a variable and $$ as an escaped $. So the function body is quoted with a
named tag, $migrate$, never $$, and nothing in the file may contain $$ or $(:
the render fails if it does.
*/}}
{{- define "polaris.schemaSQL" -}}
{{- $sql := .Files.Get "files/schema-migration.sql" | trim }}
{{- if not $sql }}
{{- fail "polaris: files/schema-migration.sql is missing or empty, so the schema-bootstrap Job would not migrate Polaris's database." }}
{{- end }}
{{- if or (contains "$$" $sql) (contains "$(" $sql) }}
{{- fail "polaris: files/schema-migration.sql contains $$ or $(, which Kubernetes rewrites in a container command. Quote a DO body with a named tag such as $migrate$." }}
{{- end }}
{{- $sql }}
{{- end }}

{{/*
Full image reference from a {repository, tag, digest} map with a fallback tag.
An explicit tag wins, otherwise digest (which must be sha256:<64 hex>),
otherwise the fallback tag.
*/}}
{{- define "polaris.imageRef" -}}
{{- $img := index . 0 -}}
{{- $fallbackTag := index . 1 -}}
{{- if $img.tag -}}
{{- printf "%s:%s" $img.repository (toString $img.tag) -}}
{{- else if $img.digest -}}
{{- if not (regexMatch `^sha256:[a-f0-9]{64}$` $img.digest) -}}
{{- fail (printf "polaris: image digest %q for %s must be sha256:<64 lowercase hex>" $img.digest $img.repository) -}}
{{- end -}}
{{- printf "%s@%s" $img.repository $img.digest -}}
{{- else -}}
{{- printf "%s:%s" $img.repository $fallbackTag -}}
{{- end -}}
{{- end }}

{{- define "polaris.manifestImage" -}}
{{- $root := index . 0 -}}
{{- $key := index . 1 -}}
{{- $imgs := $root.Values.images | default (($root.Values.global | default dict).images | default dict) -}}
{{- $spec := index $imgs $key | default dict -}}
{{- if $spec.ref -}}
{{- $spec.ref -}}
{{- else if and $spec.repository $spec.tag -}}
{{- printf "%s:%s" $spec.repository (toString $spec.tag) -}}
{{- else if and $spec.repository $spec.digest -}}
{{- printf "%s@%s" $spec.repository $spec.digest -}}
{{- end -}}
{{- end }}

{{- define "polaris.serverImage" -}}
{{- $fromManifest := include "polaris.manifestImage" (list . "polaris") -}}
{{- if $fromManifest -}}
{{- $fromManifest -}}
{{- else -}}
{{- include "polaris.imageRef" (list .Values.image .Chart.AppVersion) -}}
{{- end -}}
{{- end }}

{{- define "polaris.adminToolImage" -}}
{{- $fromManifest := include "polaris.manifestImage" (list . "polaris-admin-tool") -}}
{{- if $fromManifest -}}
{{- $fromManifest -}}
{{- else -}}
{{- $img := .Values.adminToolImage | default dict -}}
{{- $repo := $img.repository | default "apache/polaris-admin-tool" -}}
{{- $tag := $img.tag | default .Values.image.tag -}}
{{- include "polaris.imageRef" (list (dict "repository" $repo "tag" $tag "digest" ($img.digest | default "")) .Chart.AppVersion) -}}
{{- end -}}
{{- end }}

{{- define "polaris.postgresClientImage" -}}
{{- $fromManifest := include "polaris.manifestImage" (list . "postgres") -}}
{{- if $fromManifest -}}
{{- $fromManifest -}}
{{- else -}}
{{- include "polaris.imageRef" (list .Values.persistence.postgres.clientImage "14") -}}
{{- end -}}
{{- end }}

{{- define "polaris.catalogImage" -}}
{{- $fromManifest := include "polaris.manifestImage" (list . "alpine-curl") -}}
{{- if $fromManifest -}}
{{- $fromManifest -}}
{{- else -}}
{{- include "polaris.imageRef" (list .Values.catalog.image "8.20.0") -}}
{{- end -}}
{{- end }}

{{- define "polaris.waitForPostgresImage" -}}
{{- $fromManifest := include "polaris.manifestImage" (list . "busybox") -}}
{{- if $fromManifest -}}
{{- $fromManifest -}}
{{- else -}}
{{- .Values.waitForPostgres.image -}}
{{- end -}}
{{- end }}
