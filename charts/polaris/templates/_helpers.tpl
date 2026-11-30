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
