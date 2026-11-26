{{- define "agent.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "agent.fullname" -}}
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

{{- define "agent.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "agent.labels" -}}
helm.sh/chart: {{ include "agent.chart" . }}
{{ include "agent.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "agent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- /*
Fails the render on a tool catalog entry the agent could not run safely. An
image must be pinned by digest so a session runs exactly the released image
and a moved tag cannot swap it; an empty image is allowed and means the tool
is not offered. Every entry needs its port, and every size its requests.
Renders nothing; deployment.yaml includes it so every render of the agent
runs it.
*/ -}}
{{- define "agent.validateTools" -}}
{{- $catalog := (.Values.tools | default dict).catalog | default dict }}
{{- range $key, $tool := $catalog }}
{{- $tool = $tool | default dict }}
{{- with $tool.image }}
{{- if not (regexMatch `^[^@\s]+@sha256:[a-f0-9]{64}$` .) }}
{{- fail (printf "tools.catalog.%s.image %q must be pinned by digest (repository@sha256:<64 lowercase hex>), or empty to not offer the tool" $key .) }}
{{- end }}
{{- end }}
{{- if not $tool.port }}
{{- fail (printf "tools.catalog.%s.port must be set: the tool's HTTP port, the container port named http" $key) }}
{{- end }}
{{- range $size, $spec := ($tool.sizes | default dict) }}
{{- if not ($spec | default dict).requests }}
{{- fail (printf "tools.catalog.%s.sizes.%s.requests must be set: the scheduler reserves a session's requests" $key $size) }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
