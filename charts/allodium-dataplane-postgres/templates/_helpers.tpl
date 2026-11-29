{{/*
Full image reference of the query-log binary the setup and retention Jobs
run. A release pins setup.image by digest; without it the chart runs the
image published with the same version as the chart.
*/}}
{{- define "allodium-dataplane-postgres.queryLogImage" -}}
{{- .Values.setup.image | default (printf "ghcr.io/allodium-co/dataplane/query-log:%s" .Chart.AppVersion) -}}
{{- end -}}

{{/*
queryHistory.retentionMonths, checked and printed as an integer. Retention
drops whole monthly partitions, so a fraction has no meaning; the upper bound
keeps a typo from silently keeping data for centuries.
*/}}
{{- define "allodium-dataplane-postgres.retentionMonths" -}}
{{- $v := .Values.queryHistory.retentionMonths -}}
{{- $msg := printf "queryHistory.retentionMonths must be a whole number of months from 1 to 120, got %v" $v -}}
{{- if not (or (kindIs "int" $v) (kindIs "int64" $v) (kindIs "float64" $v)) -}}
{{- fail $msg -}}
{{- end -}}
{{- $f := float64 $v -}}
{{- if or (ne $f (floor $f)) (lt $f 1.0) (gt $f 120.0) -}}
{{- fail $msg -}}
{{- end -}}
{{- int64 $f -}}
{{- end -}}

{{/*
Pod and container security settings shared by the setup and retention Jobs:
the query-log image is a static binary that runs as 65532 and writes nothing
to disk.
*/}}
{{- define "allodium-dataplane-postgres.jobPodSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "allodium-dataplane-postgres.jobContainerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop:
    - ALL
{{- end -}}
