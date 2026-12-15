{{- /*
Helpers shared by the query log's templates (query-log-*.yaml).

Every finished Trino query, successful or failed, becomes one OpenTelemetry
log record inside this namespace. Each warehouse coordinator POSTs Trino's
query-completed event to the Collector (Trino's HTTP event listener, which
the agent configures on the warehouses it starts); the Collector maps it to
the database semantic-convention attributes and exports it to the query-log
service (query-log-service.yaml), which inserts it into the query history in
the data plane's own Postgres. Query text is customer data, so the record
never leaves the cluster unless the customer adds an exporter, and the agent
never sees an event: the coordinators post straight to the Collector.

Browsers read the history back through the gateway from the query-log
reader, which the storage chart runs beside Postgres, in the storage
namespace (allodium-dataplane-postgres, queryHistory.reader). It holds the
role that may only SELECT, so this namespace, where the agent's Role reaches
and users' code runs, holds only the writer's INSERT-only credential. The
agent only names the reader's Service in the gateway's routes; the history
never passes through the agent.

Audit records and operations telemetry never share a pipeline. The Collector
has exactly one, logs/audit; its own health metrics are its internal
telemetry, scraped from :8888, not a second pipeline.
*/ -}}

{{- /*
"true" when the Collector renders, "" otherwise. It renders only when
queryLog.enabled is true and the agent is enabled: without the agent there
are no warehouses, so nothing would post to it.

The agent's values are read defensively: a disabled subchart contributes no
defaults.
*/ -}}
{{- define "allodium-dataplane-compute.storageNamespace" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- dig "namespaces" "storage" "" $install | default (required "networkPolicy.storageNamespace is required" .Values.networkPolicy.storageNamespace) -}}
{{- end -}}

{{- define "allodium-dataplane-compute.queryLog.enabled" -}}
{{- $ql := .Values.queryLog | default dict -}}
{{- if and $ql.enabled (include "allodium-dataplane-compute.agentEnabled" .) -}}
true
{{- end -}}
{{- end -}}

{{- /*
Pod labels. The query-log NetworkPolicies select the Collector on exactly
these, so they are part of the chart's contract, not decoration.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.labels" -}}
app.kubernetes.io/name: query-log-collector
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: collector
{{- end -}}

{{- /*
Where warehouses post their events: the Collector's Service, in the same
namespace as every warehouse, on the receiver's port and path in the config
below. allodium-agent.compute.queryLogCollectorUrl must equal it; see
queryLog.check.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.serviceUrl" -}}
http://query-log-collector:8088/v1/trino/events
{{- end -}}

{{- /*
The query-log service's name, and the OTLP/HTTP endpoint the Collector
exports to: its Service, in this namespace, on the port its pods listen on
(query-log-service.yaml). The otlp_http exporter appends /v1/logs.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.serviceName" -}}
query-log
{{- end -}}

{{- define "allodium-dataplane-compute.queryLog.serviceEndpoint" -}}
http://{{ include "allodium-dataplane-compute.queryLog.serviceName" . }}:4318
{{- end -}}

{{- /*
The query-log service's pod labels. #18 admits the Collector to the pods
with exactly these, #2c lets only them reach Postgres, and the storage
chart's Postgres admits ingress from the compute namespace on the name and
component, so they are part of both charts' contract, not decoration.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.serviceLabels" -}}
app.kubernetes.io/name: {{ include "allodium-dataplane-compute.queryLog.serviceName" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: service
{{- end -}}

{{- /*
"true" when the gateway serves query-history reads, "" otherwise: with the
query log and the gateway both. The gateway is the reader's only client.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.gatewayReads" -}}
{{- if and (include "allodium-dataplane-compute.queryLog.enabled" .) (include "allodium-dataplane-compute.gateway.enabled" .) -}}
true
{{- end -}}
{{- end -}}

{{- /*
Where the gateway sends query-history reads: the storage chart's
query-log-reader Service, in networkPolicy.storageNamespace, on the port its
pods listen on. allodium-agent.gatewayQueryLogUrl must equal it; see
queryLog.check.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.readerUrl" -}}
http://query-log-reader.{{ include "allodium-dataplane-compute.storageNamespace" . }}.svc.cluster.local:8080
{{- end -}}

{{- /*
The labels of the storage chart's reader pods that #2d selects. Part of both
charts' contract: the storage chart's reader pods must carry exactly these.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.readerLabels" -}}
app.kubernetes.io/name: query-log
app.kubernetes.io/component: reader
{{- end -}}

{{- /*
The query-log service's image, one full reference. Empty falls back to the
published image at this chart's appVersion, which a release sets to its own
version, so the published chart runs the service built from the same tag; a
release also pins queryLog.service.image by digest.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.serviceImage" -}}
{{- $images := .Values.images | default ((.Values.global | default dict).images | default dict) -}}
{{- $manifestImg := (index $images "query-log" | default dict).ref | default "" -}}
{{- $svc := (.Values.queryLog | default dict).service | default dict -}}
{{- $manifestImg | default $svc.image | default (printf "ghcr.io/allodium-co/dataplane/query-log:%s" .Chart.AppVersion) -}}
{{- end -}}

{{- /*
A Postgres host: the override, the second element of the list it is called
with, or when that is empty the storage chart's Service postgres in
networkPolicy.storageNamespace, where allodium-dataplane-storage runs it and
the only namespace this chart's Postgres egress rules (#2b, #2c, #2e) open.
*/ -}}
{{- define "allodium-dataplane-compute.postgresHost" -}}
{{- $root := index . 0 -}}
{{- index . 1 | default (printf "postgres.%s.svc.cluster.local" (include "allodium-dataplane-compute.storageNamespace" $root)) -}}
{{- end -}}

{{- /*
The Postgres host the query-log service writes to:
queryLog.service.postgres.host, or the storage namespace's (postgresHost).
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.postgresHost" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $pg := ((.Values.queryLog | default dict).service | default dict).postgres | default dict -}}
{{- $override := dig "storage" "postgresHost" "" $install | default ($pg.host | default "") -}}
{{- include "allodium-dataplane-compute.postgresHost" (list . $override) -}}
{{- end -}}

{{- /*
Fails the render when the agent would point warehouses somewhere the chart
does not serve; renders nothing otherwise. Helm can't hand one value to a
subchart from the umbrella's, so every caller sets both, and a mismatch fails
quietly at runtime: Trino posts every event to a URL nothing answers and
drops it, so the query log stays empty with no error anywhere a user looks.

With the Collector rendered, allodium-agent.compute.queryLogCollectorUrl must
equal serviceUrl. Without it, the agent's URL must be empty, which turns the
warehouses' event listener off. With the agent disabled there are no
warehouses and nothing to agree on.

allodium-agent.gatewayQueryLogUrl, where the agent routes the gateway's
history reads, follows the same terms against readerUrl: while the gateway
serves those reads (gatewayReads) it must equal readerUrl, so the route
never points at a Service nothing answers on; with the query log disabled
it must be empty, so the agent serves no such route. With the query log on
and the gateway off it may be empty or readerUrl: the agent serves gateway
routes only with a gateway domain, so it ignores the value, and this
chart's default stays valid for an install without the gateway.

Also fails when an extra exporter reuses a name the chart renders itself, so
the config never carries the same key twice.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.check" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- if include "allodium-dataplane-compute.agentEnabled" . -}}
{{- $agentUrl := ($agent.compute | default dict).queryLogCollectorUrl | default "" | toString -}}
{{- $want := include "allodium-dataplane-compute.queryLog.serviceUrl" . -}}
{{- $wantReader := include "allodium-dataplane-compute.queryLog.readerUrl" . -}}
{{- $readerUrl := ternary $wantReader ($agent.gatewayQueryLogUrl | default "" | toString) $hasInstall -}}
{{- if include "allodium-dataplane-compute.queryLog.enabled" . -}}
{{- if ne $agentUrl $want -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.compute.queryLogCollectorUrl %q must equal %q, the query-log Collector's Service. Warehouses post every finished query's event to the agent's URL, so any other value sends them where nothing answers and every event is dropped. Set it to %q, or set queryLog.enabled to false and the agent's URL to empty." $agentUrl $want $want) -}}
{{- end -}}
{{- $collector := (.Values.queryLog | default dict).collector | default dict -}}
{{- $extraExporters := ternary (dig "queryLog" "collector" "extraExporters" dict $install) ($collector.extraExporters | default dict) $hasInstall -}}
{{- range $name := keys ($extraExporters | default dict) | sortAlpha -}}
{{- if has $name (list "debug" "otlp_http/query-log") -}}
{{- fail (printf "allodium-dataplane-compute: queryLog.collector.extraExporters has an exporter named %q, a name the chart renders itself. Give it another name, such as %q." $name (printf "%s/custom" (splitList "/" $name | first))) -}}
{{- end -}}
{{- end -}}
{{- if include "allodium-dataplane-compute.queryLog.gatewayReads" . -}}
{{- if ne $readerUrl $wantReader -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.gatewayQueryLogUrl %q must equal %q, the query-log reader's Service in networkPolicy.storageNamespace. The agent routes the gateway's query-history reads to this URL, so any other value sends them where nothing answers and the history never loads. Set it to %q." $readerUrl $wantReader $wantReader) -}}
{{- end -}}
{{- else if not (has $readerUrl (list "" $wantReader)) -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.gatewayQueryLogUrl %q must be empty or %q, the query-log reader's Service in networkPolicy.storageNamespace. No gateway renders, so the agent serves no route with it yet, but any other value would send the history reads where nothing answers once the gateway is on. Set it to %q, or to empty." $readerUrl $wantReader $wantReader) -}}
{{- end -}}
{{- else -}}
{{- if $agentUrl -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.compute.queryLogCollectorUrl is %q but queryLog.enabled is false, so no Collector renders. Warehouses would post every finished query's event to a Service that does not exist and drop it. Set allodium-agent.compute.queryLogCollectorUrl to empty, or queryLog.enabled to true." $agentUrl) -}}
{{- end -}}
{{- if and (not $hasInstall) $readerUrl -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.gatewayQueryLogUrl is %q but queryLog.enabled is false, so there is no query history to read. The agent would route the gateway's query-history reads to a reader with nothing to serve. Set allodium-dataplane-compute.queryLog.enabled to true or empty." $readerUrl) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
The exporters the audit pipeline sends to, as a list of names, in a stable
order: the chart's own (debug, then otlp_http/query-log), then
queryLog.collector.extraExporters by name.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.exporterNames" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $ql := .Values.queryLog | default dict -}}
{{- $collector := $ql.collector | default dict -}}
{{- $extra := ternary (dig "queryLog" "collector" "extraExporters" dict $install) ($collector.extraExporters | default dict) $hasInstall -}}
{{- $names := list "debug" "otlp_http/query-log" -}}
{{- range $name := keys ($extra | default dict) | sortAlpha -}}
{{- $names = append $names $name -}}
{{- end -}}
{{- toJson $names -}}
{{- end -}}

{{- /*
Pull secrets for the Collector pod: allodium-agent.imagePullSecrets plus
queryLog.collector.imagePullSecrets. A customer who mirrors the platform's
images into one private registry configures its pull secret once, on the
agent, and the Collector pulls from the same place; a list here is added to
the agent's, never swapped in. Renders nothing when neither is set.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.imagePullSecrets" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- if gt (len $install) 0 -}}
{{- with (dig "secrets" "imagePull" "compute" (list) $install) }}
imagePullSecrets:
  {{- range . }}
  - name: {{ . | quote }}
  {{- end }}
{{- end }}
{{- else -}}
{{- $own := ((.Values.queryLog | default dict).collector | default dict).imagePullSecrets | default list -}}
{{- $agent := ((index .Values "allodium-agent") | default dict).imagePullSecrets | default list -}}
{{- with (concat $agent $own | uniq) }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
{{- end -}}

{{- /*
Pull secrets for the query-log service pod, on the same terms as the
Collector's: allodium-agent.imagePullSecrets plus
queryLog.service.imagePullSecrets. The service's image is published beside
the agent's, so a mirror set up for the agent serves it without configuring
it twice. Renders nothing when neither is set.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.serviceImagePullSecrets" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- if gt (len $install) 0 -}}
{{- with (dig "secrets" "imagePull" "compute" (list) $install) }}
imagePullSecrets:
  {{- range . }}
  - name: {{ . | quote }}
  {{- end }}
{{- end }}
{{- else -}}
{{- $own := ((.Values.queryLog | default dict).service | default dict).imagePullSecrets | default list -}}
{{- $agent := ((index .Values "allodium-agent") | default dict).imagePullSecrets | default list -}}
{{- with (concat $agent $own | uniq) }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
{{- end -}}

{{- /*
The Collector's configuration, as YAML text. The comments stay in the
rendered ConfigMap on purpose, for whoever reads the live config.
*/ -}}
{{- define "allodium-dataplane-compute.queryLog.config" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $ql := .Values.queryLog | default dict -}}
{{- $collector := $ql.collector | default dict -}}
{{- /*
  OTTL has no loop and no function that maps over a slice, so the input
  tables are copied one statement per index, up to this many. A query that
  read more keeps the first ones and is marked truncated.
*/ -}}
{{- $tablesReadMax := 64 -}}
{{- /*
  The disk queue every chart exporter sends through, sized in bytes so it
  holds as many events as the volume can, whatever their size; a count of
  requests would fill at a thousand queries however small they are. Full,
  it blocks rather than drops: the request to the receiver waits, and Trino
  retries an event it gets no answer for.
*/ -}}
{{- $installMaxBytes := dig "queryLog" "collector" "queueMaxBytes" 0 $install | int64 -}}
{{- $maxBytes := ternary $installMaxBytes (($collector.queue | default dict).maxBytes | default 805306368 | int64) (and $hasInstall (gt $installMaxBytes 0)) -}}
{{- $sendingQueue := printf "sending_queue:\n  enabled: true\n  storage: file_storage/queue\n  sizer: bytes\n  queue_size: %d\n  block_on_overflow: true" $maxBytes -}}
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
  # The exporters' sending queues live here, on the PersistentVolumeClaim, so
  # a restart or an unreachable destination doesn't lose accepted events.
  file_storage/queue:
    directory: /var/lib/otelcol/queue
    create_directory: true
receivers:
  webhook_event/trino:
    endpoint: 0.0.0.0:8088
    path: /v1/trino/events
    health_path: /health
    # Copies the warehouse's ID header onto the record. The regex is what
    # admits a header at all: without it no header is copied, and it admits
    # this one only.
    convert_headers_to_attributes: true
    header_attribute_regex: "(?i)^x-allodium-warehouse-id$"
    # 16 MiB. The receiver's default answers 400 to bodies above roughly
    # 100 KB, a CREATE TABLE AS event alone runs to about 200 KB, and Trino
    # drops an event it got a 4xx for instead of retrying it.
    max_request_body_size: 16777216
    # The receiver answers only once the record is on the disk queue, and
    # that write can take most of a second, the first one after a start
    # especially. Its 500ms defaults close the connection before the answer,
    # so Trino sends the same event again. 10s is the most the receiver
    # accepts. read_timeout bounds reading the request headers; write_timeout
    # bounds the rest of the request, handling included.
    read_timeout: 10s
    write_timeout: 10s
processors:
  # First, so an overloaded Collector refuses events (Trino retries them)
  # before it parses any. No batch processor: it would hold records in
  # memory, outside the disk queue, where a restart loses them.
  memory_limiter:
    check_interval: 1s
    limit_percentage: 80
    spike_limit_percentage: 20
  # Maps Trino's query-completed event to the database semantic conventions.
  # error_mode propagate: a body that is not JSON fails the request (HTTP
  # 500, counted in otelcol_receiver_refused_log_records), so Trino retries
  # it rather than a half-mapped record being stored. The body is emptied at
  # the end: the plan and statistics never land in the record, only the
  # attributes set here. Query results are never in the event at all.
  transform/trino:
    error_mode: propagate
    log_statements:
      - 'set(log.cache, ParseJSON(log.body))'
      - 'set(resource.attributes["service.name"], "trino")'
      - 'set(log.attributes["db.system.name"], "trino")'
      - 'set(log.attributes["db.query.text"], log.cache["metadata"]["query"]) where log.cache["metadata"]["query"] != nil'
      - 'set(log.attributes["db.operation.name"], log.cache["metadata"]["updateType"]) where log.cache["metadata"]["updateType"] != nil'
      - 'set(log.attributes["db.operation.name"], log.cache["context"]["queryType"]) where log.attributes["db.operation.name"] == nil and log.cache["context"]["queryType"] != nil'
      - 'set(log.attributes["db.namespace"], Concat([log.cache["context"]["catalog"], log.cache["context"]["schema"]], ".")) where log.cache["context"]["catalog"] != nil and log.cache["context"]["schema"] != nil'
      - 'set(log.attributes["trino.query.id"], log.cache["metadata"]["queryId"]) where log.cache["metadata"]["queryId"] != nil'
      - 'set(log.attributes["trino.query.state"], log.cache["metadata"]["queryState"]) where log.cache["metadata"]["queryState"] != nil'
      - 'set(log.attributes["trino.query.type"], log.cache["context"]["queryType"]) where log.cache["context"]["queryType"] != nil'
      - 'set(log.attributes["user.name"], log.cache["context"]["user"]) where log.cache["context"]["user"] != nil'
      {{- if include "allodium-dataplane-compute.gateway.enabled" . }}
      # The gateway sets Trino's trace token to the verified token's sub on
      # every query it forwards, so this is the subject of the user the query
      # ran as. The query log keys a user's own reads on it. Without the
      # gateway, a client chooses its own trace token, so none is recorded.
      - 'set(log.attributes["user.id"], log.cache["context"]["traceToken"]) where log.cache["context"]["traceToken"] != nil'
      {{- end }}
      - 'set(log.attributes["allodium.warehouse.id"], log.attributes["header.X-Allodium-Warehouse-Id"][0]) where log.attributes["header.X-Allodium-Warehouse-Id"] != nil'
      - 'set(log.attributes["trino.query.start_time"], log.cache["createTime"]) where log.cache["createTime"] != nil'
      - 'set(log.attributes["trino.query.end_time"], log.cache["endTime"]) where log.cache["endTime"] != nil'
      - 'set(log.time, Time(log.cache["endTime"], "%Y-%m-%dT%H:%M:%S.%sZ")) where log.cache["endTime"] != nil'
      - 'set(log.severity_number, SEVERITY_NUMBER_INFO)'
      - 'set(log.severity_text, "INFO")'
      - 'set(log.severity_number, SEVERITY_NUMBER_ERROR) where log.cache["failureInfo"] != nil'
      - 'set(log.severity_text, "ERROR") where log.cache["failureInfo"] != nil'
      - 'set(log.attributes["error.type"], log.cache["failureInfo"]["errorCode"]["name"]) where log.cache["failureInfo"]["errorCode"]["name"] != nil'
      - 'set(log.attributes["db.response.status_code"], String(log.cache["failureInfo"]["errorCode"]["code"])) where log.cache["failureInfo"]["errorCode"]["code"] != nil'
      - 'set(log.attributes["trino.error.message"], log.cache["failureInfo"]["failureMessage"]) where log.cache["failureInfo"]["failureMessage"] != nil'
      - 'set(log.attributes["db.response.returned_rows"], Int(log.cache["statistics"]["outputRows"])) where log.cache["statistics"]["outputRows"] != nil'
      - 'set(log.attributes["trino.query.output_bytes"], Int(log.cache["statistics"]["outputBytes"])) where log.cache["statistics"]["outputBytes"] != nil'
      - 'set(log.attributes["trino.query.read_rows"], Int(log.cache["statistics"]["processedInputRows"])) where log.cache["statistics"]["processedInputRows"] != nil'
      - 'set(log.attributes["trino.query.read_bytes"], Int(log.cache["statistics"]["processedInputBytes"])) where log.cache["statistics"]["processedInputBytes"] != nil'
      - 'set(log.attributes["trino.query.written_rows"], Int(log.cache["statistics"]["writtenRows"])) where log.cache["statistics"]["writtenRows"] != nil'
      - 'set(log.attributes["trino.query.written_bytes"], Int(log.cache["statistics"]["writtenBytes"])) where log.cache["statistics"]["writtenBytes"] != nil'
      - 'set(log.attributes["trino.query.tables_written"], [Concat([log.cache["ioMetadata"]["output"]["catalogName"], log.cache["ioMetadata"]["output"]["schema"], log.cache["ioMetadata"]["output"]["table"]], ".")]) where log.cache["ioMetadata"]["output"] != nil'
      - 'set(log.attributes["trino.query.tables_read"], []) where log.cache["ioMetadata"]["inputs"] != nil and Len(log.cache["ioMetadata"]["inputs"]) > 0'
      {{- range $i := until $tablesReadMax }}
      - 'append(log.attributes["trino.query.tables_read"], Concat([log.cache["ioMetadata"]["inputs"][{{ $i }}]["catalogName"], log.cache["ioMetadata"]["inputs"][{{ $i }}]["schema"], log.cache["ioMetadata"]["inputs"][{{ $i }}]["table"]], ".")) where log.cache["ioMetadata"]["inputs"] != nil and Len(log.cache["ioMetadata"]["inputs"]) > {{ $i }}'
      {{- end }}
      - 'set(log.attributes["trino.query.tables_read_truncated"], true) where log.cache["ioMetadata"]["inputs"] != nil and Len(log.cache["ioMetadata"]["inputs"]) > {{ $tablesReadMax }}'
      - 'delete_key(log.attributes, "header.X-Allodium-Warehouse-Id")'
      - 'set(log.body, "")'
# Every exporter the chart renders queues on disk (file_storage/queue).
exporters:
  # Writes to the Collector's own pod log. basic prints counts only; detailed
  # prints every record, query text included, into a log a cluster log agent
  # typically ships off to an operations platform.
  debug:
    verbosity: {{ (($collector.debug | default dict).verbosity | default "basic") | quote }}
    {{- $sendingQueue | nindent 4 }}
  # The query-log service, in this namespace. It stores each record in the
  # data plane's own Postgres and answers only after the row is committed.
  otlp_http/query-log:
    endpoint: {{ include "allodium-dataplane-compute.queryLog.serviceEndpoint" . | quote }}
    # Retry for as long as the service or its database is down (it answers
    # 503 then) instead of the default five minutes, after which a record is
    # dropped. The disk queue holds what arrives meanwhile.
    retry_on_failure:
      enabled: true
      max_elapsed_time: 0s
    {{- $sendingQueue | nindent 4 }}
  {{- $extra := ternary (dig "queryLog" "collector" "extraExporters" dict $install) ($collector.extraExporters | default dict) $hasInstall | default dict }}
  {{- range $name := keys $extra | sortAlpha }}
  {{ $name | quote }}:
    {{- toYaml (index $extra $name) | nindent 4 }}
  {{- end }}
service:
  extensions: [health_check, file_storage/queue]
  # The Collector's own health, including refused and failed log records:
  # the surface to alert on dropped events. Never a pipeline of its own, so
  # operations telemetry and audit records stay apart.
  telemetry:
    metrics:
      level: normal
      readers:
        - pull:
            exporter:
              prometheus:
                host: 0.0.0.0
                port: 8888
  pipelines:
    logs/audit:
      receivers: ["webhook_event/trino"]
      processors: ["memory_limiter", "transform/trino"]
      exporters: {{ include "allodium-dataplane-compute.queryLog.exporterNames" . }}
{{- end -}}
