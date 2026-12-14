{{- /*
Helpers for how the rest of this umbrella reaches the Polaris subchart.

Polaris has no enable switch here: it is an unconditional dependency, so its
Service always renders. Helm can't hand a subchart one of its sibling's
values, so whatever needs Polaris's address either derives it here, from the
Polaris values, or is checked against this derivation.
*/ -}}

{{- /*
Polaris's in-namespace base URL, http://<Service>:<apiPort>, with no path.

The Polaris values are read defensively, defaulting to the subchart's own
defaults. The Service name follows polaris.fullname: fullnameOverride (this
umbrella sets "polaris"), else the release-derived name. The port is
polaris.service.apiPort, 8181 by default.
*/ -}}
{{- define "allodium-dataplane-compute.polaris.url" -}}
{{- $polaris := .Values.polaris | default dict -}}
{{- $name := $polaris.fullnameOverride | default "" -}}
{{- if not $name -}}
{{- $chartName := $polaris.nameOverride | default "polaris" -}}
{{- $name = ternary .Release.Name (printf "%s-%s" .Release.Name $chartName) (contains $chartName .Release.Name) -}}
{{- end -}}
{{- $port := dig "service" "apiPort" 8181 $polaris | int -}}
{{- printf "http://%s:%d" ($name | trunc 63 | trimSuffix "-") $port -}}
{{- end -}}

{{- /*
Fails the render when the agent would reach the catalog anywhere but this
release's Polaris; renders nothing otherwise. The agent, and every Trino
warehouse and Spark Connect cluster it starts, load tables from
allodium-agent.compute.icebergRestUrl. A subchart can't read Polaris's
values, so the agent's URL is set by hand, and a value that drifts from the
Polaris Service (a renamed Service, a changed apiPort, an external URL)
points every engine at a Service that does not exist: queries fail at
runtime with nothing at install time to say why.

With the agent disabled there are no engines and nothing to agree on.
*/ -}}
{{- define "allodium-dataplane-compute.polaris.checkCatalogUrl" -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- if include "allodium-dataplane-compute.agentEnabled" . -}}
{{- $got := ($agent.compute | default dict).icebergRestUrl | default "" | toString -}}
{{- $want := printf "%s/api/catalog" (include "allodium-dataplane-compute.polaris.url" .) -}}
{{- if ne $got $want -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.compute.icebergRestUrl %q must equal %q, the Iceberg REST endpoint of the Polaris this chart installs (polaris.fullnameOverride, polaris.service.apiPort). The agent and every warehouse and Spark cluster it starts reach the catalog at this URL, so any other value points them at a Service that does not exist. Set it to %q, and change it together with polaris.fullnameOverride or polaris.service.apiPort." $got $want $want) -}}
{{- end -}}
{{- end -}}
{{- end -}}
