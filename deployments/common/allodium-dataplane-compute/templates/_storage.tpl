{{- /*
Helpers for how the Trino warehouses get access to table files.

Two modes, and Polaris and the agent must be in the same one:
- vended (polaris.s3.credentialVending and
  allodium-agent.compute.vendedCredentials both true, the default): the
  warehouses hold no object-store key, and Polaris vends each query
  credentials scoped to its tables.
- catalog-only (both false), for stores without STS: the warehouses read
  files with the bucket-wide key, and Polaris only decides which tables each
  user can load.
*/ -}}

{{- /*
The value of key in dict m as a string, or "true" when it is absent or null.
Both flags default to true in their subcharts; reading an absent one as true
keeps the check right for a values tree that has not got the default yet.
*/ -}}
{{- define "allodium-dataplane-compute.storage.flag" -}}
{{- $m := index . 0 | default dict -}}
{{- $key := index . 1 -}}
{{- if and (hasKey $m $key) (not (kindIs "invalid" (index $m $key))) -}}
{{- index $m $key | toString -}}
{{- else -}}
true
{{- end -}}
{{- end -}}

{{- /*
Fails the render when Polaris and the agent disagree on the storage mode;
renders nothing otherwise. Helm can't hand one value to two subcharts, so
every caller sets both, and either mismatch fails only at runtime:
- Polaris catalog-only, warehouses expecting vended credentials: Polaris
  vends nothing, so every query fails with "no credentials are available".
- Polaris vending, warehouses holding the key: queries work, but the
  warehouses silently read files with the bucket-wide key instead of the
  table-scoped credentials, so a user's grants no longer bound their reads.

Polaris is always installed by this chart (it has no condition); the check
runs only when the agent is enabled too, since only the agent starts
warehouses. A disabled agent contributes no defaults, so its values are read
defensively.
*/ -}}
{{- define "allodium-dataplane-compute.storage.checkCredentialMode" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- if eq (len $install) 0 -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- if $agent.enabled -}}
{{- $polaris := .Values.polaris | default dict -}}
{{- $polarisVended := include "allodium-dataplane-compute.storage.flag" (list $polaris.s3 "credentialVending") -}}
{{- $agentVended := include "allodium-dataplane-compute.storage.flag" (list $agent.compute "vendedCredentials") -}}
{{- if ne $polarisVended $agentVended -}}
{{- fail (printf "allodium-dataplane-compute: polaris.s3.credentialVending (%s) must equal allodium-agent.compute.vendedCredentials (%s). With Polaris in catalog-only mode and warehouses expecting vended credentials, every query fails with \"no credentials are available\"; with Polaris vending and warehouses holding the bucket-wide key, the warehouses silently read files with that key instead of credentials scoped to each table. Set both true (vended, the default; needs STS on the object store) or both false (catalog-only, for stores without STS)." $polarisVended $agentVended) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
