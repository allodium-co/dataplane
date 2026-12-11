{{/*
Full image reference of the query-log binary the setup and retention Jobs
run. A release pins setup.image by digest; without it the chart runs the
image published with the same version as the chart.
*/}}
{{- define "allodium-dataplane-postgres.queryLogImage" -}}
{{- .Values.setup.image | default (printf "ghcr.io/allodium-co/dataplane/query-log:%s" .Chart.AppVersion) -}}
{{- end -}}

{{/*
Full image reference of the Postgres StatefulSet: an explicit image.tag wins,
otherwise image.digest (which must be sha256:<64 hex>), otherwise
database.postgresVersion.
*/}}
{{- define "allodium-dataplane-postgres.postgresImage" -}}
{{- $img := .Values.image | default dict -}}
{{- $repo := $img.repository | default "postgres" -}}
{{- if $img.tag -}}
{{- printf "%s:%s" $repo (toString $img.tag) -}}
{{- else if $img.digest -}}
{{- if not (regexMatch `^sha256:[a-f0-9]{64}$` $img.digest) -}}
{{- fail (printf "allodium-dataplane-postgres: image.digest %q must be sha256:<64 lowercase hex>" $img.digest) -}}
{{- end -}}
{{- printf "%s@%s" $repo $img.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo .Values.database.postgresVersion -}}
{{- end -}}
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

{{/*
The query-log reader's pod labels. The compute chart's gateway egress policy
selects the reader in this namespace on the name and component, and this
chart's Postgres ingress and reader policies on all three, so they are part
of both charts' contract, not decoration. The compute namespace's writer
carries the same name; the component tells them apart.
*/}}
{{- define "allodium-dataplane-postgres.readerLabels" -}}
app.kubernetes.io/name: query-log
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: reader
{{- end -}}

{{/*
queryHistory.reader's token settings, checked, as YAML (issuer, audience,
jwksUri, caName, caKey). The reader accepts only tokens from this issuer for
this audience, signed by a key it fetches from jwksUri, so a reader missing
any of them could only refuse every request, and a key set fetched over
plain HTTP could be swapped in transit; failing the render says so at
install time instead of as a reader that never answers.
*/}}
{{- define "allodium-dataplane-postgres.readerSettings" -}}
{{- $r := .Values.queryHistory.reader | default dict -}}
{{- $issuer := $r.issuer | default "" | toString | trim -}}
{{- $audience := $r.audience | default "" | toString | trim -}}
{{- $jwksUri := $r.jwksUri | default "" | toString | trim -}}
{{- if not $issuer -}}
{{- fail "allodium-dataplane-postgres: queryHistory.reader.enabled is true but queryHistory.reader.issuer is empty. The query-log reader verifies every request's access token, so it needs the tenant identity: set it to the token issuer the gateway verifies against (allodium-agent.compute.jwt.issuer in the compute install)." -}}
{{- end -}}
{{- if not $audience -}}
{{- fail "allodium-dataplane-postgres: queryHistory.reader.enabled is true but queryHistory.reader.audience is empty. The query-log reader verifies every request's access token, so it needs the tenant identity: set it to the data-plane audience the gateway verifies against (allodium-agent.compute.jwt.audience in the compute install)." -}}
{{- end -}}
{{- if not $jwksUri -}}
{{- fail "allodium-dataplane-postgres: queryHistory.reader.enabled is true but queryHistory.reader.jwksUri is empty. The query-log reader fetches the token signing keys from it: set it to the tenant's live JWKS endpoint, the one the gateway uses (allodium-agent.compute.jwt.jwksUri in the compute install)." -}}
{{- end -}}
{{- if not (hasPrefix "https://" $jwksUri) -}}
{{- fail (printf "allodium-dataplane-postgres: queryHistory.reader.jwksUri %q must be an https:// URL. The reader trusts whatever keys it fetches there, so over plain HTTP anyone on the path could sign tokens it accepts. Set it to the tenant's https JWKS endpoint." $jwksUri) -}}
{{- end -}}
{{- $ca := $r.caSecretRef | default dict -}}
issuer: {{ $issuer | quote }}
audience: {{ $audience | quote }}
jwksUri: {{ $jwksUri | quote }}
caName: {{ $ca.name | default "" | quote }}
caKey: {{ $ca.key | default "ca.crt" | quote }}
{{- end -}}

{{/*
One egress rule to the control plane's public endpoint, where the reader
fetches the JWKS, at networkPolicy.controlPlane, with the compute chart's
semantics so both namespaces agree on where the control plane is: cidrs set
renders ipBlocks (cross-cluster); cidrs empty renders a namespaceSelector on
controlPlane.namespace (co-located harness).
*/}}
{{- define "allodium-dataplane-postgres.controlPlaneEgress" -}}
{{- $cp := .Values.networkPolicy.controlPlane | default dict -}}
- to:
    {{- with $cp.cidrs }}
    {{- range . }}
    - ipBlock:
        cidr: {{ . }}
    {{- end }}
    {{- else }}
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ $cp.namespace | default "ingress-nginx" }}
    {{- end }}
  ports:
    - protocol: TCP
      port: {{ $cp.port | default 443 }}
{{- end -}}

{{/*
One egress rule to the cluster DNS pods at networkPolicy.dns, with the
compute chart's semantics so both namespaces resolve names at the same
pods: a peer per podLabels entry, pairing the namespace with that label set
in a single element so both are ANDed, plus an ipBlock per cidr, on UDP and
TCP of each port. An empty label set or port list would select the whole namespace or
every port, so either fails the render instead.
*/}}
{{- define "allodium-dataplane-postgres.dnsEgress" -}}
{{- $dns := .Values.networkPolicy.dns | default dict -}}
{{- $ns := required "allodium-dataplane-postgres: networkPolicy.dns.namespace is required: the namespace the cluster DNS pods run in (kube-system on most clusters)." $dns.namespace -}}
{{- if not (kindIs "slice" $dns.podLabels) -}}
{{- fail "allodium-dataplane-postgres: networkPolicy.dns.podLabels must be a list of label sets, one per kind of DNS pod, e.g. [{k8s-app: kube-dns}]." -}}
{{- end -}}
{{- if not $dns.podLabels -}}
{{- fail "allodium-dataplane-postgres: networkPolicy.dns.podLabels is empty, so the query-log reader's DNS egress would name no DNS pod. Set it to the cluster DNS pods' label sets ([{k8s-app: kube-dns}] on most clusters)." -}}
{{- end -}}
{{- range $dns.podLabels -}}
{{- if not (and (kindIs "map" .) .) -}}
{{- fail (printf "allodium-dataplane-postgres: networkPolicy.dns.podLabels has an empty or non-map entry, and an empty label set would let the query-log reader's DNS egress reach every pod in %s. Give each entry the labels of one kind of DNS pod." $ns) -}}
{{- end -}}
{{- end -}}
{{- if not $dns.ports -}}
{{- fail "allodium-dataplane-postgres: networkPolicy.dns.ports is empty, so the query-log reader's DNS egress would allow every port. Set it to the DNS pods' own ports ([53] on most clusters)." -}}
{{- end -}}
- to:
    {{- range $dns.podLabels }}
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ $ns }}
      podSelector:
        matchLabels:
          {{- toYaml . | nindent 10 }}
    {{- end }}
    {{- range $dns.cidrs }}
    - ipBlock:
        cidr: {{ . }}
    {{- end }}
  ports:
    {{- range $dns.ports }}
    - protocol: UDP
      port: {{ . }}
    - protocol: TCP
      port: {{ . }}
    {{- end }}
{{- end -}}

{{/*
Validated role Secret configuration as YAML: all (all 5 role Secrets in this
namespace), shared (only the 3 mirrored into clientNamespace: polaris, writer
and access-rule verifier), mirror (bool) and clientNamespace. Refuses empty or
duplicate Secret names, or mirroring into the release namespace itself.
*/}}
{{- define "allodium-dataplane-postgres.roleSecretsConfig" -}}
{{- $rs := .Values.roleSecrets | default dict -}}
{{- $polaris := required "polaris.passwordSecret is required" (.Values.polaris | default dict).passwordSecret | toString | trim -}}
{{- $writer := required "queryHistory.writerPasswordSecret is required" (.Values.queryHistory | default dict).writerPasswordSecret | toString | trim -}}
{{- $reader := required "queryHistory.readerPasswordSecret is required" (.Values.queryHistory | default dict).readerPasswordSecret | toString | trim -}}
{{- $maintainer := required "queryHistory.maintainerPasswordSecret is required" (.Values.queryHistory | default dict).maintainerPasswordSecret | toString | trim -}}
{{- $verifier := required "accessRules.verifierPasswordSecret is required" (.Values.accessRules | default dict).verifierPasswordSecret | toString | trim -}}
{{- $all := list $polaris $writer $reader $maintainer $verifier -}}
{{- if ne (len ($all | uniq)) (len $all) -}}
{{- fail "allodium-dataplane-postgres: every Postgres role passwordSecret must have a distinct Secret name so roles do not share passwords." -}}
{{- end -}}
{{- $admin := (.Values.database | default dict).adminPasswordSecret | default "" | toString | trim -}}
{{- if and $admin (has $admin $all) -}}
{{- fail (printf "allodium-dataplane-postgres: role passwordSecret must not reuse database.adminPasswordSecret (%q)." $admin) -}}
{{- end -}}
{{- $mirror := and (kindIs "bool" $rs.mirrorToClientNamespace) $rs.mirrorToClientNamespace -}}
{{- $clientNs := "" -}}
{{- if $mirror -}}
{{- $clientNs = required "networkPolicy.clientNamespace is required when roleSecrets.mirrorToClientNamespace is true" (.Values.networkPolicy | default dict).clientNamespace | toString | trim -}}
{{- if eq $clientNs .Release.Namespace -}}
{{- fail "allodium-dataplane-postgres: networkPolicy.clientNamespace must differ from the storage release namespace when roleSecrets.mirrorToClientNamespace is true." -}}
{{- end -}}
{{- end -}}
all:
{{- range $all }}
  - {{ . | quote }}
{{- end }}
shared:
  - {{ $polaris | quote }}
  - {{ $writer | quote }}
  - {{ $verifier | quote }}
mirror: {{ $mirror }}
clientNamespace: {{ $clientNs | quote }}
{{- end -}}
