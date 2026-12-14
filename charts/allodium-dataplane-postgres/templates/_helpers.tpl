{{- define "allodium-dataplane-postgres.imageRef" -}}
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
{{- end -}}

{{- define "allodium-dataplane-postgres.imagePullSecrets" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- if gt (len $install) 0 -}}
{{- $names := ((($install.secrets | default dict).imagePull | default dict).storage) | default list -}}
{{- if gt (len $names) 0 }}
imagePullSecrets:
{{- range $names }}
  - name: {{ . | quote }}
{{- end }}
{{- end }}
{{- else -}}
{{- with .Values.setup.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
{{- end -}}

{{/*
Full image reference of the query-log binary the setup and retention Jobs
run. A release pins setup.image by digest; without it the chart runs the
image published with the same version as the chart.
*/}}
{{- define "allodium-dataplane-postgres.queryLogImage" -}}
{{- $fromManifest := include "allodium-dataplane-postgres.imageRef" (list . "query-log") -}}
{{- if $fromManifest -}}
{{- $fromManifest -}}
{{- else -}}
{{- .Values.setup.image | default (printf "ghcr.io/allodium-co/dataplane/query-log:%s" .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{/*
Full image reference of the Postgres StatefulSet: an explicit image.tag wins,
otherwise image.digest (which must be sha256:<64 hex>), otherwise
database.postgresVersion.
*/}}
{{- define "allodium-dataplane-postgres.postgresImage" -}}
{{- $fromManifest := include "allodium-dataplane-postgres.imageRef" (list . "postgres") -}}
{{- if $fromManifest -}}
{{- $fromManifest -}}
{{- else -}}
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
{{- end -}}

{{/*
queryHistory.retentionMonths, checked and printed as an integer. Retention
drops whole monthly partitions, so a fraction has no meaning; the upper bound
keeps a typo from silently keeping data for centuries.
*/}}
{{- define "allodium-dataplane-postgres.retentionMonths" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $v := .Values.queryHistory.retentionMonths -}}
{{- if gt (len $install) 0 -}}
{{- $iv := ($install.storage | default dict).queryHistoryRetentionMonths -}}
{{- if and (not (kindIs "invalid" $iv)) (gt (int64 $iv) 0) -}}
{{- $v = $iv -}}
{{- end -}}
{{- end -}}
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
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $r := .Values.queryHistory.reader | default dict -}}
{{- $auth := $install.auth | default dict -}}
{{- $issuer := ternary ($auth.issuerUrl | default "") ($r.issuer | default "") $hasInstall | toString | trim -}}
{{- $audience := ternary ($auth.audience | default "") ($r.audience | default "") $hasInstall | toString | trim -}}
{{- $jwksUri := ternary ($auth.jwksUri | default "") ($r.jwksUri | default "") $hasInstall | toString | trim -}}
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
{{- $caName := ternary ($auth.jwksCaSecretName | default "") ($ca.name | default "") $hasInstall -}}
{{- $caKey := ternary ($auth.jwksCaSecretKey | default "ca.crt") ($ca.key | default "ca.crt") $hasInstall -}}
issuer: {{ $issuer | quote }}
audience: {{ $audience | quote }}
jwksUri: {{ $jwksUri | quote }}
caName: {{ $caName | quote }}
caKey: {{ $caKey | quote }}
{{- end -}}

{{/*
One egress rule to the in-cluster data-plane issuer's internal HTTPS JWKS
endpoint (app.kubernetes.io/name: allodium-issuer, TCP 8443) in
networkPolicy.issuerNamespace. The query-log reader fetches public signing keys
there and has no egress to the control plane.
*/}}
{{- define "allodium-dataplane-postgres.issuerJwksEgress" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $ns := "" -}}
{{- if $hasInstall -}}
{{- $ns = required "allodium-dataplane-postgres: install.namespaces.issuer is required" ($install.namespaces | default dict).issuer -}}
{{- else -}}
{{- $ns = required "allodium-dataplane-postgres: networkPolicy.issuerNamespace is required" .Values.networkPolicy.issuerNamespace -}}
{{- end -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ $ns | quote }}
      podSelector:
        matchLabels:
          app.kubernetes.io/name: allodium-issuer
  ports:
    - protocol: TCP
      port: 8443
{{- end -}}

{{/*
Validated role Secret configuration as YAML: all (all 5 role Secrets in this
namespace), shared (only the 3 mirrored into clientNamespace: polaris, writer
and access-rule verifier), mirror (bool) and clientNamespace. Refuses empty or
duplicate Secret names, or mirroring into the release namespace itself.
*/}}
{{- define "allodium-dataplane-postgres.roleSecretsConfig" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $sec := $install.secrets | default dict -}}
{{- $rs := .Values.roleSecrets | default dict -}}
{{- $polaris := required "polaris.passwordSecret is required" (ternary ($sec.polarisDb | default "") ((.Values.polaris | default dict).passwordSecret | default "") $hasInstall) | toString | trim -}}
{{- $writer := required "queryHistory.writerPasswordSecret is required" (ternary ($sec.queryLogWriter | default "") ((.Values.queryHistory | default dict).writerPasswordSecret | default "") $hasInstall) | toString | trim -}}
{{- $reader := required "queryHistory.readerPasswordSecret is required" (ternary ($sec.queryLogReader | default "") ((.Values.queryHistory | default dict).readerPasswordSecret | default "") $hasInstall) | toString | trim -}}
{{- $maintainer := required "queryHistory.maintainerPasswordSecret is required" (ternary ($sec.queryLogMaintainer | default "") ((.Values.queryHistory | default dict).maintainerPasswordSecret | default "") $hasInstall) | toString | trim -}}
{{- $verifier := required "accessRules.verifierPasswordSecret is required" (ternary ($sec.accessRulesVerifier | default "") ((.Values.accessRules | default dict).verifierPasswordSecret | default "") $hasInstall) | toString | trim -}}
{{- $all := list $polaris $writer $reader $maintainer $verifier -}}
{{- if ne (len ($all | uniq)) (len $all) -}}
{{- fail "allodium-dataplane-postgres: every Postgres role passwordSecret must have a distinct Secret name so roles do not share passwords." -}}
{{- end -}}
{{- $admin := ternary ($sec.postgresAdmin | default "") ((.Values.database | default dict).adminPasswordSecret | default "") $hasInstall | toString | trim -}}
{{- if and $admin (has $admin $all) -}}
{{- fail (printf "allodium-dataplane-postgres: role passwordSecret must not reuse database.adminPasswordSecret (%q)." $admin) -}}
{{- end -}}
{{- $mirror := ternary true (and (kindIs "bool" $rs.mirrorToClientNamespace) $rs.mirrorToClientNamespace) $hasInstall -}}
{{- $clientNs := "" -}}
{{- if $mirror -}}
{{- $clientNs = required "networkPolicy.clientNamespace is required when roleSecrets.mirrorToClientNamespace is true" (ternary (($install.namespaces | default dict).compute | default "") ((.Values.networkPolicy | default dict).clientNamespace | default "") $hasInstall) | toString | trim -}}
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

{{/*
Sanitized chart version suffix for immutable Job names (lowercase a-z, 0-9,
and hyphens only).
*/}}
{{- define "allodium-dataplane-postgres.jobVersionSuffix" -}}
{{- regexReplaceAll "[^a-z0-9-]+" (.Chart.Version | lower) "-" | trimAll "-" -}}
{{- end -}}

{{/*
DNS-1123 versioned Job name (<= 63 chars). Uses <base>-<version> on initial
install and offline render (.Release.Revision <= 1) so the name matches
release-steps.json, and appends -r<revision> on Helm upgrades so same-version
re-applies create a fresh Job instead of colliding with an immutable completed
Job within its TTL window.
*/}}
{{- define "allodium-dataplane-postgres.versionedJobName" -}}
{{- $base := index . 0 -}}
{{- $root := index . 1 -}}
{{- $ver := include "allodium-dataplane-postgres.jobVersionSuffix" $root -}}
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
{{- end -}}
