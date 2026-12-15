{{/*
Pod selector labels for the issuer Deployment and Services. NetworkPolicies in
the compute and storage charts select the issuer on app.kubernetes.io/name:
allodium-issuer, so these labels are part of the cross-chart contract.
*/}}
{{- define "allodium-dataplane-issuer.labels" -}}
app.kubernetes.io/name: allodium-issuer
app.kubernetes.io/component: issuer
{{- end -}}

{{/*
Pod selector labels for the issuer's dedicated Valkey Deployment and Service.
Distinct component label so verifier and public-ingress policies never select
Valkey pods.
*/}}
{{- define "allodium-dataplane-issuer.valkeyLabels" -}}
app.kubernetes.io/name: allodium-issuer
app.kubernetes.io/component: valkey
{{- end -}}

{{/*
Name of the Secret holding the issuer Valkey password under key "password".
*/}}
{{- define "allodium-dataplane-issuer.valkeySecretName" -}}
{{- ((.Values.valkey | default dict).existingSecret | default "" | toString | trim) | default "issuer-valkey-password" -}}
{{- end -}}

{{/*
Validated JWKS CA mirror configuration as YAML: mirror (bool), caSecretName,
and namespaces (non-empty verifier namespaces to mirror ca.crt into). Refuses
empty caSecretName, empty namespace list, mirroring into the release namespace
itself, or duplicate target namespaces when mirrorCaToVerifiers is true.
*/}}
{{- define "allodium-dataplane-issuer.imageRef" -}}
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

{{- define "allodium-dataplane-issuer.jwksCAMirrorConfig" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $jt := .Values.jwksTls | default dict -}}
{{- $mirror := ternary true (and (kindIs "bool" $jt.mirrorCaToVerifiers) $jt.mirrorCaToVerifiers) $hasInstall -}}
{{- $caSecretName := "" -}}
{{- if $hasInstall -}}
{{- $caSecretName = (($install.auth | default dict).jwksCaSecretName | default "issuer-jwks-ca-cert" | toString | trim) -}}
{{- else -}}
{{- $caSecretName = ($jt.caSecretName | default "issuer-jwks-ca-cert" | toString | trim) -}}
{{- end -}}
{{- $namespaces := list -}}
{{- if $mirror -}}
{{- if not $caSecretName -}}
{{- fail "allodium-dataplane-issuer: jwksTls.caSecretName must not be empty when jwksTls.mirrorCaToVerifiers is true." -}}
{{- end -}}
{{- $np := .Values.networkPolicy | default dict -}}
{{- $ns := $install.namespaces | default dict -}}
{{- $computeNs := (ternary ($ns.compute | default "") ($np.computeNamespace | default "") $hasInstall | toString | trim) -}}
{{- $storageNs := (ternary ($ns.storage | default "") ($np.storageNamespace | default "") $hasInstall | toString | trim) -}}
{{- if $computeNs -}}
{{- $namespaces = append $namespaces $computeNs -}}
{{- end -}}
{{- if $storageNs -}}
{{- $namespaces = append $namespaces $storageNs -}}
{{- end -}}
{{- if not $namespaces -}}
{{- fail "allodium-dataplane-issuer: networkPolicy.computeNamespace or networkPolicy.storageNamespace must be set when jwksTls.mirrorCaToVerifiers is true." -}}
{{- end -}}
{{- range $namespaces -}}
{{- if eq . $.Release.Namespace -}}
{{- fail (printf "allodium-dataplane-issuer: verifier mirror namespace %q must differ from the issuer release namespace." .) -}}
{{- end -}}
{{- end -}}
{{- if ne (len ($namespaces | uniq)) (len $namespaces) -}}
{{- fail "allodium-dataplane-issuer: networkPolicy.computeNamespace and networkPolicy.storageNamespace must differ when jwksTls.mirrorCaToVerifiers is true." -}}
{{- end -}}
{{- end -}}
mirror: {{ $mirror }}
caSecretName: {{ $caSecretName | quote }}
namespaces:
{{- range $namespaces }}
  - {{ . | quote }}
{{- end }}
{{- end -}}

{{/*
Full image reference of the issuer binary. A release stamps .Values.image with
the pushed sha256 digest; empty falls back to the chart's appVersion.
*/}}
{{- define "allodium-dataplane-issuer.image" -}}
{{- $fromManifest := include "allodium-dataplane-issuer.imageRef" (list . "issuer") -}}
{{- if $fromManifest -}}
{{- $fromManifest -}}
{{- else -}}
{{- .Values.image | default (printf "ghcr.io/allodium-co/dataplane/issuer:%s" .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{- define "allodium-dataplane-issuer.valkeyImage" -}}
{{- $fromManifest := include "allodium-dataplane-issuer.imageRef" (list . "valkey") -}}
{{- if $fromManifest -}}
{{- $fromManifest -}}
{{- else -}}
{{- (.Values.valkey | default dict).image -}}
{{- end -}}
{{- end -}}

{{/*
Name of the Secret holding active.pem (and optional *.pub.pem overlap keys).
*/}}
{{- define "allodium-dataplane-issuer.signingKeySecretName" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- if gt (len $install) 0 -}}
{{- (((($install.issuer | default dict).signingKey | default dict).existingSecret) | default "" | toString | trim) | default "issuer-signing-keys" -}}
{{- else -}}
{{- ((.Values.signingKey | default dict).existingSecret | default "" | toString | trim) | default "issuer-signing-keys" -}}
{{- end -}}
{{- end -}}

{{/*
Public issuer URL (iss). Derived deterministically from domain when set.
*/}}
{{- define "allodium-dataplane-issuer.issuerURL" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $domain := (ternary ($install.domain | default "") (.Values.domain | default "") (gt (len $install) 0)) | toString | trim -}}
{{- if $domain -}}
{{- printf "https://login.%s" $domain -}}
{{- else -}}
https://login.localhost
{{- end -}}
{{- end -}}

{{/*
Pull secrets list, rendered only when non-empty.
*/}}
{{- define "allodium-dataplane-issuer.imagePullSecrets" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- if gt (len $install) 0 -}}
{{- $names := ((($install.secrets | default dict).imagePull | default dict).issuer) | default list -}}
{{- if gt (len $names) 0 }}
imagePullSecrets:
{{- range $names }}
  - name: {{ . | quote }}
{{- end }}
{{- end }}
{{- else -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
{{- end -}}

{{/*
Sanitized chart version suffix for immutable Job names (lowercase a-z, 0-9,
and hyphens only).
*/}}
{{- define "allodium-dataplane-issuer.jobVersionSuffix" -}}
{{- regexReplaceAll "[^a-z0-9-]+" (.Chart.Version | lower) "-" | trimAll "-" -}}
{{- end -}}

{{/*
DNS-1123 versioned Job name (<= 63 chars). Uses <base>-<version> on initial
install and offline render (.Release.Revision <= 1) so the name matches
release-steps.json, and appends -r<revision> on Helm upgrades so same-version
re-applies create a fresh Job instead of colliding with an immutable completed
Job within its TTL window.
*/}}
{{- define "allodium-dataplane-issuer.versionedJobName" -}}
{{- $base := index . 0 -}}
{{- $root := index . 1 -}}
{{- $ver := include "allodium-dataplane-issuer.jobVersionSuffix" $root -}}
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
