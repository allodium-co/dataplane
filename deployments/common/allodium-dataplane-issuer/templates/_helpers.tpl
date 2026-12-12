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
{{- define "allodium-dataplane-issuer.jwksCAMirrorConfig" -}}
{{- $jt := .Values.jwksTls | default dict -}}
{{- $mirror := and (kindIs "bool" $jt.mirrorCaToVerifiers) $jt.mirrorCaToVerifiers -}}
{{- $caSecretName := ($jt.caSecretName | default "issuer-jwks-ca-cert" | toString | trim) -}}
{{- $namespaces := list -}}
{{- if $mirror -}}
{{- if not $caSecretName -}}
{{- fail "allodium-dataplane-issuer: jwksTls.caSecretName must not be empty when jwksTls.mirrorCaToVerifiers is true." -}}
{{- end -}}
{{- $np := .Values.networkPolicy | default dict -}}
{{- $computeNs := ($np.computeNamespace | default "" | toString | trim) -}}
{{- $storageNs := ($np.storageNamespace | default "" | toString | trim) -}}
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
{{- .Values.image | default (printf "ghcr.io/allodium-co/dataplane/issuer:%s" .Chart.AppVersion) -}}
{{- end -}}

{{/*
Name of the Secret holding active.pem (and optional *.pub.pem overlap keys).
*/}}
{{- define "allodium-dataplane-issuer.signingKeySecretName" -}}
{{- ((.Values.signingKey | default dict).existingSecret | default "" | toString | trim) | default "issuer-signing-keys" -}}
{{- end -}}

{{/*
Name of the TLS Secret referenced by the public login.<domain> Ingress.
*/}}
{{- define "allodium-dataplane-issuer.tlsSecretName" -}}
{{- ((.Values.tls | default dict).secretName) | default "allodium-issuer-tls" -}}
{{- end -}}

{{/*
Public issuer URL (iss). Derived deterministically from domain when set.
*/}}
{{- define "allodium-dataplane-issuer.issuerURL" -}}
{{- $domain := .Values.domain | default "" | toString | trim -}}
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
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/*
One egress rule to the cluster DNS pods at networkPolicy.dns, with the compute
and storage charts' exact validation semantics so an empty label set or port
list fails the render instead of opening egress to the whole namespace.
*/}}
{{- define "allodium-dataplane-issuer.dnsEgress" -}}
{{- $dns := .Values.networkPolicy.dns | default dict -}}
{{- $ns := required "allodium-dataplane-issuer: networkPolicy.dns.namespace is required: the namespace the cluster DNS pods run in (kube-system on most clusters)." $dns.namespace -}}
{{- if not (kindIs "slice" $dns.podLabels) -}}
{{- fail "allodium-dataplane-issuer: networkPolicy.dns.podLabels must be a list of label sets, one per kind of DNS pod, e.g. [{k8s-app: kube-dns}]." -}}
{{- end -}}
{{- if not $dns.podLabels -}}
{{- fail "allodium-dataplane-issuer: networkPolicy.dns.podLabels is empty, so DNS egress would name no DNS pod. Set it to the cluster DNS pods' label sets ([{k8s-app: kube-dns}] on most clusters)." -}}
{{- end -}}
{{- range $dns.podLabels -}}
{{- if not (and (kindIs "map" .) .) -}}
{{- fail (printf "allodium-dataplane-issuer: networkPolicy.dns.podLabels has an empty or non-map entry, and an empty label set would let DNS egress reach every pod in %s. Give each entry the labels of one kind of DNS pod." $ns) -}}
{{- end -}}
{{- end -}}
{{- if not $dns.ports -}}
{{- fail "allodium-dataplane-issuer: networkPolicy.dns.ports is empty, so DNS egress would allow every port. Set it to the DNS pods' own ports ([53] on most clusters)." -}}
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
