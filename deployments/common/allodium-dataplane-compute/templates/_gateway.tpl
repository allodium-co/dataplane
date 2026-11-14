{{- /*
Helpers shared by the browser auth gateway's templates (gateway-*.yaml).

The gateway is an Envoy that terminates browser requests behind the
TLS-terminating ingress, asks the authz verifier sidecar about each one
(ext_authz), and routes allowed requests to the warehouse named by the Host.
Its routes come from the gateway-routes ConfigMap the agent maintains, so the
gateway is only useful together with the agent.
*/ -}}

{{- /*
"true" when the gateway is rendered, "" otherwise. It renders only when
gateway.domain is set and the agent is enabled: without a domain there is no
browser access to serve, and without the agent nothing writes the routes.

When it renders, the tenant identity must be complete. The verifier checks
every request's token against that issuer, audience and key set, so a gateway
without them could only deny everything; failing the render says so at
install time instead of as a crash-looping pod.

The agent's own gatewayDomain and gatewayWorkspaceOrigin must also equal
gateway.domain and gateway.workspaceOrigin. Helm can't hand one value to a
subchart from the umbrella's, so every caller sets both pairs, and a mismatch
fails quietly at runtime: the Ingress serves *.<gateway.domain> while the
agent writes routes only for its own domain, or Envoy's CORS answers the
agent's origin while the verifier admits only gateway.workspaceOrigin.

The agent's values are read defensively: a disabled subchart contributes no
defaults, so any level of compute.jwt may be absent or null.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.enabled" -}}
{{- $gw := .Values.gateway | default dict -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- if and $gw.domain $agent.enabled -}}
{{- $jwt := include "allodium-dataplane-compute.gateway.jwt" . | fromYaml -}}
{{- if not $jwt.issuer -}}
{{- fail "allodium-dataplane-compute: gateway.domain is set but allodium-agent.compute.jwt.issuer is empty. The gateway verifies every browser request's access token, so it needs the tenant identity: set allodium-agent.compute.jwt.issuer to the token issuer." -}}
{{- end -}}
{{- if not $jwt.audience -}}
{{- fail "allodium-dataplane-compute: gateway.domain is set but allodium-agent.compute.jwt.audience is empty. The gateway verifies every browser request's access token, so it needs the tenant identity: set allodium-agent.compute.jwt.audience to the data-plane audience." -}}
{{- end -}}
{{- if not (or $jwt.jwksUri $jwt.jwksJson) -}}
{{- fail "allodium-dataplane-compute: gateway.domain is set but no token signing keys are configured. The gateway verifies every browser request's access token, so it needs a key source: set allodium-agent.compute.jwt.jwksUri (live JWKS endpoint) or allodium-agent.compute.jwt.jwksJson (static JWKS)." -}}
{{- end -}}
{{- $agentDomain := $agent.gatewayDomain | default "" -}}
{{- if ne $agentDomain $gw.domain -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.gatewayDomain %q must equal gateway.domain %q. The Ingress serves *.<gateway.domain>, but the agent writes the gateway's routes only for names under allodium-agent.gatewayDomain, so a mismatch leaves every browser request unrouted. Set both to the same domain." $agentDomain $gw.domain) -}}
{{- end -}}
{{- $agentOrigin := $agent.gatewayWorkspaceOrigin | default "" -}}
{{- $gwOrigin := $gw.workspaceOrigin | default "" -}}
{{- if ne $agentOrigin $gwOrigin -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.gatewayWorkspaceOrigin %q must equal gateway.workspaceOrigin %q. The agent's value becomes the CORS origin on every route while the verifier admits only gateway.workspaceOrigin, so a mismatch makes the browser's requests fail. Set both to the same origin." $agentOrigin $gwOrigin) -}}
{{- end -}}
true
{{- end -}}
{{- end -}}

{{- /*
The tenant identity, as YAML: issuer, audience, jwksUri, jwksJson, trimmed.
The same values the agent hands its warehouses, so the gateway and Trino
always agree on which tokens are valid.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.jwt" -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- $jwt := ($agent.compute | default dict).jwt | default dict -}}
issuer: {{ $jwt.issuer | default "" | trim | quote }}
audience: {{ $jwt.audience | default "" | trim | quote }}
jwksUri: {{ $jwt.jwksUri | default "" | trim | quote }}
jwksJson: {{ $jwt.jwksJson | default "" | trim | quote }}
{{- end -}}

{{- /*
The control-plane CA Secret the verifier trusts for a live JWKS fetch, as
YAML (name, key), or empty when none applies. Only in jwksUri mode: a static
JWKS fetches nothing. The key defaults to ca.crt, the agent chart's default.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.jwksCA" -}}
{{- $jwt := include "allodium-dataplane-compute.gateway.jwt" . | fromYaml -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- $ref := $agent.controlPlaneTlsCaBundleSecretRef | default dict -}}
{{- if and $jwt.jwksUri $ref.name -}}
name: {{ $ref.name | quote }}
key: {{ $ref.key | default "ca.crt" | quote }}
{{- end -}}
{{- end -}}

{{- /*
Pod labels. NetworkPolicies select the gateway and its Valkey on exactly
these, so they are part of the chart's contract, not decoration.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.labels" -}}
app.kubernetes.io/name: allodium-gateway
app.kubernetes.io/component: gateway
{{- end -}}

{{- define "allodium-dataplane-compute.gateway.valkeyLabels" -}}
app.kubernetes.io/name: allodium-gateway
app.kubernetes.io/component: valkey
{{- end -}}

{{- /*
The Secret holding the Valkey password under the key "password": the
caller's existing Secret, or the one this chart generates.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.valkeySecretName" -}}
{{- $valkey := (.Values.gateway | default dict).valkey | default dict -}}
{{- $valkey.existingSecret | default "gateway-valkey" -}}
{{- end -}}

{{- /*
The Secret holding the *.<domain> certificate: the caller's own, or the one
cert-manager writes for the issuer.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.tlsSecretName" -}}
{{- $tls := (.Values.gateway | default dict).tls | default dict -}}
{{- $tls.secretName | default "allodium-gateway-tls" -}}
{{- end -}}

{{- /*
The verifier image: the agent image, whose tag defaults to this chart's
appVersion. The release stamps that to the release version, so a published
umbrella runs the verifier built from the same tag.
*/ -}}
{{- /*
  The verifier runs from the agent image, so each part of its reference
  falls back to the agent's own image setting before the chart default. A
  customer who mirrors the agent image into a private registry, or local kind
  with its locally built image, then runs the verifier from the same place
  without configuring it twice. An explicit gateway.authz.image value wins.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.authzImageSettings" -}}
{{- $img := ((.Values.gateway | default dict).authz | default dict).image | default dict -}}
{{- $agent := ((index .Values "allodium-agent") | default dict).image | default dict -}}
repository: {{ $img.repository | default $agent.repository | default "ghcr.io/allodium-co/dataplane/allodium-agent" | quote }}
tag: {{ $img.tag | default $agent.tag | default .Chart.AppVersion | quote }}
pullPolicy: {{ $img.pullPolicy | default $agent.pullPolicy | default "IfNotPresent" | quote }}
{{- end -}}

{{- define "allodium-dataplane-compute.gateway.authzImage" -}}
{{- $s := include "allodium-dataplane-compute.gateway.authzImageSettings" . | fromYaml -}}
{{- printf "%s:%s" $s.repository $s.tag -}}
{{- end -}}

{{- /*
  Pull secrets for the gateway and Valkey pods. The verifier follows the
  agent's image, so a private mirror configured on the agent must come with
  the agent's pull secret too, or the gateway cannot pull. gateway.imagePullSecrets
  is added to it, not swapped in: the verifier still pulls the agent image
  when the Envoy and Valkey images need other credentials, and the kubelet
  tries every listed secret. Renders nothing when neither is set.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.imagePullSecrets" -}}
{{- $own := (.Values.gateway | default dict).imagePullSecrets | default list -}}
{{- $agent := ((index .Values "allodium-agent") | default dict).imagePullSecrets | default list -}}
{{- with (concat $agent $own | uniq) }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "allodium-dataplane-compute.gateway.authzPullPolicy" -}}
{{- (include "allodium-dataplane-compute.gateway.authzImageSettings" . | fromYaml).pullPolicy -}}
{{- end -}}
