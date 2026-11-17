{{- /*
Helpers shared by the browser auth gateway's templates (gateway-*.yaml).

The gateway is an Envoy that terminates browser requests behind the
TLS-terminating ingress, asks the authz verifier sidecar about each one
(ext_authz), and routes allowed requests by Host: wh-<id>.<domain> to that
warehouse's Trino coordinator, catalog.<domain> to Polaris. The agent serves
its routes over xDS, so the gateway is only useful together with the agent.
*/ -}}

{{- /*
"true" when the gateway is rendered, "" otherwise. It renders only when
gateway.domain is set and the agent is enabled: without a domain there is no
browser access to serve, and without the agent nothing serves the routes.

When it renders, the tenant identity must be complete. The verifier checks
every request's token against that issuer, audience and key set, so a gateway
without them could only deny everything; failing the render says so at
install time instead of as a crash-looping pod.

The agent's own gatewayDomain and gatewayWorkspaceOrigin must also equal
gateway.domain and gateway.workspaceOrigin. Helm can't hand one value to a
subchart from the umbrella's, so every caller sets both pairs, and a mismatch
fails quietly at runtime: the Ingress serves *.<gateway.domain> while the
agent serves routes only for its own domain, or Envoy's CORS answers the
agent's origin while the verifier admits only gateway.workspaceOrigin.
For the same reason polaris.oidc must match the agent's identity; see
checkPolarisOIDC below. And Polaris may trust browser tokens only while the
identity sync keeps its principals current; see checkCatalogIdentitySync.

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
{{- fail (printf "allodium-dataplane-compute: allodium-agent.gatewayDomain %q must equal gateway.domain %q. The Ingress serves *.<gateway.domain>, but the agent serves the gateway's routes only for names under allodium-agent.gatewayDomain, so a mismatch leaves every browser request unrouted. Set both to the same domain." $agentDomain $gw.domain) -}}
{{- end -}}
{{- $agentOrigin := $agent.gatewayWorkspaceOrigin | default "" -}}
{{- $gwOrigin := $gw.workspaceOrigin | default "" -}}
{{- if ne $agentOrigin $gwOrigin -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.gatewayWorkspaceOrigin %q must equal gateway.workspaceOrigin %q. The agent's value becomes the CORS origin on every route while the verifier admits only gateway.workspaceOrigin, so a mismatch makes the browser's requests fail. Set both to the same origin." $agentOrigin $gwOrigin) -}}
{{- end -}}
{{- include "allodium-dataplane-compute.gateway.checkPolarisOIDC" . -}}
{{- include "allodium-dataplane-compute.gateway.checkCatalogIdentitySync" . -}}
true
{{- end -}}
{{- end -}}

{{- /*
Fails the render unless Polaris trusts exactly the tenant identity the
gateway does; renders nothing otherwise. Called only when the gateway renders:
without it no user token reaches Polaris, so there is nothing to agree on.

The gateway forwards each catalog.<domain> request's access token to Polaris,
which verifies it again on its own (polaris.oidc). Helm can't hand
allodium-agent.compute.jwt to the polaris subchart, so every caller sets both,
and a mismatch fails quietly at runtime: Polaris answers every user with 401,
or trusts tokens the gateway would not.

- Live JWKS (allodium-agent.compute.jwt.jwksUri set): polaris.oidc must be
  enabled with the same issuer, audience and jwksUri, and caSecretRef must
  name the same Secret and key as allodium-agent.controlPlaneTlsCaBundleSecretRef,
  the CA the gateway's verifier trusts for that same fetch. The agent's values
  are compared trimmed, as the gateway uses them; Polaris's verbatim, as
  Polaris uses them. The one exception is an identity sync that is off:
  polaris.oidc must then be disabled instead (checkCatalogIdentitySync), and
  the catalog route answers 401 for every user, as with a static JWKS.
- Static JWKS only (jwksJson): Polaris can only fetch keys from a URL, so
  polaris.oidc must stay disabled. The catalog route then answers 401 for
  every user; warehouses are unaffected.

The Polaris values are read defensively, like the agent's.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.checkPolarisOIDC" -}}
{{- $jwt := include "allodium-dataplane-compute.gateway.jwt" . | fromYaml -}}
{{- $oidc := (.Values.polaris | default dict).oidc | default dict -}}
{{- if and $jwt.jwksUri (not $oidc.enabled) -}}
{{- if include "allodium-dataplane-compute.gateway.identitySync" . -}}
{{- fail "allodium-dataplane-compute: allodium-agent.compute.jwt.jwksUri is set but polaris.oidc.enabled is false. The gateway forwards each catalog request's access token to Polaris, which must verify it itself, so without OIDC Polaris answers every user with 401. Set polaris.oidc.enabled to true, with polaris.oidc.issuer, audience and jwksUri equal to allodium-agent.compute.jwt's, or, to keep the catalog away from browsers on purpose, also set gateway.identitySync.enabled to false." -}}
{{- end -}}
{{- else if $jwt.jwksUri -}}
{{- $issuer := $oidc.issuer | default "" | toString -}}
{{- if ne $issuer $jwt.issuer -}}
{{- fail (printf "allodium-dataplane-compute: polaris.oidc.issuer %q must equal allodium-agent.compute.jwt.issuer %q. The gateway admits tokens from the agent's issuer, so a different one makes Polaris either reject every user with 401 or trust an issuer the gateway does not. Set both to the same issuer." $issuer $jwt.issuer) -}}
{{- end -}}
{{- $audience := $oidc.audience | default "" | toString -}}
{{- if ne $audience $jwt.audience -}}
{{- fail (printf "allodium-dataplane-compute: polaris.oidc.audience %q must equal allodium-agent.compute.jwt.audience %q. The gateway admits tokens for the agent's audience, so a different one makes Polaris either reject every user with 401 or accept tokens minted for another service. Set both to the same audience." $audience $jwt.audience) -}}
{{- end -}}
{{- $jwksUri := $oidc.jwksUri | default "" | toString -}}
{{- if ne $jwksUri $jwt.jwksUri -}}
{{- fail (printf "allodium-dataplane-compute: polaris.oidc.jwksUri %q must equal allodium-agent.compute.jwt.jwksUri %q. The key set decides which signatures are trusted, so a different one makes Polaris either reject every user with 401 or trust keys the gateway does not. Set both to the same URL." $jwksUri $jwt.jwksUri) -}}
{{- end -}}
{{- $want := include "allodium-dataplane-compute.gateway.jwksCA" . | fromYaml -}}
{{- $wantName := $want.name | default "" -}}
{{- $ca := $oidc.caSecretRef | default dict -}}
{{- $caName := $ca.name | default "" | toString -}}
{{- if ne $caName $wantName -}}
{{- fail (printf "allodium-dataplane-compute: polaris.oidc.caSecretRef.name %q must equal allodium-agent.controlPlaneTlsCaBundleSecretRef.name %q. Both trust a CA for the same jwksUri fetch, so with a different bundle Polaris fails to fetch the keys and answers every user with 401, or trusts a CA the gateway does not. Set both to the same Secret (both empty for the system CAs)." $caName $wantName) -}}
{{- end -}}
{{- /* The key matters only when a Secret is mounted. */ -}}
{{- $caKey := $ca.key | default "ca.crt" | toString -}}
{{- if and $wantName (ne $caKey $want.key) -}}
{{- fail (printf "allodium-dataplane-compute: polaris.oidc.caSecretRef.key %q must equal allodium-agent.controlPlaneTlsCaBundleSecretRef.key %q. Both read the CA bundle for the same jwksUri fetch from Secret %q, so a different key makes Polaris trust a different bundle than the gateway, or fail to mount one. Set both to the same key (default ca.crt)." $caKey $want.key $wantName) -}}
{{- end -}}
{{- else if $oidc.enabled -}}
{{- fail "allodium-dataplane-compute: polaris.oidc.enabled is true but the tenant's keys are a static allodium-agent.compute.jwt.jwksJson, with no jwksUri. Polaris can only fetch keys from a URL, so it would not trust the keys the gateway verifies against. Set polaris.oidc.enabled to false (catalog requests through the gateway then get 401 from Polaris), or set allodium-agent.compute.jwt.jwksUri and point polaris.oidc at the same identity." -}}
{{- end -}}
{{- end -}}

{{- /*
Fails the render when Polaris trusts browser tokens (polaris.oidc.enabled)
while the verifier's identity sync is off; renders nothing otherwise. Called
only when the gateway renders, next to checkPolarisOIDC.

Polaris 1.5 authorizes a user only through the principal-role assignments
the sync writes, and when a token activates none of its roles, Polaris
activates every role assigned to the principal. With the sync off, those
assignments stay as the last sync left them, so a group the IdP has since
taken away keeps its access for as long as the principal exists. Either the
sync keeps them current, or Polaris must not serve the catalog to browsers.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.checkCatalogIdentitySync" -}}
{{- $oidc := (.Values.polaris | default dict).oidc | default dict -}}
{{- if and $oidc.enabled (not (include "allodium-dataplane-compute.gateway.identitySync" .)) -}}
{{- fail "allodium-dataplane-compute: polaris.oidc.enabled is true but the gateway's Polaris identity sync is off (one of gateway.identitySync.enabled, polaris.catalog.enabled and polaris.identitySync.principal.enabled is false). Polaris would accept browser tokens while their users' principal-role assignments stay as an earlier sync left them, and a token that activates none of its roles activates every assigned one, so a group the IdP has taken away would keep its access. Set all three to true so the sync keeps the assignments current, or set polaris.oidc.enabled to false so the catalog is not served to browsers (catalog requests through the gateway then get 401 from Polaris)." -}}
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
The verifier's Polaris identity sync, as YAML (catalogHost, polarisUrl,
secretName), or empty when it is off. After verifying a request for
catalog.<domain>, or a statement submitted to a warehouse, the verifier
creates the user's Polaris principal and sets its principal-role assignments,
using the gateway-identity-sync credential the Polaris bootstrap job writes
into the catalog-credentials Secret.

Off when gateway.identitySync.enabled is false, and also when the Polaris side
will never write that credential: the bootstrap job is off
(polaris.catalog.enabled) or the principal is (polaris.identitySync.principal.enabled).
Polaris itself has no enable switch in this umbrella; it always renders. Off
is allowed only with polaris.oidc disabled; see checkCatalogIdentitySync.

The Polaris values are read defensively, defaulting to the subchart's own
defaults. The Service name follows polaris.fullname: fullnameOverride (this
umbrella sets "polaris"), else the release-derived name.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.identitySync" -}}
{{- $gw := .Values.gateway | default dict -}}
{{- $sync := $gw.identitySync | default dict -}}
{{- $polaris := .Values.polaris | default dict -}}
{{- if and (dig "enabled" true $sync) (dig "catalog" "enabled" true $polaris) (dig "identitySync" "principal" "enabled" true $polaris) -}}
{{- $name := $polaris.fullnameOverride | default "" -}}
{{- if not $name -}}
{{- $chartName := $polaris.nameOverride | default "polaris" -}}
{{- $name = ternary .Release.Name (printf "%s-%s" .Release.Name $chartName) (contains $chartName .Release.Name) -}}
{{- end -}}
{{- $port := dig "service" "apiPort" 8181 $polaris | int -}}
catalogHost: {{ printf "catalog.%s" $gw.domain | quote }}
polarisUrl: {{ printf "http://%s:%d" ($name | trunc 63 | trimSuffix "-") $port | quote }}
secretName: {{ dig "catalogCredentials" "secretName" "polaris-catalog-credentials" $polaris | quote }}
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
