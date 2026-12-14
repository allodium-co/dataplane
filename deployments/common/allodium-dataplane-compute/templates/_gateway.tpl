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
{{- define "allodium-dataplane-compute.agentEnabled" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- if gt (len $install) 0 -}}
{{- if $install.enabled }}true{{ end -}}
{{- else if $agent.enabled -}}
true
{{- end -}}
{{- end -}}

{{- define "allodium-dataplane-compute.gateway.enabled" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $gw := .Values.gateway | default dict -}}
{{- $domain := ternary ($install.domain | default "") ($gw.domain | default "") $hasInstall -}}
{{- $agentEnabled := include "allodium-dataplane-compute.agentEnabled" . -}}
{{- if and $domain $agentEnabled -}}
{{- $jwt := include "allodium-dataplane-compute.gateway.jwt" . | fromYaml -}}
{{- if not $jwt.issuer -}}
{{- fail "allodium-dataplane-compute: gateway.domain is set but allodium-agent.compute.jwt.issuer is empty. The gateway verifies every browser request's access token, so it needs the tenant identity: set allodium-agent.compute.jwt.issuer to the token issuer." -}}
{{- end -}}
{{- if not $jwt.audience -}}
{{- fail "allodium-dataplane-compute: gateway.domain is set but allodium-agent.compute.jwt.audience is empty. The gateway verifies every browser request's access token, so it needs the tenant identity: set allodium-agent.compute.jwt.audience to the data-plane audience." -}}
{{- end -}}
{{- if not (or $jwt.jwksUri $jwt.jwksJson) -}}
{{- fail "allodium-dataplane-compute: gateway.domain is set but no token signing keys are configured. The gateway verifies every browser request's access token, so it needs a key source: set allodium-agent.compute.jwt.jwksUri to the tenant's live JWKS endpoint. A static jwksJson may accompany it but not replace it, since Polaris can only fetch keys from a URL." -}}
{{- end -}}
{{- if not $hasInstall -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- $agentDomain := $agent.gatewayDomain | default "" -}}
{{- if ne $agentDomain $gw.domain -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.gatewayDomain %q must equal gateway.domain %q. The Ingress serves *.<gateway.domain>, but the agent serves the gateway's routes only for names under allodium-agent.gatewayDomain, so a mismatch leaves every browser request unrouted. Set both to the same domain." $agentDomain $gw.domain) -}}
{{- end -}}
{{- $agentOrigin := $agent.gatewayWorkspaceOrigin | default "" -}}
{{- $gwOrigin := $gw.workspaceOrigin | default "" -}}
{{- if ne $agentOrigin $gwOrigin -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.gatewayWorkspaceOrigin %q must equal gateway.workspaceOrigin %q. The agent's value becomes the CORS origin on every route while the verifier admits only gateway.workspaceOrigin, so a mismatch makes the browser's requests fail. Set both to the same origin." $agentOrigin $gwOrigin) -}}
{{- end -}}
{{- end -}}
{{- include "allodium-dataplane-compute.gateway.checkPolarisOIDC" . -}}
{{- include "allodium-dataplane-compute.gateway.checkCatalogIdentitySync" . -}}
true
{{- end -}}
{{- end -}}

{{- /*
Fails the render unless Polaris trusts exactly the tenant identity the
gateway does; renders nothing otherwise. Called only when the gateway renders:
without it no user token reaches Polaris or a warehouse, so there is nothing
to agree on.

The gateway forwards each catalog.<domain> request's access token to Polaris,
and each warehouse statement's token to Trino, which presents it to Polaris
for the query's catalog calls. Polaris verifies it again on its own
(polaris.oidc). The warehouses' own Polaris principal holds no grants, so a
user's SQL reads the catalog only if Polaris verifies that user's token. Helm
can't hand allodium-agent.compute.jwt to the polaris subchart, so every
caller sets both, and a mismatch fails quietly at runtime: Polaris answers
every user with 401, or trusts tokens the gateway would not.

So allodium-agent.compute.jwt.jwksUri must be set (Polaris can only fetch keys
from a URL; a static jwksJson may accompany it, for Spark Connect's Envoy, but
not replace it), and polaris.oidc must be enabled with the same issuer,
audience and jwksUri, and with caSecretRef naming the same Secret and key as
allodium-agent.controlPlaneTlsCaBundleSecretRef, the CA the gateway's verifier
trusts for that same fetch. The agent's values are compared trimmed, as the
gateway uses them; Polaris's verbatim, as Polaris uses them.

The Polaris values are read defensively, like the agent's.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.checkPolarisOIDC" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $jwt := include "allodium-dataplane-compute.gateway.jwt" . | fromYaml -}}
{{- $oidc := (.Values.polaris | default dict).oidc | default dict -}}
{{- if not $jwt.jwksUri -}}
{{- fail "allodium-dataplane-compute: allodium-agent.compute.jwt.jwksUri is empty, but the gateway serves warehouses and the catalog to browsers. Warehouses read the catalog as each querying user, so Polaris must verify that user's token, and Polaris can only fetch keys from a URL. Set allodium-agent.compute.jwt.jwksUri (jwksJson may stay alongside it) and point polaris.oidc at the same identity." -}}
{{- else if $hasInstall -}}
{{- /* With install config, Polaris OIDC and the gateway read the same install.auth values by construction. */ -}}
{{- else if not $oidc.enabled -}}
{{- fail "allodium-dataplane-compute: allodium-agent.compute.jwt.jwksUri is set but polaris.oidc.enabled is false. The gateway forwards each user's access token to Polaris, directly for catalog requests and through Trino for warehouse SQL, and the warehouses' own Polaris principal holds no grants, so without OIDC every user's catalog request and every lakehouse query fails. Set polaris.oidc.enabled to true, with polaris.oidc.issuer, audience and jwksUri equal to allodium-agent.compute.jwt's." -}}
{{- else -}}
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
{{- fail (printf "allodium-dataplane-compute: polaris.oidc.caSecretRef.name %q must equal allodium-agent.compute.jwt.jwksCaSecretRef.name %q. Both trust a private CA for the same jwksUri fetch, so with a different bundle Polaris fails to fetch the keys and answers every user with 401, or trusts a CA the gateway does not. Set both to the same Secret (both empty for the system CAs)." $caName $wantName) -}}
{{- end -}}
{{- /* The key matters only when a Secret is mounted. */ -}}
{{- $caKey := $ca.key | default "ca.crt" | toString -}}
{{- if and $wantName (ne $caKey $want.key) -}}
{{- fail (printf "allodium-dataplane-compute: polaris.oidc.caSecretRef.key %q must equal allodium-agent.compute.jwt.jwksCaSecretRef.key %q. Both read the private CA for the same jwksUri fetch from Secret %q, so a different key makes Polaris trust a different bundle than the gateway, or fail to mount one. Set both to the same key (default ca.crt)." $caKey $want.key $wantName) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
Fails the render when Polaris trusts browser tokens (polaris.oidc.enabled)
while the verifier's identity sync is off; renders nothing otherwise. Called
only when the gateway renders, after checkPolarisOIDC, which requires OIDC, so
in effect the sync is required whenever the gateway renders.

Polaris authorizes a user only through the principal-role assignments the
sync writes, and refuses with 401 a token that requests a role not assigned
to the principal. With the sync off, assignments stay as the last sync left
them: a new user has no principal, and a user the IdP has since put in a
group has no assignment for that group's role, so their SQL and catalog
requests are refused.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.checkCatalogIdentitySync" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $oidcEnabled := ternary true (((.Values.polaris | default dict).oidc | default dict).enabled | default false) (gt (len $install) 0) -}}
{{- if and $oidcEnabled (not (include "allodium-dataplane-compute.gateway.identitySync" .)) -}}
{{- fail "allodium-dataplane-compute: polaris.oidc.enabled is true but the gateway's Polaris identity sync is off (one of gateway.identitySync.enabled, polaris.catalog.enabled and polaris.identitySync.principal.enabled is false; the principal is off unless set). Polaris would accept browser tokens while their users' principal-role assignments stay as an earlier sync left them, and it refuses a token that requests a role the principal is not assigned, so a new user, or one the IdP has put in a new group, would be refused. Set all three to true so the sync keeps the assignments current: warehouses read the catalog as each user, so the gateway cannot run without it." -}}
{{- end -}}
{{- end -}}

{{- /*
Fails the render when the Polaris bootstrap job would mint the
gateway-identity-sync principal while the gateway's identity sync does not
render; renders nothing otherwise. The other direction, the sync rendering
without the principal, is checkCatalogIdentitySync's.

That principal holds service_admin, full Polaris administration, and the
verifier's identity sync is its only consumer. Minted without it, the
credential sits in the catalog-credentials Secret with nothing using it: an
admin credential to leak or steal, for no purpose. Helm can't derive the
subchart's polaris.identitySync.principal.enabled from the gateway's values,
so every caller sets both, and this check makes them agree.

Nothing is minted when the bootstrap job is off (polaris.catalog.enabled),
so then there is nothing to check. Called from polaris-validate.yaml rather
than a gateway template, since the case it catches is the gateway not
rendering. The Polaris values are read defensively, defaulting to the
subchart's own defaults.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.checkIdentitySyncPrincipal" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $polaris := .Values.polaris | default dict -}}
{{- $principalEnabled := ternary true (dig "identitySync" "principal" "enabled" false $polaris) (gt (len $install) 0) -}}
{{- if and $principalEnabled (dig "catalog" "enabled" true $polaris) -}}
{{- /* The sync first: with it off, the gateway would fail on checkCatalogIdentitySync and hide this message. */ -}}
{{- if not (and (include "allodium-dataplane-compute.gateway.identitySync" .) (include "allodium-dataplane-compute.gateway.enabled" .)) -}}
{{- fail "allodium-dataplane-compute: polaris.identitySync.principal.enabled is true but the gateway's identity sync does not render (gateway.domain is empty, allodium-agent is disabled, or gateway.identitySync.enabled is false). The Polaris bootstrap job would mint a service_admin principal, full Polaris administration, whose credential nothing uses. Set polaris.identitySync.principal.enabled to false, or configure the gateway so its identity sync renders." -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
"true" when this data plane runs Spark Connect clusters, "" otherwise: the
agent's compute.spark.enabled, the one switch the umbrella's templates read.
A data plane runs Spark or has row and column rules, never both: every Spark
cluster holds a storage key that opens the whole bucket and a catalog
principal that manages all content, and user code on a driver can read both.
The gateway's verifier refuses rules while it is on, and Polaris admits
Spark drivers (networkpolicies.yaml #14) only while it is on.

Unset (null) is off, the default. Anything but a bool fails the render
rather than being read, as the agent chart does: a string "false" is truthy
in a template, so it would admit drivers to Polaris while the agent ran no
Spark. Read defensively: a disabled agent contributes no defaults.
*/ -}}
{{- define "allodium-dataplane-compute.sparkEnabled" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- if gt (len $install) 0 -}}
{{- if dig "spark" "enabled" false $install }}true{{ end -}}
{{- else -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- $enabled := dig "compute" "spark" "enabled" nil $agent -}}
{{- if kindIs "bool" $enabled -}}
{{- if $enabled }}true{{ end -}}
{{- else if not (kindIs "invalid" $enabled) -}}
{{- fail (printf "allodium-dataplane-compute: allodium-agent.compute.spark.enabled must be true or false, not %q." (toString $enabled)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
Fails the render when the Spark switch is set inconsistently; renders
nothing otherwise. Called from polaris-validate.yaml, since both checks hold
whether or not the gateway renders.

- polaris.spark.principal.enabled must equal allodium-agent.compute.spark.enabled.
  The Polaris bootstrap job mints the Spark principal, which holds
  CATALOG_MANAGE_CONTENT, only while its switch is on, and removes it while
  it is off. Helm can't hand the agent's switch to the polaris subchart, so
  every caller sets both. With the principal on and Spark off, a principal
  that manages all content outlives the clusters that used it, and the rules
  API stays refused while it exists. With Spark on and the principal off,
  every Spark cluster fails to load a table.
- gateway.retiredSparkKey.secretName must be empty while Spark is on. The
  retired key is Spark's old object-store key, which the verifier proves
  dead at the object store before it accepts a rule; with Spark on, that key
  is the live one, and there is nothing to retire.

The Polaris value is read defensively and must be a bool, like the agent's;
unset is off, as the subchart then reads it.
*/ -}}
{{- define "allodium-dataplane-compute.checkSparkSwitch" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $spark := include "allodium-dataplane-compute.sparkEnabled" . -}}
{{- if not $hasInstall -}}
{{- $principal := dig "spark" "principal" "enabled" nil (.Values.polaris | default dict) -}}
{{- if not (or (kindIs "bool" $principal) (kindIs "invalid" $principal)) -}}
{{- fail (printf "allodium-dataplane-compute: polaris.spark.principal.enabled must be true or false, not %q." (toString $principal)) -}}
{{- end -}}
{{- $principalOn := and (kindIs "bool" $principal) $principal -}}
{{- if and $spark (not $principalOn) -}}
{{- fail "allodium-dataplane-compute: allodium-agent.compute.spark.enabled is true but polaris.spark.principal.enabled is false. Spark clusters read the catalog as the Spark principal, which the Polaris bootstrap job removes while its switch is off, so every Spark cluster would fail to load a table. Set both to true to run Spark, or both to false for row and column rules." -}}
{{- else if and (not $spark) $principalOn -}}
{{- fail "allodium-dataplane-compute: polaris.spark.principal.enabled is true but allodium-agent.compute.spark.enabled is false. The Polaris bootstrap job would keep the Spark principal, which manages all catalog content, with no Spark cluster to use it, and the rules API refuses every rule while it exists. Set both to false for row and column rules, or both to true to run Spark." -}}
{{- end -}}
{{- end -}}
{{- $retired := ternary (dig "spark" "retiredKeySecret" "" $install) (dig "retiredSparkKey" "secretName" "" (.Values.gateway | default dict)) $hasInstall -}}
{{- if and $spark $retired -}}
{{- fail (printf "allodium-dataplane-compute: gateway.retiredSparkKey.secretName %q is set but allodium-agent.compute.spark.enabled is true. The retired key is Spark's old object-store key, which the gateway proves dead before it accepts row and column rules; with Spark on, Spark's key is live and nothing is retired. Set gateway.retiredSparkKey.secretName to empty, or switch Spark off." $retired) -}}
{{- end -}}
{{- end -}}

{{- /*
The retired Spark key the verifier checks, as YAML (secretName, endpoint,
region, bucket), or empty when there is none. Switching Spark off does not
revoke Spark's object-store key, which user code on any Spark cluster could
have copied, so the verifier refuses row and column rules until the object
store refuses one request signed with that key. It mounts the key from
gateway.retiredSparkKey.secretName (keys access-key and secret-key) and
signs a bucket listing at the object store the agent's warehouses use:
allodium-agent.compute.s3Endpoint and s3Region, and the bucket of
polaris.catalog.warehouse, the catalog's base location.

Set when the gateway renders, Spark is off and secretName is set; with Spark
on checkSparkSwitch fails the render instead. An empty endpoint or region,
or a warehouse that is not s3://<bucket>[/<path>], fails the render: the
verifier needs all of them to check the key, and refuses to start with only
some. The values are read defensively, defaulting to the subcharts' own
defaults.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.retiredSparkKey" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $secretName := ternary (dig "spark" "retiredKeySecret" "" $install) (dig "retiredSparkKey" "secretName" "" (.Values.gateway | default dict)) $hasInstall | toString | trim -}}
{{- if and $secretName (not (include "allodium-dataplane-compute.sparkEnabled" .)) (include "allodium-dataplane-compute.gateway.enabled" .) -}}
{{- $compute := (index .Values "allodium-agent" | default dict).compute | default dict -}}
{{- $endpoint := ternary (dig "objectStore" "endpoint" "" $install) ($compute.s3Endpoint | default "") $hasInstall | toString | trim -}}
{{- if not $endpoint -}}
{{- fail (printf "allodium-dataplane-compute: gateway.retiredSparkKey.secretName %q is set but allodium-agent.compute.s3Endpoint is empty. The gateway proves the retired Spark key dead by signing one request with it at the object store, so it needs the store's endpoint. Set allodium-agent.compute.s3Endpoint to the S3 endpoint the warehouses use." $secretName) -}}
{{- end -}}
{{- $region := ternary (dig "objectStore" "region" "" $install) ($compute.s3Region | default "") $hasInstall | toString | trim -}}
{{- if not $region -}}
{{- fail (printf "allodium-dataplane-compute: gateway.retiredSparkKey.secretName %q is set but allodium-agent.compute.s3Region is empty. The gateway signs its request with the retired Spark key for the store's region. Set allodium-agent.compute.s3Region (the agent chart defaults it to us-east-1)." $secretName) -}}
{{- end -}}
{{- $warehouse := ternary (dig "objectStore" "warehouse" "s3://lakehouse" $install) (dig "catalog" "warehouse" "s3://lakehouse" (.Values.polaris | default dict)) $hasInstall | toString | trim -}}
{{- $bucketPattern := "^s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(/.*)?$" -}}
{{- if not (regexMatch $bucketPattern $warehouse) -}}
{{- fail (printf "allodium-dataplane-compute: gateway.retiredSparkKey.secretName %q is set but polaris.catalog.warehouse %q is not of the form s3://<bucket>[/<path>]. The gateway proves the retired Spark key dead by listing the catalog's bucket with it, so it needs the bucket name. Set polaris.catalog.warehouse to s3://<bucket>, with a lowercase S3 bucket name." $secretName $warehouse) -}}
{{- end -}}
secretName: {{ $secretName | quote }}
endpoint: {{ $endpoint | quote }}
region: {{ $region | quote }}
bucket: {{ regexReplaceAll $bucketPattern $warehouse "${1}" | quote }}
{{- end -}}
{{- end -}}

{{- /*
The tenant identity, as YAML: issuer, audience, jwksUri, jwksJson, trimmed.
The same values the agent hands its warehouses, so the gateway and Trino
always agree on which tokens are valid.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.jwt" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- if gt (len $install) 0 -}}
{{- $auth := $install.auth | default dict -}}
issuer: {{ $auth.issuerUrl | default "" | trim | quote }}
audience: {{ $auth.audience | default "" | trim | quote }}
jwksUri: {{ $auth.jwksUri | default "" | trim | quote }}
jwksJson: ""
{{- else -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- $jwt := ($agent.compute | default dict).jwt | default dict -}}
issuer: {{ $jwt.issuer | default "" | trim | quote }}
audience: {{ $jwt.audience | default "" | trim | quote }}
jwksUri: {{ $jwt.jwksUri | default "" | trim | quote }}
jwksJson: {{ $jwt.jwksJson | default "" | trim | quote }}
{{- end -}}
{{- end -}}

{{- /*
The issuer private CA Secret the verifier trusts for a live JWKS fetch, as
YAML (name, key), or empty when none applies. Decoupled from
controlPlaneTlsCaBundleSecretRef (which covers the agent's gRPC dial only).
Only in jwksUri mode: a static JWKS fetches nothing. The key defaults to
ca.crt, the agent chart's default.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.jwksCA" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $jwt := include "allodium-dataplane-compute.gateway.jwt" . | fromYaml -}}
{{- if gt (len $install) 0 -}}
{{- $auth := $install.auth | default dict -}}
{{- if and $jwt.jwksUri $auth.jwksCaSecretName -}}
name: {{ $auth.jwksCaSecretName | quote }}
key: {{ $auth.jwksCaSecretKey | default "ca.crt" | quote }}
{{- end -}}
{{- else -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- $ref := (($agent.compute | default dict).jwt | default dict).jwksCaSecretRef | default dict -}}
{{- if and $jwt.jwksUri $ref.name -}}
name: {{ $ref.name | quote }}
key: {{ $ref.key | default "ca.crt" | quote }}
{{- end -}}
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
fails the render whenever the gateway renders; see checkCatalogIdentitySync.
The principal on while this is off, or while the gateway does not render,
fails it too; see checkIdentitySyncPrincipal.

The Polaris values are read defensively, defaulting to the subchart's own
defaults: the bootstrap job on, the principal off. polarisUrl is
allodium-dataplane-compute.polaris.url (_polaris.tpl), the same address the
agent's catalog URL is checked against.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.identitySync" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $gw := .Values.gateway | default dict -}}
{{- $sync := $gw.identitySync | default dict -}}
{{- $polaris := .Values.polaris | default dict -}}
{{- $domain := ternary ($install.domain | default "") ($gw.domain | default "") $hasInstall -}}
{{- $principalEnabled := ternary true (dig "identitySync" "principal" "enabled" false $polaris) $hasInstall -}}
{{- if and (dig "enabled" true $sync) (dig "catalog" "enabled" true $polaris) $principalEnabled -}}
catalogHost: {{ printf "catalog.%s" $domain | quote }}
polarisUrl: {{ include "allodium-dataplane-compute.polaris.url" . | quote }}
secretName: {{ dig "catalogCredentials" "secretName" "polaris-catalog-credentials" $polaris | quote }}
{{- end -}}
{{- end -}}

{{- /*
The verifier's rules API, as YAML (dbHost, secretName, warehouseNamespace,
warehouseCatalog), or empty when it is off. On catalog.<domain> the
verifier serves a catalog's row filters and column masks from the
access_rules database in the storage namespace's Postgres, connecting as
access_rules_verifier with the password in gateway.rules.passwordSecret.

On when the gateway renders and gateway.rules.passwordSecret is set. The
rules API is served on the identity sync's listener, the one the catalog
host's routes reach, and asks Polaris, with the caller's own token, whether
they hold CATALOG_MANAGE_ACCESS through the sync's client, so the verifier
refuses to start with it but without the sync. That combination fails the
render here instead of crash-looping the gateway.

warehouseNamespace and warehouseCatalog let the verifier dry-run a rule's
expression on a warehouse coordinator, as the caller: the agent's
k8sNamespace, where it starts warehouses, and compute.catalogName, the one
catalog they serve. Both or neither, as the verifier requires: without a
catalog name there is nothing to dry-run against. Coordinators admit the
gateway (#11) and its egress to them is intra-namespace (#2), so dry runs
work only while k8sNamespace is this release's namespace, as on a module
install. The agent's values are read defensively, as in gateway.enabled.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.rules" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $rules := (.Values.gateway | default dict).rules | default dict -}}
{{- $secretName := ternary (dig "secrets" "accessRulesVerifier" "" $install) ($rules.passwordSecret | default "") $hasInstall -}}
{{- if and $secretName (include "allodium-dataplane-compute.gateway.enabled" .) -}}
{{- if not (include "allodium-dataplane-compute.gateway.identitySync" .) -}}
{{- fail "allodium-dataplane-compute: gateway.rules.passwordSecret is set but the gateway's Polaris identity sync is off (one of gateway.identitySync.enabled, polaris.catalog.enabled and polaris.identitySync.principal.enabled is false; the principal is off unless set). The rules API is served on the identity sync's listener and asks Polaris through its client, so the verifier refuses to start with the rules API alone and the gateway would never become ready. Turn the identity sync on, or set gateway.rules.passwordSecret to empty." -}}
{{- end -}}
{{- $agent := index .Values "allodium-agent" | default dict -}}
{{- $namespace := ternary (dig "namespaces" "compute" "" $install) ($agent.k8sNamespace | default "") $hasInstall | toString | trim -}}
{{- $catalog := ($agent.compute | default dict).catalogName | default "" | toString | trim -}}
{{- if and $hasInstall (not $catalog) -}}
{{- $catalog = "lakehouse" -}}
{{- end -}}
{{- $overrideHost := ternary (dig "storage" "postgresHost" "" $install) ($rules.postgresHost | default "") $hasInstall -}}
dbHost: {{ include "allodium-dataplane-compute.postgresHost" (list . $overrideHost) | quote }}
secretName: {{ $secretName | quote }}
{{- if and $namespace $catalog }}
warehouseNamespace: {{ $namespace | quote }}
warehouseCatalog: {{ $catalog | quote }}
{{- end }}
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
The NetworkPolicy canary's pod labels (netpol-canary.yaml). The canary
stands in for a pod running user code whose egress to Polaris is open, so
whether it connects is decided by Polaris's ingress policy
(allow-polaris-ingress) alone. So these labels must match none of the
sources that policy admits (the gateway, app: trino-warehouse, app:
spark-cluster, the agent, the Polaris bootstrap Job), and must not carry
app: tool-session, which would take the canary out of intra-tenant egress
and let a different policy decide. A name of its own, not
allodium-gateway, for the same reason.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.netpolCanaryLabels" -}}
app.kubernetes.io/name: allodium-netpol-canary
app.kubernetes.io/component: netpol-canary
{{- end -}}

{{- /*
The Secret holding the Valkey password under the key "password": the
caller's existing Secret, or the one the gateway-valkey-init hook Job creates
in-cluster.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.valkeySecretName" -}}
{{- $valkey := (.Values.gateway | default dict).valkey | default dict -}}
{{- $valkey.existingSecret | default "gateway-valkey-password" -}}
{{- end -}}

{{- /*
The Secret holding Valkey's TLS certificate, key and private CA, created and
renewed in-cluster by the gateway-valkey-init hook Job.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.valkeyTlsSecretName" -}}
{{- "gateway-valkey-tls-cert" -}}
{{- end -}}

{{- /*
The Secret holding the mask-salt derivation key, created in-cluster by the
gateway-mask-salt-init hook Job.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.maskSaltSecretName" -}}
{{- "gateway-mask-salt-key" -}}
{{- end -}}

{{- /*
The Secret holding the *.<domain> certificate: the caller's own, or the one
cert-manager writes for the issuer.
*/ -}}
{{- define "allodium-dataplane-compute.gateway.tlsSecretName" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $tls := (.Values.gateway | default dict).tls | default dict -}}
{{- dig "gateway" "tls" "secretName" "" $install | default ($tls.secretName | default "allodium-gateway-tls") -}}
{{- end -}}

{{- define "allodium-dataplane-compute.gateway.authzImageSettings" -}}
{{- $images := .Values.images | default ((.Values.global | default dict).images | default dict) -}}
{{- $manifestImg := index $images "allodium-agent" | default dict -}}
{{- $img := ((.Values.gateway | default dict).authz | default dict).image | default dict -}}
{{- $agent := ((index .Values "allodium-agent") | default dict).image | default dict -}}
ref: {{ $manifestImg.ref | default "" | quote }}
repository: {{ $manifestImg.repository | default $img.repository | default $agent.repository | default "ghcr.io/allodium-co/dataplane/allodium-agent" | quote }}
tag: {{ $manifestImg.tag | default $img.tag | default $agent.tag | default "" | quote }}
digest: {{ $manifestImg.digest | default $img.digest | default $agent.digest | default "" | quote }}
pullPolicy: {{ $img.pullPolicy | default $agent.pullPolicy | default "IfNotPresent" | quote }}
{{- end -}}

{{- define "allodium-dataplane-compute.gateway.authzImage" -}}
{{- $s := include "allodium-dataplane-compute.gateway.authzImageSettings" . | fromYaml -}}
{{- if $s.ref -}}
{{- $s.ref -}}
{{- else if $s.tag -}}
{{- printf "%s:%s" $s.repository (toString $s.tag) -}}
{{- else if $s.digest -}}
{{- if not (regexMatch `^sha256:[a-f0-9]{64}$` $s.digest) -}}
{{- fail (printf "allodium-dataplane-compute: gateway verifier image digest %q must be sha256:<64 lowercase hex>" $s.digest) -}}
{{- end -}}
{{- printf "%s@%s" $s.repository $s.digest -}}
{{- else -}}
{{- printf "%s:%s" $s.repository .Chart.AppVersion -}}
{{- end -}}
{{- end -}}

{{- define "allodium-dataplane-compute.gateway.imagePullSecrets" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- if gt (len $install) 0 -}}
{{- with (dig "secrets" "imagePull" "compute" (list) $install) }}
imagePullSecrets:
  {{- range . }}
  - name: {{ . | quote }}
  {{- end }}
{{- end }}
{{- else -}}
{{- $own := (.Values.gateway | default dict).imagePullSecrets | default list -}}
{{- $agent := ((index .Values "allodium-agent") | default dict).imagePullSecrets | default list -}}
{{- with (concat $agent $own | uniq) }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
{{- end -}}

{{- define "allodium-dataplane-compute.gateway.authzPullPolicy" -}}
{{- (include "allodium-dataplane-compute.gateway.authzImageSettings" . | fromYaml).pullPolicy -}}
{{- end -}}

{{- define "allodium-dataplane-compute.jobVersionSuffix" -}}
{{- regexReplaceAll "[^a-z0-9-]+" (lower .Chart.Version) "-" | trimAll "-" -}}
{{- end -}}

{{- define "allodium-dataplane-compute.versionedJobName" -}}
{{- $base := index . 0 -}}
{{- $root := index . 1 -}}
{{- $ver := include "allodium-dataplane-compute.jobVersionSuffix" $root -}}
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
