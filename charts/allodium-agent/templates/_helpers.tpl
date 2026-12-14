{{- define "agent.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "agent.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "agent.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "agent.jobVersionSuffix" -}}
{{- regexReplaceAll "[^a-z0-9-]+" (lower .Chart.Version) "-" | trimAll "-" -}}
{{- end }}

{{- define "agent.versionedJobName" -}}
{{- $base := index . 0 -}}
{{- $root := index . 1 -}}
{{- $ver := include "agent.jobVersionSuffix" $root -}}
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
{{- end }}

{{- define "agent.labels" -}}
helm.sh/chart: {{ include "agent.chart" . }}
{{ include "agent.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "agent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "agent.serviceAccountName" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- dig "serviceAccounts" "agent" "" $install | default ((.Values.serviceAccount | default dict).name | default "allodium-agent") }}
{{- end }}

{{- /*
Name of the Secret holding Trino's internal shared secret: the operator's
compute.trinoInternalSecret.existingSecret, or the one the
trino-internal-secret.yaml hook Job creates in-cluster. The hook Job and the
agent's TRINO_INTERNAL_SECRET_NAME both use it, so they cannot drift apart.
*/ -}}
{{- define "agent.trinoInternalSecretName" -}}
{{- .Values.compute.trinoInternalSecret.existingSecret | default (printf "%s-trino-internal-secret" (include "agent.fullname" . | trunc 41 | trimSuffix "-")) }}
{{- end }}

{{- /*
Legacy Helm-managed Secret name from earlier releases. The hook Job adopts its
value verbatim into agent.trinoInternalSecretName before Helm removes the
legacy Secret on upgrade.
*/ -}}
{{- define "agent.trinoInternalLegacySecretName" -}}
{{- printf "%s-trino-internal" (include "agent.fullname" . | trunc 48 | trimSuffix "-") }}
{{- end }}

{{- /*
Fails the render on a tool catalog entry the agent could not run safely. An
image must be pinned by digest so a session runs exactly the released image
and a moved tag cannot swap it; an empty image is allowed and means the tool
is not offered. Every entry needs its port, and every size its requests.
An identity block and tools.kernel are checked as the agent checks them
(validateToolIdentity, validateToolKernel), so a bad value fails the install
rather than every session that asks for the tool.
Renders nothing; deployment.yaml includes it so every render of the agent
runs it.
*/ -}}
{{- define "agent.toolsJson" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $images := .Values.images | default ((.Values.global | default dict).images | default dict) -}}
{{- $hasInstall := gt (len $install) 0 -}}
{{- $tools := deepCopy (.Values.tools | default dict) -}}
{{- if $hasInstall -}}
{{- $storageClass := dig "storage" "className" "" $install -}}
{{- if $storageClass -}}
{{- $_ := set $tools "storageClassName" $storageClass -}}
{{- end -}}
{{- $kernel := deepCopy ($tools.kernel | default dict) -}}
{{- with (dig "auth" "tokenUrl" "" $install) -}}
{{- $_ := set $kernel "tokenURL" . -}}
{{- end -}}
{{- $installTools := $install.tools | default dict -}}
{{- if hasKey $installTools "gatewayAddress" -}}
{{- $_ := set $kernel "gatewayAddress" ($installTools.gatewayAddress | default "") -}}
{{- end -}}
{{- with ($installTools.gatewayCAConfigMap | default "") -}}
{{- $_ := set $kernel "gatewayCAConfigMap" . -}}
{{- end -}}
{{- $_ := set $tools "kernel" $kernel -}}
{{- end -}}
{{- $marimoImg := (index $images "marimo" | default dict).ref | default "" -}}
{{- if $marimoImg -}}
{{- $catalog := deepCopy ($tools.catalog | default dict) -}}
{{- $marimo := deepCopy ($catalog.marimo | default dict) -}}
{{- $_ := set $marimo "image" $marimoImg -}}
{{- $_ := set $catalog "marimo" $marimo -}}
{{- $_ := set $tools "catalog" $catalog -}}
{{- end -}}
{{- toJson $tools -}}
{{- end }}

{{- define "agent.validateTools" -}}
{{- $tools := fromJson (include "agent.toolsJson" .) -}}
{{- $catalog := $tools.catalog | default dict }}
{{- range $key, $tool := $catalog }}
{{- $tool = $tool | default dict }}
{{- with $tool.image }}
{{- if not (regexMatch `^[^@\s]+@sha256:[a-f0-9]{64}$` .) }}
{{- fail (printf "tools.catalog.%s.image %q must be pinned by digest (repository@sha256:<64 lowercase hex>), or empty to not offer the tool" $key .) }}
{{- end }}
{{- end }}
{{- if not $tool.port }}
{{- fail (printf "tools.catalog.%s.port must be set: the tool's HTTP port, the container port named http" $key) }}
{{- end }}
{{- range $size, $spec := ($tool.sizes | default dict) }}
{{- if not ($spec | default dict).requests }}
{{- fail (printf "tools.catalog.%s.sizes.%s.requests must be set: the scheduler reserves a session's requests" $key $size) }}
{{- end }}
{{- end }}
{{- with $tool.identity }}
{{- include "agent.validateToolIdentity" (dict "key" $key "tool" $tool "identity" .) }}
{{- end }}
{{- end }}
{{- include "agent.validateToolKernel" ($tools.kernel | default dict) }}
{{- end }}

{{- /*
"true" when the value is a whole number written as a number, "" otherwise.
A quoted "8091" is refused: the agent decodes these fields as JSON numbers.
*/ -}}
{{- define "agent.isWholeNumber" -}}
{{- if and (not (kindIs "string" .)) (regexMatch `^[0-9]+$` (toString .)) }}true{{ end }}
{{- end }}

{{- /*
Fails the render on a catalog entry's identity block the agent would refuse.
The sidecar holds the session's refresh token and DPoP key, so it must run
under a uid of its own, not root and not the tool's, or user code in the
tool container could read its state. Its three ports share the pod's network
with the tool, so they must differ from each other and from the tool's
port. Called with a dict: key (the catalog key), tool, identity.
*/ -}}
{{- define "agent.validateToolIdentity" -}}
{{- $key := .key }}
{{- $id := .identity }}
{{- if not (kindIs "map" $id) }}
{{- fail (printf "tools.catalog.%s.identity must be a map (command, port, signerPort, activityPort, runAsUser, resources), or absent for a tool without kernel sign-in" $key) }}
{{- end }}
{{- if not (and (kindIs "slice" $id.command) $id.command) }}
{{- fail (printf "tools.catalog.%s.identity.command must be a non-empty list: the identity container's entrypoint" $key) }}
{{- end }}
{{- $ports := list "port" "signerPort" "activityPort" }}
{{- range $field := $ports }}
{{- $v := index $id $field }}
{{- if not (and (include "agent.isWholeNumber" $v) (ge (int $v) 1) (le (int $v) 65535)) }}
{{- fail (printf "tools.catalog.%s.identity.%s %v must be a port number, 1 to 65535" $key $field $v) }}
{{- end }}
{{- end }}
{{- range $i, $a := $ports }}
{{- range $b := slice $ports (add1 $i) }}
{{- if eq (int (index $id $a)) (int (index $id $b)) }}
{{- fail (printf "tools.catalog.%s.identity.%s and %s must differ: both listen in the same pod" $key $a $b) }}
{{- end }}
{{- end }}
{{- end }}
{{- $toolPort := int (.tool.port | default 0) }}
{{- range $field := $ports }}
{{- if eq (int (index $id $field)) $toolPort }}
{{- fail (printf "tools.catalog.%s.identity.%s must differ from tools.catalog.%s.port %d: both listen in the same pod" $key $field $key $toolPort) }}
{{- end }}
{{- end }}
{{- if not (and (include "agent.isWholeNumber" $id.runAsUser) (ge (int $id.runAsUser) 1)) }}
{{- fail (printf "tools.catalog.%s.identity.runAsUser %v must be a uid of 1 or more: the identity sidecar never runs as root" $key $id.runAsUser) }}
{{- end }}
{{- $toolUser := int (.tool.runAsUser | default 0) }}
{{- if eq (int $id.runAsUser) $toolUser }}
{{- fail (printf "tools.catalog.%s.identity.runAsUser must differ from tools.catalog.%s.runAsUser %d: user code runs as the tool's uid and must not read the sidecar's token and key" $key $key $toolUser) }}
{{- end }}
{{- end }}

{{- /*
Fails the render on a tools.kernel block the agent would refuse.
gatewayAddress is dialled as host:port; gatewayCAConfigMap becomes a
ConfigMap volume, so it must be a valid ConfigMap name.
*/ -}}
{{- define "agent.validateToolKernel" -}}
{{- with .gatewayAddress }}
{{- $addr := toString . }}
{{- $port := regexReplaceAll `^.*:` $addr "" }}
{{- if not (and (regexMatch `^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?):[0-9]{1,5}$` $addr) (ge (atoi $port) 1) (le (atoi $port) 65535)) }}
{{- fail (printf "tools.kernel.gatewayAddress %q must be host:port, the address kernels dial for the gateway's public names, or empty" $addr) }}
{{- end }}
{{- end }}
{{- with .gatewayCAConfigMap }}
{{- $name := toString . }}
{{- if not (and (le (len $name) 253) (regexMatch `^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$` $name)) }}
{{- fail (printf "tools.kernel.gatewayCAConfigMap %q must be a ConfigMap name (lowercase DNS-1123), or empty for the system roots" $name) }}
{{- end }}
{{- end }}
{{- end }}

{{- /*
Fails the render on a compute.jwt.jwksJson the agent would refuse, before the
key set is stored in the release or the agent's Deployment. The document
must be the documented JSON object with a "keys" array of JSON objects,
stricter than the agent, which also reads a few other shapes. Each key is held
to the agent's own rules: a symmetric (oct) key, or a key carrying any
RFC 7518 secret member whatever its value (even null or empty), is refused
outright. The message names the key's index and the member, never a value,
and never the parse error, which can quote the input. Empty means unset.
Renders nothing; deployment.yaml includes it so every render of the agent
runs it.
*/ -}}
{{- define "agent.validateJwksJson" -}}
{{- with .Values.compute.jwt.jwksJson }}
{{- $keys := get (fromJson (toString .)) "keys" }}
{{- $problems := list }}
{{- if not (kindIs "slice" $keys) }}
{{- $problems = append $problems "is not a JSON object with a \"keys\" array" }}
{{- else }}
{{- range $i, $k := $keys }}
{{- if not (kindIs "map" $k) }}
{{- $problems = append $problems (printf "key %d is not a JSON object" $i) }}
{{- else if and (kindIs "string" (get $k "kty")) (eq (get $k "kty") "oct") }}
{{- $problems = append $problems (printf "key %d is a symmetric (oct) key" $i) }}
{{- else }}
{{- range $m := list "k" "d" "p" "q" "dp" "dq" "qi" "oth" }}
{{- if hasKey $k $m }}
{{- $problems = append $problems (printf "key %d carries private member %q" $i $m) }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
{{- with $problems }}
{{- fail (printf "compute.jwt.jwksJson: %s. compute.jwt.jwksJson holds public signing keys only: remove every private member and symmetric (oct) key, or leave it empty and rely on compute.jwt.jwksUri." (join "; " .)) }}
{{- end }}
{{- end }}
{{- end }}

{{- /*
Name of the PriorityClass every Spark executor carries. PriorityClasses are
cluster-scoped and managed outside this chart, so the default carries the
release namespace and each tenant namespace on a cluster gets its own. The
agent puts it on the executor pod template (SPARK_EXECUTOR_PRIORITY_CLASS) so
it matches the cluster's executor ResourceQuota and ValidatingAdmissionPolicy.
*/ -}}
{{- define "agent.sparkExecutorPriorityClass" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- dig "spark" "executorPriorityClass" "" $install | default .Values.compute.sparkExecutorPriorityClass | default (printf "allodium-spark-executors.%s" .Release.Namespace) }}
{{- end }}

{{- /*
Fails the render when the compute ServiceAccounts are missing or collide.
Spark drivers run tenant code with pod-creation rights, executors run tenant
code with no RBAC, warehouse coordinators present a projected token of their
ServiceAccount to fetch access rules, and the agent holds its compute-manager
Role; sharing any of these identities would widen trust across them.
Renders nothing; deployment.yaml includes it so every render of the agent
runs it.
*/ -}}
{{- define "agent.validateServiceAccounts" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $sa := required "compute.sparkServiceAccount must be set: spawned Spark drivers run as this ServiceAccount" (dig "serviceAccounts" "sparkDriver" "" $install | default .Values.compute.sparkServiceAccount) }}
{{- $execSa := required "compute.sparkExecutorServiceAccount must be set: spawned Spark executors run as this ServiceAccount" (dig "serviceAccounts" "sparkExecutor" "" $install | default .Values.compute.sparkExecutorServiceAccount) }}
{{- if eq ($sa | toString) ($execSa | toString) }}
{{- fail "compute.sparkExecutorServiceAccount must differ from compute.sparkServiceAccount: executors run tenant code and must not hold the driver's pod rights" }}
{{- end }}
{{- $whSa := dig "serviceAccounts" "trinoWarehouse" "" $install | default ((.Values.compute.trinoRuleBundle | default dict).serviceAccount | default "") | toString | trim }}
{{- if $whSa }}
{{- if or (eq $whSa ($sa | toString)) (eq $whSa ($execSa | toString)) }}
{{- fail "compute.trinoRuleBundle.serviceAccount must differ from compute.sparkServiceAccount and compute.sparkExecutorServiceAccount: Spark pods run tenant code, and the gateway serves the access rules to whatever holds a token of this ServiceAccount" }}
{{- end }}
{{- if eq $whSa (include "agent.serviceAccountName" .) }}
{{- fail "compute.trinoRuleBundle.serviceAccount must differ from the agent's own ServiceAccount: coordinators must not hold the agent's Role" }}
{{- end }}
{{- end }}
{{- end }}

{{- /*
Fails the render when any Spark executor quota cap is missing. The agent
compares a cluster's executor size against these caps to report quota
starvation without reading the ResourceQuota itself.
Renders nothing; deployment.yaml includes it so every render of the agent
runs it.
*/ -}}
{{- define "agent.validateSparkExecutorQuota" -}}
{{- $install := .Values.install | default ((.Values.global | default dict).install | default dict) -}}
{{- $installQuota := dig "spark" "executorQuota" dict $install -}}
{{- $quota := ternary $installQuota (.Values.compute.sparkExecutorQuota | default dict) (gt (len $installQuota) 0) }}
{{- $_ := required "compute.sparkExecutorQuota.pods must be set: the most Spark executor pods the tenant may run at once, across all its Spark clusters" $quota.pods }}
{{- $_ := required "compute.sparkExecutorQuota.cpu must be set: the most CPU all the tenant's Spark executors together may request and be limited to" $quota.cpu }}
{{- $_ := required "compute.sparkExecutorQuota.memory must be set: the most memory all the tenant's Spark executors together may request and be limited to" $quota.memory }}
{{- end }}

{{- /*
Full image reference for the agent container: manifest images["allodium-agent"]
wins when set, otherwise an explicit image.tag, image.digest, or this chart's
appVersion. A non-empty digest must be sha256:<64 hex>.
*/ -}}
{{- define "agent.image" -}}
{{- $images := .Values.images | default ((.Values.global | default dict).images | default dict) -}}
{{- $img := index $images "allodium-agent" | default dict -}}
{{- if $img.ref -}}
{{- $img.ref -}}
{{- else -}}
{{- $repo := $img.repository | default .Values.image.repository -}}
{{- $tag := $img.tag | default .Values.image.tag -}}
{{- $digest := $img.digest | default .Values.image.digest -}}
{{- if $tag -}}
{{- printf "%s:%s" $repo (toString $tag) -}}
{{- else if $digest -}}
{{- if not (regexMatch `^sha256:[a-f0-9]{64}$` $digest) -}}
{{- fail (printf "image.digest %q must be sha256:<64 lowercase hex>" $digest) -}}
{{- end -}}
{{- printf "%s@%s" $repo $digest -}}
{{- else -}}
{{- printf "%s:%s" $repo .Chart.AppVersion -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- /*
Full image reference for agent-spawned Spark Connect clusters: manifest
images["spark-connect"] wins when set, otherwise compute.sparkImage, then
compute.sparkImageTag, then compute.sparkImageDigest, then this chart's
appVersion.
*/ -}}
{{- define "agent.sparkImage" -}}
{{- $images := .Values.images | default ((.Values.global | default dict).images | default dict) -}}
{{- $img := index $images "spark-connect" | default dict -}}
{{- if $img.ref -}}
{{- $img.ref -}}
{{- else if or $img.repository $img.tag $img.digest -}}
{{- $repo := $img.repository | default .Values.compute.sparkImageRepository -}}
{{- $tag := $img.tag | default .Values.compute.sparkImageTag -}}
{{- $digest := $img.digest | default .Values.compute.sparkImageDigest -}}
{{- if $tag -}}
{{- printf "%s:%s" $repo (toString $tag) -}}
{{- else if $digest -}}
{{- if not (regexMatch `^sha256:[a-f0-9]{64}$` $digest) -}}
{{- fail (printf "compute.sparkImageDigest %q must be sha256:<64 lowercase hex>" $digest) -}}
{{- end -}}
{{- printf "%s@%s" $repo $digest -}}
{{- else -}}
{{- printf "%s:%s" $repo .Chart.AppVersion -}}
{{- end -}}
{{- else if .Values.compute.sparkImage -}}
{{- .Values.compute.sparkImage -}}
{{- else if .Values.compute.sparkImageTag -}}
{{- printf "%s:%s" .Values.compute.sparkImageRepository (toString .Values.compute.sparkImageTag) -}}
{{- else if .Values.compute.sparkImageDigest -}}
{{- if not (regexMatch `^sha256:[a-f0-9]{64}$` .Values.compute.sparkImageDigest) -}}
{{- fail (printf "compute.sparkImageDigest %q must be sha256:<64 lowercase hex>" .Values.compute.sparkImageDigest) -}}
{{- end -}}
{{- printf "%s@%s" .Values.compute.sparkImageRepository .Values.compute.sparkImageDigest -}}
{{- else -}}
{{- printf "%s:%s" .Values.compute.sparkImageRepository .Chart.AppVersion -}}
{{- end -}}
{{- end }}
