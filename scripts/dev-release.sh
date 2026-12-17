#!/usr/bin/env bash
# dev-release.sh — publish this checkout as a signed dev release that one local
# tenant's updater installs, and wait until it has.
#
# Usage:
#   scripts/dev-release.sh publish   sign and serve a release of these images and charts
#   scripts/dev-release.sh serve     serve a release the tenant's feed already offers
#   scripts/dev-release.sh await     wait until the tenant's updater has installed it,
#                                    and approve it if the updater asks for that
#   scripts/dev-release.sh record    write down in the cluster what it was built from
#   scripts/dev-release.sh remove    stop serving the tenant's releases
# make up-tenant runs all but remove, make dev-release runs publish, and
# make down-tenant runs remove. Results go to stdout, progress to stderr.
#
# Env for all:
#   TENANT               tenant name
#   KUBE_CONTEXT         kubeconfig context, a kind cluster's (default kind-allodium)
# Env for publish:
#   AGENT_IMAGE SPARK_IMAGE QUERY_LOG_IMAGE ISSUER_IMAGE   images the release
#                        runs, as any ref scripts/local-images.sh resolves
#   MARIMO_IMAGE         the same; set but empty offers no marimo
#   RELEASE_VERIFIER_IMAGE   optional: the updater's image beside the release,
#                        only recorded with its images
#   SOURCE_TAG           the IMAGE_TAG the images were built under
# Env for serve:
#   VERSION              the release, which must be in the feed on disk
# Env for await:
#   DEV_RELEASE_TIMEOUT  seconds to wait (default 1500)
#   DEV_RELEASE_SETTLE   seconds the updater must have stood still on a refusal
#                        or failure of the release before that ends the wait
#                        (default 120)
#
# State, in ${XDG_STATE_HOME:-~/.local/state}/allodium:
#   dev-release/<context>/keys/    software signing keys, private to this user
#   dev-release/<context>/repo/    the stack's TUF root and an empty repository
#   dev-feed/<context>/<tenant>/   the feed the tenant's updater reads, with the
#                                  charts of its releases
# One root per stack, so only that stack trusts its dev releases. One feed per
# tenant, so deploying to one tenant offers its release to no other. Everything
# under dev-feed is served over plain HTTP: only public metadata, manifests and
# charts may ever be written there.
#
# publish and serve write .local-charts/dev-release.env, which await, record and
# scripts/up-tenant.sh source.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_REGISTRY="charts.localhost:5001/allodium/images"
CHANNEL="dev"
RELEASE_ENV="$REPO_ROOT/.local-charts/dev-release.env"

SERVER="allodium-dev-feed"
SERVER_IMAGE="docker.io/library/busybox:1.36"
SERVER_NETWORK="kind"
SERVER_PORT=8080

# Nothing re-signs a dev feed on a schedule, so what it signs must outlive any
# time a stack stands idle: the updater refuses a feed that has expired.
ROOT_DAYS=3650
METADATA_DAYS=365

log() { echo "dev-release: $*" >&2; }
die() { log "$*"; exit 1; }

usage() {
  echo "usage: $0 publish|serve|await|record|remove" >&2
  exit 2
}

need() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool not found. Install it, then re-run."
  done
}

# Both name directories, so neither may climb out of the state directory.
is_kind_context() { [[ $1 =~ ^kind-[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; }
is_tenant() { [[ $1 =~ ^[a-z0-9]([-a-z0-9]{0,46}[a-z0-9])?$ ]]; }

# --- The stack's root ---------------------------------------------------------

build_release_cli() { go build -C "$REPO_ROOT" -o "$WORK/allodium-release" ./cmd/allodium-release; }
release_cli() { "$WORK/allodium-release" "$@" >&2; }
key() { echo "file:$STACK_DIR/keys/$1.pem"; }

# The root says it is a dev root, which is what lets software keys sign: the
# signing CLI refuses them under any other root, for every role.
#
# No Sigsum policy and no submitter key: the log is public and permanent, and a
# dev release must never be in it. add-release submits only with a submitter
# key, and mode "warn" lets the verifier accept a release without a log proof.
init_stack() {
  local dir="$1" name
  (umask 077 && mkdir "$dir/keys")
  for name in root-1 root-2 targets-1 targets-2 online; do
    release_cli key generate-software --out "$dir/keys/$name.pem" --out-pub "$dir/keys/$name.pub.pem"
  done
  release_cli root init --repo "$dir/repo" --environment dev --expires-days "$ROOT_DAYS" \
    --root-threshold 2 --root-key "pub:$dir/keys/root-1.pub.pem" --root-key "pub:$dir/keys/root-2.pub.pem" \
    --targets-threshold 2 --targets-key "pub:$dir/keys/targets-1.pub.pem" --targets-key "pub:$dir/keys/targets-2.pub.pem" \
    --snapshot-threshold 1 --snapshot-key "pub:$dir/keys/online.pub.pem" \
    --timestamp-threshold 1 --timestamp-key "pub:$dir/keys/online.pub.pem" \
    --sigsum-mode warn \
    --sign-key "file:$dir/keys/root-1.pem" --sign-key "file:$dir/keys/root-2.pem"
}

check_stack() {
  local name missing="" fix
  for name in root-1 root-2 targets-1 targets-2 online; do
    [ -f "$STACK_DIR/keys/$name.pem" ] || missing="$missing keys/$name.pem"
  done
  [ -f "$PINNED_ROOT" ] || missing="$missing repo/metadata/1.root.json"
  fix="delete $STACK_DIR and run this again: it makes a new root, which make up-tenant installs"
  [ -z "$missing" ] || die "$STACK_DIR has no$missing, so it cannot sign: $fix"
}

# Keys and root appear together, in one rename, or not at all.
ensure_stack() {
  local parent new
  if [ ! -e "$STACK_DIR" ]; then
    parent="$(dirname "$STACK_DIR")"
    mkdir -p "$parent"
    # An init that was killed left keys no root was ever installed with.
    rm -rf "$parent/.new.$KUBE_CONTEXT".*
    new="$(mktemp -d "$parent/.new.$KUBE_CONTEXT.XXXXXX")"
    STACK_NEW="$new"
    log "creating a dev root for $KUBE_CONTEXT in $STACK_DIR"
    init_stack "$new"
    mv "$new" "$STACK_DIR"
    STACK_NEW=""
  fi
  check_stack
}

# --- The tenant's feed --------------------------------------------------------

verify_feed() { "$WORK/allodium-release" verify --repo "$FEED_DIR" --pinned-root "$PINNED_ROOT"; }

# The timestamp goes last: clients read only what it names, so until then they
# keep seeing what it named before.
sign_online_roles() {
  release_cli sign snapshot --repo "$FEED_DIR" --key "$(key online)" --expires-days "$METADATA_DAYS" \
    && release_cli sign timestamp --repo "$FEED_DIR" --key "$(key online)" --expires-days "$METADATA_DAYS"
}

# The version of $2 that the metadata file $1 names. Fails unless it is a number.
named_version() { jq -er --arg name "$2" '.signed.meta[$name].version | numbers' "$FEED_DIR/metadata/$1"; }

drop_newer_than() {
  local role="$1" published="$2" file version
  for file in "$FEED_DIR/metadata/"*."$role.json"; do
    version="$(basename "$file" ".$role.json")"
    if [[ $version =~ ^[0-9]+$ ]] && [ "$version" -gt "$published" ]; then rm -f "$file" || return 1; fi
  done
}

# A publish that died before its timestamp leaves metadata no client has seen,
# perhaps cut short. The CLI continues from the highest version it finds, so
# that metadata would block this publish or ship the abandoned release with it.
# The copies of revocations.json stay: signing a snapshot writes its own again.
#
# Sets PUBLISHED_TARGETS. errexit is off here and in continue_feed, which run
# as conditions, so each step that can fail is followed by its own return.
drop_unpublished() {
  local snapshot
  snapshot="$(named_version timestamp.json snapshot.json)" || return 1
  PUBLISHED_TARGETS="$(named_version "$snapshot.snapshot.json" targets.json)" || return 1
  drop_newer_than targets "$PUBLISHED_TARGETS" || return 1
  drop_newer_than snapshot "$snapshot" || return 1
  drop_newer_than holds-index "$snapshot" || return 1
}

# verify fails when the snapshot does not cover revocations.json: a CLI that
# does not list the file signed it, or a publish died after signing a newer
# list. A new snapshot and timestamp cover it. They must come after the drop:
# a snapshot lists the newest targets file there is, abandoned or not.
continue_feed() {
  drop_unpublished || return 1
  if ! verify_feed >/dev/null; then
    log "$FEED_DIR does not verify under $PINNED_ROOT; signing a new snapshot and timestamp"
    sign_online_roles || return 1
    verify_feed >/dev/null || return 1
  fi
  LAST_SEQUENCE="$(jq -er '[.signed.targets[].custom.sequence] | max // 0' \
    "$FEED_DIR/metadata/$PUBLISHED_TARGETS.targets.json")" || return 1
}

# A feed is continued whenever it can be: starting over resets its metadata
# versions, which a verifier that has seen the old ones refuses as a rollback.
# A feed that does not verify even with a new snapshot and timestamp (another
# root's, expired, cut short) starts over. Sequences do not go back with it:
# they come from the clock, so the next is still higher.
ensure_feed() {
  local new
  LAST_SEQUENCE=0
  if [ -f "$FEED_DIR/metadata/timestamp.json" ]; then
    if continue_feed; then return 0; fi
    LAST_SEQUENCE=0
    log "$FEED_DIR cannot be continued under $PINNED_ROOT; starting it over"
  fi
  new="$(dirname "$FEED_DIR")/.new.$TENANT"
  mkdir -p "$(dirname "$FEED_DIR")"
  rm -rf "$new"
  cp -R "$STACK_DIR/repo" "$new"
  rm -rf "$FEED_DIR"
  mv "$new" "$FEED_DIR"
}

choose_version() {
  SEQUENCE="$(date +%s)"
  if [ "$LAST_SEQUENCE" -ge "$SEQUENCE" ]; then SEQUENCE=$((LAST_SEQUENCE + 1)); fi
  VERSION="0.0.0-dev.$SEQUENCE"
}

# --- The release --------------------------------------------------------------

# $1 names the variable holding the ref. The manifest names first-party images
# by this registry, so an image from another one cannot be in a dev release.
resolve_image() {
  local ref="${!1:-}" pinned
  [ -n "$ref" ] || die "$1 is empty: a dev release names every image by digest"
  pinned="$(bash "$REPO_ROOT/scripts/local-images.sh" resolve "$ref")" || exit 1
  [[ $pinned == "$IMAGE_REGISTRY"/* ]] \
    || die "$1=$pinned is not in $IMAGE_REGISTRY: pass a tag in it, or a localhost/<name>:<tag> of the host podman store, which is pushed there"
  echo "$pinned"
}

resolve_images() {
  AGENT_IMAGE="$(resolve_image AGENT_IMAGE)"
  SPARK_IMAGE="$(resolve_image SPARK_IMAGE)"
  QUERY_LOG_IMAGE="$(resolve_image QUERY_LOG_IMAGE)"
  ISSUER_IMAGE="$(resolve_image ISSUER_IMAGE)"
  if [ -n "$MARIMO_IMAGE" ]; then MARIMO_IMAGE="$(resolve_image MARIMO_IMAGE)"; fi
  if [ -n "${RELEASE_VERIFIER_IMAGE:-}" ]; then
    RELEASE_VERIFIER_IMAGE="$(resolve_image RELEASE_VERIFIER_IMAGE)"
  fi
}

images_json() {
  jq -cn --arg agent "$AGENT_IMAGE" --arg spark "$SPARK_IMAGE" --arg marimo "$MARIMO_IMAGE" \
    --arg query_log "$QUERY_LOG_IMAGE" --arg issuer "$ISSUER_IMAGE" --arg verifier "${RELEASE_VERIFIER_IMAGE:-}" '
    {"allodium-agent": $agent, "spark-connect": $spark, "marimo": $marimo,
     "query-log": $query_log, "issuer": $issuer, "release-verifier": $verifier}
    | with_entries(select(.value != ""))'
}

# PREVIOUS_TAG=none: the rules about the release before this one (a Polaris
# schema change ships alone) protect customers upgrading from one published
# release to the next. No customer runs a dev release's predecessor, so there
# is nothing to compare with.
build_release() {
  log "packaging the charts as $VERSION"
  VERSION="$VERSION" AGENT_IMAGE="$AGENT_IMAGE" SPARK_IMAGE="$SPARK_IMAGE" MARIMO_IMAGE="$MARIMO_IMAGE" \
    QUERY_LOG_IMAGE="$QUERY_LOG_IMAGE" ISSUER_IMAGE="$ISSUER_IMAGE" \
    bash "$REPO_ROOT/scripts/publish-charts.sh" --package-only "$WORK/charts" >&2
  VERSION="$VERSION" CHANNEL="$CHANNEL" SEQUENCE="$SEQUENCE" \
    SOURCE_TAG="$SOURCE_TAG" SOURCE_COMMIT="$SOURCE_COMMIT" PREVIOUS_TAG=none \
    FIRST_PARTY_REGISTRY="$IMAGE_REGISTRY" \
    bash "$REPO_ROOT/scripts/release-manifest.sh" "$WORK/charts" "$WORK/release" >&2
}

sign_release() {
  mkdir -p "$FEED_DIR/charts"
  cp "$WORK/release/charts/"*.tgz "$FEED_DIR/charts/"
  release_cli add-release --repo "$FEED_DIR" --manifest "$WORK/release/release-manifest.json" \
    --expires-days "$METADATA_DAYS" --sign-key "$(key targets-1)" --sign-key "$(key targets-2)"
  release_cli root revoke --repo "$FEED_DIR" --refresh --expires-days "$METADATA_DAYS" \
    --sign-key "$(key root-1)" --sign-key "$(key root-2)"
  sign_online_roles
}

# Sets SEQUENCE and DIGEST to those of $VERSION in $1, the output of
# verify_feed, so both come from what the stack's keys signed.
read_offer() {
  local offer
  offer="$(awk -v version="$VERSION" '$1 == version { sub(/^seq=/, "", $2); sub(/^digest=/, "", $3); print $2, $3 }' <<<"$1")"
  [[ $offer =~ ^([0-9]+)\ (sha256:[0-9a-f]{64})$ ]] || return 1
  SEQUENCE="${BASH_REMATCH[1]}"
  DIGEST="${BASH_REMATCH[2]}"
}

check_release() {
  local snapshot summary signed="$SEQUENCE"
  snapshot="$(named_version timestamp.json snapshot.json)"
  named_version "$snapshot.snapshot.json" holds-index.json >/dev/null \
    || die "snapshot $snapshot in $FEED_DIR lists no holds-index.json, so the verifier would refuse the feed"
  named_version "$snapshot.snapshot.json" revocations.json >/dev/null \
    || die "snapshot $snapshot in $FEED_DIR lists no revocations.json, so the verifier would refuse the feed"
  summary="$(verify_feed)" || die "the feed in $FEED_DIR does not verify under $PINNED_ROOT"
  read_offer "$summary" && [ "$SEQUENCE" = "$signed" ] \
    || die "the feed in $FEED_DIR verifies but does not offer $VERSION with sequence $signed"
  echo "$summary" >&2
}

# --- The feed server ----------------------------------------------------------

start_server() {
  log "starting $SERVER"
  podman run -d --name "$SERVER" --network "$SERVER_NETWORK" -v "$FEED_ROOT:/srv:ro" \
    "$SERVER_IMAGE" httpd -f -p "$SERVER_PORT" -h /srv </dev/null >&2 \
    || die "cannot start $SERVER on the podman network $SERVER_NETWORK, which the kind cluster creates"
}

remove_server() { podman rm -f "$SERVER" </dev/null >/dev/null; }

server_state() {
  podman container inspect -f '{{.State.Running}}' "$SERVER" </dev/null 2>/dev/null || echo absent
}

server_mounts_feeds() {
  local source
  source="$(podman container inspect -f '{{range .Mounts}}{{.Source}}{{end}}' "$SERVER" </dev/null)"
  [ "$source" = "$FEED_ROOT" ]
}

server_serves_feed() {
  local _
  for _ in 1 2 3 4 5; do
    if podman exec "$SERVER" wget -q -O - "http://127.0.0.1:$SERVER_PORT/$FEED_PATH/metadata/timestamp.json" </dev/null 2>/dev/null \
      | cmp -s - "$FEED_DIR/metadata/timestamp.json"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# A container whose directory was deleted and made again keeps its mount of the
# deleted one, which inspect does not show, so what it serves is checked too.
ensure_server() {
  local state
  state="$(server_state)"
  if [ "$state" != absent ] && ! server_mounts_feeds; then
    remove_server
    state=absent
  fi
  case "$state" in
    true) ;;
    absent) start_server ;;
    *) podman start "$SERVER" </dev/null >&2 ;;
  esac
  if ! server_serves_feed; then
    remove_server
    start_server
    server_serves_feed || die "$SERVER does not serve $FEED_DIR. Check: podman logs $SERVER"
  fi
}

server_ip() {
  local ip
  ip="$(podman container inspect -f "{{(index .NetworkSettings.Networks \"$SERVER_NETWORK\").IPAddress}}" "$SERVER" </dev/null)"
  [[ $ip =~ ^[0-9]+(\.[0-9]+){3}$ ]] || die "$SERVER has no IPv4 address on the podman network $SERVER_NETWORK"
  echo "$ip"
}

# --- Subcommands --------------------------------------------------------------

write_release_env() {
  local ip name
  ip="$(server_ip)"
  FEED_URL="http://$SERVER.dns.podman:$SERVER_PORT/$FEED_PATH"
  # shellcheck disable=SC2034 # written by name below
  FEED_CIDRS="$ip/32"
  mkdir -p "$(dirname "$RELEASE_ENV")"
  for name in TENANT KUBE_CONTEXT VERSION SEQUENCE DIGEST FEED_URL FEED_CIDRS PINNED_ROOT SOURCE_COMMIT SOURCE_TAG IMAGES; do
    printf '%s=%q\n' "$name" "${!name}"
  done >"$RELEASE_ENV.new"
  mv "$RELEASE_ENV.new" "$RELEASE_ENV"
}

cmd_publish() {
  : "${SOURCE_TAG:?SOURCE_TAG not set}"
  : "${MARIMO_IMAGE?MARIMO_IMAGE not set: set it empty to offer no marimo}"
  need go git helm yq jq podman
  resolve_images
  SOURCE_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
  build_release_cli
  ensure_stack
  ensure_feed
  choose_version
  build_release
  sign_release
  check_release
  ensure_server
  IMAGES="$(images_json)"
  write_release_env
  echo "Published dev release $VERSION for tenant $TENANT at $FEED_URL"
}

# Changes nothing in the feed, so a tenant can be pointed at exactly what it
# was offered before. What the release was built from is left out, because the
# feed does not say, and so record refuses it.
cmd_serve() {
  local summary
  : "${VERSION:?VERSION not set}"
  need go podman
  [ -f "$PINNED_ROOT" ] || die "there is no dev root at $PINNED_ROOT, so nothing can show that a release is this stack's"
  [ -f "$FEED_DIR/metadata/timestamp.json" ] || die "there is no feed for tenant $TENANT in $FEED_DIR"
  build_release_cli
  summary="$(verify_feed)" || die "the feed in $FEED_DIR does not verify under $PINNED_ROOT"
  read_offer "$summary" || die "the feed in $FEED_DIR verifies but does not offer $VERSION"
  ensure_server
  IMAGES="" SOURCE_TAG="" SOURCE_COMMIT=""
  write_release_env
  echo "Serving dev release $VERSION to tenant $TENANT at $FEED_URL"
}

tenant_kubectl() { kubectl --context "$KUBE_CONTEXT" -n "tenant-$TENANT-updater" "$@"; }
get_release() { tenant_kubectl get "releases.lakehouse.allodium.dev/$1" --ignore-not-found -o json; }
get_platform_state() { tenant_kubectl get platformstates.lakehouse.allodium.dev/platform --ignore-not-found -o json; }

is_applied() {
  jq -e --arg version "$VERSION" --argjson sequence "$SEQUENCE" '
    .status.applied.version == $version and .status.applied.sequence == $sequence' <<<"${1:-null}" >/dev/null
}

# SOURCE_TAG is what the caller deploys by default, but any image can be
# overridden beside it, so the registry decides whether the agent is that build.
agent_is_build_at_source_tag() {
  local agent build
  agent="$(jq -er '."allodium-agent"' <<<"$IMAGES")" || return 1
  build="$(bash "$REPO_ROOT/scripts/local-images.sh" resolve "$IMAGE_REGISTRY/allodium-agent:$SOURCE_TAG" 2>/dev/null)" || return 1
  [ "$agent" = "$build" ]
}

# Pods run images by digest, which names no commit, so this is how a tool finds
# out which commit a tenant's agent runs. A key is empty when that is not known:
# sourceTag when the agent is not shown to be the build at SOURCE_TAG, and
# sourceCommit also when that tag is not this checkout's clean HEAD.
#
# The record is taken for a description of what runs, so it is written only once
# the updater has installed the release. Until then, and when an upgrade fails
# and is rolled back, the record of the release before it stays and stays true.
cmd_record() {
  local tag="" commit="" state
  need jq kubectl
  load_release_env
  [ -n "$IMAGES" ] || die "$RELEASE_ENV names a release that was only served, not published, so what it was built from is not known"
  state="$(get_platform_state)" || die "cannot read the PlatformState in namespace tenant-$TENANT-updater"
  is_applied "$state" || die "$VERSION is not the release that tenant $TENANT runs, so it is not recorded as that"
  if agent_is_build_at_source_tag; then
    tag="$SOURCE_TAG"
    if [[ $SOURCE_COMMIT == "$tag"* ]]; then commit="$SOURCE_COMMIT"; fi
  else
    log "cannot confirm that the agent is the build at IMAGE_TAG $SOURCE_TAG in the local registry, so no source tag is recorded for it"
  fi
  jq -n --arg version "$VERSION" --arg sequence "$SEQUENCE" --arg commit "$commit" \
    --arg tag "$tag" --arg images "$IMAGES" '
    {apiVersion: "v1", kind: "ConfigMap", metadata: {name: "dev-release"},
     data: {version: $version, sequence: $sequence, sourceCommit: $commit, sourceTag: $tag, images: $images}}' \
    | tenant_kubectl apply -f - >&2
}

last_checked() { jq -r '.status.lastCheckedAt // ""' <<<"${1:-null}"; }

# The updater has nothing left to do: the release is applied and no changed
# settings are being rolled out.
is_at_rest() { is_applied "$1" && jq -e '.status.phase == "Idle" and .status.operation == null' <<<"$1" >/dev/null; }

# What it refuses or failed on is the awaited release, or everything.
is_stuck() {
  jq -e --arg version "$VERSION" '
    (.status.phase == "Blocked" or .status.phase == "Failed")
    and (.status.target.version // $version) == $version' <<<"${1:-null}" >/dev/null
}

condition_of() {
  jq -r 'if .status.phase == null then "the updater has not reported a state yet"
    else "\(.status.phase) reason=\(.status.reason // "none") target=\(.status.target.version // "none")" end' <<<"${1:-null}"
}

# $1: the Release, or nothing.
gate_of() {
  jq -r 'if (.status.gate.waitingFor // []) == [] then empty
    else ", \(.metadata.name) waits for \(.status.gate.waitingFor | join(", "))" end' <<<"${1:-null}"
}

# $1: the Release. It is the awaited one, verified, and held up for approval.
waits_for_approval() {
  jq -e --arg version "$VERSION" --argjson sequence "$SEQUENCE" '
    .status.verified == true and .status.version == $version and .status.sequence == $sequence
    and ((.status.gate.waitingFor // []) | index("approval") != null)' <<<"${1:-null}" >/dev/null
}

# The name is not one that allodium-release approve or the documentation gives,
# so it never takes the place of an approval a person made or wants to make.
approval_of() {
  jq '{apiVersion: "lakehouse.allodium.dev/v1alpha1", kind: "ReleaseApproval",
    metadata: {name: "up-tenant-\(.status.version)"},
    spec: {version: .status.version, digest: .status.digest,
      pinnedRootFingerprint: .status.pinnedRootFingerprint, reason: "make up-tenant"}}' <<<"$1"
}

# A release with a migration that cannot be undone waits for an approval under
# every policy. Whoever runs await chose exactly this release, so that choice is
# the approval, but only of the manifest this stack signed: anything else under
# its version is not what they chose.
#
# $1: the Release. An approval that cannot be created is tried again on the next
# round, and its error is said once.
approve_release() {
  local digest error
  digest="$(jq -r '.status.digest // "none"' <<<"$1")"
  [ "$digest" = "${DIGEST:-}" ] \
    || die "not approving $VERSION: the updater verified digest $digest, but the release this stack signed has ${DIGEST:-none on record}"
  if error="$(approval_of "$1" | tenant_kubectl apply -f - 2>&1 >/dev/null)"; then
    APPROVED=1
    log "approved $VERSION ($DIGEST) with ReleaseApproval up-tenant-$VERSION, because it needs an approval and make up-tenant was run for it"
  elif [ "$error" != "$APPROVAL_ERROR" ]; then
    APPROVAL_ERROR="$error"
    log "cannot approve $VERSION yet: $error"
  fi
}

describe_platform_state() {
  jq -r '"  PlatformState platform: phase=\(.status.phase // "none") reason=\(.status.reason // "none")",
    "    message: \(.status.message // "none")",
    "    target: \(.status.target.version // "none")",
    "    applied: \(.status.applied.version // "none")",
    (.status.operation | select(. != null) | "    operation: \(.trigger) of \(.version), at step \(.stepName // "none")")' <<<"${1:-null}" >&2
}

describe_release() {
  jq -r '"  \(.metadata.name): phase=\(.status.phase // "none") verified=\(.status.verified // false) lastCheckedAt=\(.status.lastCheckedAt // "never")",
    "    reason: \(.status.reason // "none")",
    "    message: \(.status.message // "none")",
    "    waiting for: \(.status.gate.waitingFor // [] | if length == 0 then "nothing" else join(", ") end)",
    (.status.warnings[]? | "    warning: \(.reason): \(.detail // "")"),
    (.status.checks[]? | select(.status == "failed") | "    failed check: \(.name): \(.reason // "") \(.detail // "")")' <<<"$1" >&2
}

report_release_verdicts() {
  local name release
  for name in "release-$VERSION" "feed-$CHANNEL"; do
    if ! release="$(get_release "$name")"; then
      log "cannot read Release $name"
    elif [ -n "$release" ]; then
      describe_release "$release"
    else
      echo "  $name: no such Release in namespace tenant-$TENANT-updater" >&2
    fi
  done
}

load_release_env() {
  local wanted="$KUBE_CONTEXT/$TENANT"
  [ -f "$RELEASE_ENV" ] || die "$RELEASE_ENV not found: run publish first"
  # shellcheck disable=SC1090 # written by write_release_env
  . "$RELEASE_ENV"
  [ "$KUBE_CONTEXT/$TENANT" = "$wanted" ] \
    || die "$RELEASE_ENV is the release of $KUBE_CONTEXT/$TENANT, not of $wanted: publish it again"
}

# A status may predate the settings the last terraform apply changed, and the
# release that is applied may be about to be rolled out again with them. So only
# a reconcile that began after this did counts. The change in lastCheckedAt
# shows that, not its distance from this host's clock: the podman VM's clock
# drifts.
cmd_await() {
  local timeout="${DEV_RELEASE_TIMEOUT:-1500}" settle="${DEV_RELEASE_SETTLE:-120}"
  local state latest release before now seen="" since=0 outcome=""
  APPROVED="" APPROVAL_ERROR=""
  [[ $timeout =~ ^[0-9]+$ ]] || die "DEV_RELEASE_TIMEOUT must be a number of seconds, got '$timeout'"
  [[ $settle =~ ^[0-9]+$ ]] || die "DEV_RELEASE_SETTLE must be a number of seconds, got '$settle'"
  need jq kubectl
  load_release_env
  state="$(get_platform_state)" || die "cannot read the PlatformState in namespace tenant-$TENANT-updater"
  before="$(last_checked "$state")"
  log "waiting up to ${timeout}s for tenant $TENANT's updater to install $VERSION"
  SECONDS=0
  while [ "$SECONDS" -lt "$timeout" ]; do
    if latest="$(get_platform_state 2>/dev/null)"; then state="$latest"; fi
    if is_at_rest "$state" && [ "$(last_checked "$state")" != "$before" ]; then
      jq -r '"Dev release \(.status.applied.version) is installed: sequence=\(.status.applied.sequence) phase=\(.status.phase) previous=\(.status.previousApplied.version // "none")"' <<<"$state"
      return 0
    fi
    release="$(get_release "release-$VERSION" 2>/dev/null)" || release=""
    now="$(condition_of "$state")$(gate_of "$release")"
    if [ "$now" != "$seen" ]; then
      log "$now"
      seen="$now"
      since="$SECONDS"
    fi
    if [ -z "$APPROVED" ] && waits_for_approval "$release"; then approve_release "$release"; fi
    if is_stuck "$state" && [ $((SECONDS - since)) -ge "$settle" ]; then
      outcome="did not install $VERSION, and has stood still for ${settle}s"
      break
    fi
    sleep 2
  done
  log "tenant $TENANT's updater ${outcome:-did not install $VERSION within ${timeout}s}:"
  describe_platform_state "$state"
  report_release_verdicts
  exit 1
}

feeds_left() { [ -n "$(find "$FEED_ROOT" -mindepth 2 -maxdepth 2 -type d ! -name '.*')" ]; }

# Keeps the stack's root and keys: its other tenants' updaters pin that root.
cmd_remove() {
  [ -d "$FEED_ROOT" ] || return 0
  rm -rf "$FEED_DIR" "$(dirname "$FEED_DIR")/.new.$TENANT"
  if feeds_left; then return 0; fi
  need podman
  if [ "$(server_state)" != absent ]; then
    log "no feeds left; removing $SERVER"
    remove_server
  fi
}

[ $# -eq 1 ] || usage
command="$1"
case "$command" in publish|serve|await|record|remove) ;; *) usage ;; esac

: "${TENANT:?TENANT not set}"
KUBE_CONTEXT="${KUBE_CONTEXT:-kind-allodium}"
is_tenant "$TENANT" || die "TENANT '$TENANT' must be 1-48 characters of a-z, 0-9 and '-', starting and ending with a letter or digit"
if ! is_kind_context "$KUBE_CONTEXT"; then
  # publish refuses such a context, so it has no feed to remove.
  if [ "$command" = remove ]; then exit 0; fi
  die "KUBE_CONTEXT '$KUBE_CONTEXT' is not a kind cluster's: only its pods reach the feed, on the podman network $SERVER_NETWORK"
fi

STATE_ROOT="${XDG_STATE_HOME:-$HOME/.local/state}/allodium"
STACK_DIR="$STATE_ROOT/dev-release/$KUBE_CONTEXT"
PINNED_ROOT="$STACK_DIR/repo/metadata/1.root.json"
FEED_ROOT="$STATE_ROOT/dev-feed"
FEED_PATH="$KUBE_CONTEXT/$TENANT"
FEED_DIR="$FEED_ROOT/$FEED_PATH"

WORK="$(mktemp -d)"
STACK_NEW=""
trap 'rm -rf "$WORK" ${STACK_NEW:+"$STACK_NEW"}' EXIT

"cmd_$command"
