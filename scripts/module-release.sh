#!/usr/bin/env bash
# module-release.sh — pack the data-plane Terraform module of a release, and
# check the archive.
#
# In git the module states no version and no updater image
# (terraform/modules/data-plane/files/release.json), because the image's digest
# exists only once the tagged commit is built. `pack` writes both into a copy
# of the tag's module and archives it; that archive is the published module.
#
# Usage:
#   VERSION=<x.y.z> scripts/module-release.sh check-version
#   scripts/module-release.sh check-unstamped [<treeish>]
#   VERSION=<x.y.z> UPDATER_IMAGE=<repo>@sha256:<hex> \
#     scripts/module-release.sh pack <treeish> <out.tar.gz>
#   VERSION=<x.y.z> UPDATER_IMAGE=<repo>@sha256:<hex> \
#     scripts/module-release.sh check <archive.tar.gz> <treeish>
#   scripts/module-release.sh --self-test
#
#   check-version    VERSION is a semantic version without a leading v or build
#                    metadata.
#   check-unstamped  the module in <treeish> (default: HEAD) states neither, or
#                    every checkout would claim to be that release.
#   pack             built from git objects, never from the working directory.
#                    The same inputs give the same bytes. The module's files
#                    are at the root of the archive.
#   check            the archive is <treeish>'s module and nothing else, stamped
#                    with exactly VERSION and UPDATER_IMAGE, and a plan of it
#                    runs that image and records that version. Pass the values
#                    from the tag and the image build, not from pack. The last
#                    line on stdout is the archive's digest, sha256:<hex>.
#   --self-test      all of the above on the working tree's module, untracked
#                    files included, and that each refuses what it exists to
#                    refuse.
#
# TF_PLUGIN_CACHE_DIR is honoured. Runs in a temp dir: the working tree, the
# index and the refs are left alone.

set -euo pipefail

export LC_ALL=C

# A git hook points these at its own repository and index.
while IFS= read -r git_var; do
  unset "$git_var"
done < <(git rev-parse --local-env-vars)

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SELF="$REPO/scripts/module-release.sh"
MODULE_PATH="terraform/modules/data-plane"
STAMP_PATH="files/release.json"
ZERO_DIGEST="sha256:0000000000000000000000000000000000000000000000000000000000000000"

NUMERIC='(0|[1-9][0-9]*)'
PRERELEASE_ID='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
VERSION_RE="^${NUMERIC}\.${NUMERIC}\.${NUMERIC}(-${PRERELEASE_ID}(\.${PRERELEASE_ID})*)?$"
IMAGE_RE='^[^@[:space:]]+@sha256:[0-9a-f]{64}$'

work=""
trap '[ -z "$work" ] || rm -rf "$work"' EXIT

usage() {
  sed -n '/^# Usage:/,/^#   scripts\/module-release.sh --self-test/p' "$SELF" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

fail() {
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    printf '::error::module-release: %s\n' "$*" >&2
  else
    printf 'module-release: FAIL  %s\n' "$*" >&2
  fi
  exit 1
}

pass() {
  printf 'module-release: PASS  %s\n' "$*"
}

repo_git() {
  git -C "$REPO" "$@"
}

require_version() {
  [[ "${VERSION:-}" =~ $VERSION_RE ]] ||
    fail "VERSION \"${VERSION:-}\" is not a semantic version such as 1.4.2 or 1.5.0-rc.1 (no leading v, no build metadata)"
}

require_updater_image() {
  [[ "${UPDATER_IMAGE:-}" =~ $IMAGE_RE ]] ||
    fail "UPDATER_IMAGE \"${UPDATER_IMAGE:-}\" is not pinned by digest (<repository>@sha256:<64 lowercase hex>)"
  [[ "$UPDATER_IMAGE" != localhost[:/]* ]] ||
    fail "UPDATER_IMAGE \"$UPDATER_IMAGE\" is a localhost image, which no customer can pull"
  [ "${UPDATER_IMAGE##*@}" != "$ZERO_DIGEST" ] ||
    fail "UPDATER_IMAGE \"$UPDATER_IMAGE\" has the all-zeros placeholder digest"
}

# module_tree <treeish>: the id of the module's tree in it.
module_tree() {
  repo_git rev-parse --verify --quiet "$1:$MODULE_PATH" || fail "no $MODULE_PATH in $1"
}

require_unstamped() {
  local tree="$1" name="$2" stamp
  stamp="$(repo_git cat-file blob "$tree:$STAMP_PATH" 2>/dev/null)" ||
    fail "no $MODULE_PATH/$STAMP_PATH in $name"
  jq -es 'length == 1 and .[0] == {version: null, updater_image: null}' <<<"$stamp" >/dev/null 2>&1 ||
    fail "$MODULE_PATH/$STAMP_PATH in $name is already stamped: in git, version and updater_image must both be null and nothing else set"
}

# archive_module <module tree> <release.json> <out.tar.gz>
archive_module() {
  local tree="$1" stamp="$2" out="$3" index blob stamped commit
  index="$(mktemp -d "$work/index.XXXXXX")/index"
  blob="$(repo_git hash-object -w --no-filters "$stamp")"
  GIT_INDEX_FILE="$index" repo_git read-tree "$tree"
  GIT_INDEX_FILE="$index" repo_git update-index --add --cacheinfo "100644,$blob,$STAMP_PATH"
  stamped="$(GIT_INDEX_FILE="$index" repo_git write-tree)"
  # git archive dates the files by the commit and records its id, so a fixed
  # identity and date are what make the bytes repeatable.
  commit="$(GIT_AUTHOR_NAME=allodium GIT_AUTHOR_EMAIL=release@allodium.invalid GIT_AUTHOR_DATE='946684800 +0000' \
    GIT_COMMITTER_NAME=allodium GIT_COMMITTER_EMAIL=release@allodium.invalid GIT_COMMITTER_DATE='946684800 +0000' \
    repo_git commit-tree "$stamped" -m 'Allodium data-plane module' </dev/null)"
  repo_git -c tar.umask=0022 archive --format=tar "$commit" | gzip -n >"$out"
}

pack() {
  local treeish="$1" out="$2" tree
  require_version
  require_updater_image
  tree="$(module_tree "$treeish")"
  require_unstamped "$tree" "$treeish"
  work="$(mktemp -d)"
  jq -n --arg version "$VERSION" --arg updater_image "$UPDATER_IMAGE" '$ARGS.named' >"$work/release.json"
  archive_module "$tree" "$work/release.json" "$out"
  pass "packed $VERSION with $UPDATER_IMAGE"
}

# check_contents <archive> <module tree> <unpack dir>: every file but the stamp
# is the tree's, and there is no other.
check_contents() {
  local archive="$1" tree="$2" dir="$3" meta path mode _type id
  tar -tzf "$archive" | sed 's,/$,,' | sort >"$work/have.txt" || fail "cannot read $archive"
  repo_git ls-tree -r -t --name-only "$tree" | sort >"$work/want.txt"
  diff -u "$work/want.txt" "$work/have.txt" >&2 ||
    fail "the archive does not hold the same files as the tagged module"

  mkdir "$dir"
  tar -xzf "$archive" -C "$dir"
  while IFS=$'\t' read -r meta path; do
    read -r mode _type id <<<"$meta"
    { [ -f "$dir/$path" ] && [ ! -L "$dir/$path" ]; } || fail "$path in the archive is not a regular file"
    case "$mode" in
      100644) [ ! -x "$dir/$path" ] || fail "$path is executable in the archive and not in the tagged module" ;;
      100755) [ -x "$dir/$path" ] || fail "$path is not executable in the archive, but is in the tagged module" ;;
      *) fail "$path has mode $mode in the tagged module; only regular files can be released" ;;
    esac
    [ "$path" != "$STAMP_PATH" ] || continue
    [ "$(repo_git hash-object --no-filters "$dir/$path")" = "$id" ] ||
      fail "$path in the archive differs from the tagged module"
  done < <(repo_git ls-tree -r "$tree")
}

check_stamp() {
  local stamp="$1"
  jq -es 'length == 1 and (.[0] | type == "object" and (keys == ["updater_image", "version"]))' "$stamp" >/dev/null 2>&1 ||
    fail "$STAMP_PATH must hold exactly version and updater_image: $(cat "$stamp")"
  jq -e --arg want "$VERSION" '.version == $want' "$stamp" >/dev/null ||
    fail "$STAMP_PATH states version $(jq -c .version "$stamp"), want \"$VERSION\""
  jq -e --arg want "$UPDATER_IMAGE" '.updater_image == $want' "$stamp" >/dev/null ||
    fail "$STAMP_PATH states updater_image $(jq -c .updater_image "$stamp"), want \"$UPDATER_IMAGE\""
}

# plan_module <module dir> [updater_image]: plans install-config and the
# updater containers' image, into $work/plan/plan.json. Returns 1 when
# terraform refuses the plan, with its output in $work/plan/plan.txt.
plan_module() {
  local dir="$1" updater_line="" root="$work/plan" image
  [ $# -lt 2 ] || updater_line="updater_image = \"$2\""
  rm -rf "$root/module"
  mkdir -p "$root/module"
  cp -R "$dir/." "$root/module/"

  # install-config states the schema revisions of the cluster's CRDs, and the
  # plan has no cluster to read them from.
  cat >"$root/module/cluster_override.tf" <<'EOF'
locals {
  installed_crd_revisions = {}
}
EOF
  # The updater's workloads can't be planned without a cluster, so the
  # expression of their image is repeated in a resource that needs none. The
  # namespace admits one digest, so all of them have to share it.
  image="$(sed -n 's/^ *image *= *//p' "$root"/module/*.tf | sort -u)"
  if [ -z "$image" ] || [[ "$image" == *$'\n'* ]]; then
    fail "want one image expression in all of the module's containers, found: ${image:-none}"
  fi
  cat >"$root/module/check_updater_image.tf" <<EOF
resource "terraform_data" "check_updater_image" {
  input = $image
}
EOF

  cat >"$root/main.tf" <<EOF
terraform {
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.27"
    }
  }
}

provider "kubernetes" {
  host = "https://127.0.0.1:1"
}

module "data_plane" {
  source = "./module"

  # Not the module's version, so that a module_version taken from it shows.
  release_version        = "0.0.0-platform"
  updater_pinned_root    = jsonencode({ signed = { _type = "root" } })
  updater_feed_url       = "https://releases.example.com"
  updater_feed_cidrs     = ["10.0.0.0/8"]
  s3_endpoint            = "https://s3.example.com"
  s3_access_key          = "ak"
  s3_secret_key          = "sk"
  s3_bucket              = "bucket"
  object_store_cidrs     = ["10.0.0.0/8"]
  postgres_password      = "pw"
  control_plane_endpoint = "cp.example.com:443"
  control_plane_cidrs    = ["10.0.0.0/8"]
  api_server_cidrs       = ["10.0.0.0/8"]
  workspace_id           = "ws-0000000000"
  enrollment_token       = "tok"
  jwt_audience           = "aud"
  dataplane_domain       = "dp.example.com"
  tools_domain           = "tools.example.net"
  workspace_origin       = "https://app.example.com"
  tls                    = { secret_name = "tls" }
  $updater_line
}
EOF

  if [ ! -d "$root/.terraform" ]; then
    [ -z "${TF_PLUGIN_CACHE_DIR:-}" ] || mkdir -p "$TF_PLUGIN_CACHE_DIR"
    terraform -chdir="$root" init -backend=false -input=false -no-color >"$root/init.txt" 2>&1 || {
      cat "$root/init.txt" >&2
      fail "terraform init of the module"
    }
  fi
  terraform -chdir="$root" plan -refresh=false -input=false -no-color -out="$root/plan.bin" \
    -target=module.data_plane.kubernetes_config_map.install_config \
    -target=module.data_plane.terraform_data.check_updater_image >"$root/plan.txt" 2>&1 || return 1
  terraform -chdir="$root" show -json "$root/plan.bin" >"$root/plan.json" || fail "terraform show"
}

planned_image() {
  jq -r '.planned_values | [.. | objects | select(.type? == "terraform_data" and .name? == "check_updater_image") | .values.input]
    | if length == 1 then .[0] else "\(length) planned images" end' "$work/plan/plan.json"
}

# The planned install-config's module_version as JSON, or "absent".
planned_module_version() {
  jq -r '.planned_values | [.. | objects | select(.type? == "kubernetes_config_map" and .name? == "install_config") | .values.data]
    | if length != 1 then "\(length) planned install-configs"
      elif .[0] | has("module_version") then .[0].module_version | tojson
      else "absent" end' "$work/plan/plan.json"
}

check() {
  local archive="$1" treeish="$2" tree got
  require_version
  require_updater_image
  [ -f "$archive" ] || fail "no archive $archive"
  tree="$(module_tree "$treeish")"
  work="$(mktemp -d)"
  check_contents "$archive" "$tree" "$work/unpacked"
  pass "the archive is the module of $treeish"
  check_stamp "$work/unpacked/$STAMP_PATH"
  pass "$STAMP_PATH states $VERSION and $UPDATER_IMAGE"

  plan_module "$work/unpacked" || {
    cat "$work/plan/plan.txt" >&2
    fail "terraform plan of the archive's module"
  }
  got="$(planned_image)"
  [ "$got" = "$UPDATER_IMAGE" ] || fail "the planned updater runs ${got:-no image}, want $UPDATER_IMAGE"
  pass "a plan runs the updater from that image"
  got="$(planned_module_version)"
  [ "$got" = "\"$VERSION\"" ] || fail "the planned install-config has module_version $got, want \"$VERSION\""
  pass "a plan records module_version $VERSION in install-config"
  printf 'sha256:%s\n' "$(shasum -a 256 <"$archive" | cut -d' ' -f1)"
}

# --- self-test ---------------------------------------------------------------

# tree_with <treeish> <path in the repo> <file>: that tree with the file put there.
tree_with() {
  local index blob
  index="$(mktemp -d "$work/index.XXXXXX")/index"
  blob="$(repo_git hash-object -w --no-filters "$3")"
  GIT_INDEX_FILE="$index" repo_git read-tree "$1"
  GIT_INDEX_FILE="$index" repo_git update-index --add --cacheinfo "100644,$blob,$2"
  GIT_INDEX_FILE="$index" repo_git write-tree
}

# refuses <case> <message> <command...>
refuses() {
  local name="$1" want="$2" out status=0
  shift 2
  out="$(GITHUB_ACTIONS=false "$@" 2>&1)" || status=$?
  if [ "$status" -ne 1 ] || [[ "$out" != *"$want"* ]]; then
    printf '%s\n' "$out" | sed 's/^/  | /' >&2
    fail "self-test: $name: exit $status, want 1 with \"$want\""
  fi
  pass "refuses $name"
}

self_test() {
  local good_version="1.2.3-rc.1" digest image other_image index tree module stamped tampered extra flat
  digest="sha256:$(printf 'ab%.0s' {1..32})"
  image="registry.example.com/release-verifier@$digest"
  other_image="registry.example.com/release-verifier@sha256:$(printf 'cd%.0s' {1..32})"
  work="$(mktemp -d)"

  index="$work/worktree-index"
  GIT_INDEX_FILE="$index" repo_git read-tree HEAD
  GIT_INDEX_FILE="$index" repo_git add -A -- "$MODULE_PATH"
  tree="$(GIT_INDEX_FILE="$index" repo_git write-tree)"
  module="$(module_tree "$tree")"

  "$SELF" check-unstamped "$tree"

  VERSION="$good_version" UPDATER_IMAGE="$image" "$SELF" pack "$tree" "$work/good.tar.gz"
  VERSION="$good_version" UPDATER_IMAGE="$image" "$SELF" pack "$tree" "$work/again.tar.gz" >/dev/null
  cmp "$work/good.tar.gz" "$work/again.tar.gz" || fail "self-test: two packs of one tree differ"
  pass "two packs of one tree are the same bytes"

  VERSION="$good_version" UPDATER_IMAGE="$image" "$SELF" check "$work/good.tar.gz" "$tree" >"$work/check.txt" ||
    fail "self-test: check refuses the archive pack made"
  cat "$work/check.txt"
  [ "$(tail -n1 "$work/check.txt")" = "sha256:$(shasum -a 256 <"$work/good.tar.gz" | cut -d' ' -f1)" ] ||
    fail "self-test: check does not end with the archive's digest"

  refuses "an archive with another image's digest" "states updater_image \"$image\", want \"$other_image\"" \
    env VERSION="$good_version" UPDATER_IMAGE="$other_image" "$SELF" check "$work/good.tar.gz" "$tree"
  refuses "an archive with another version" "states version \"$good_version\", want \"1.2.4\"" \
    env VERSION=1.2.4 UPDATER_IMAGE="$image" "$SELF" check "$work/good.tar.gz" "$tree"

  repo_git cat-file blob "$module:outputs.tf" >"$work/outputs.tf"
  echo '# changed' >>"$work/outputs.tf"
  tampered="$(tree_with "$tree" "$MODULE_PATH/outputs.tf" "$work/outputs.tf")"
  VERSION="$good_version" UPDATER_IMAGE="$image" "$SELF" pack "$tampered" "$work/changed.tar.gz" >/dev/null
  refuses "an archive with a changed file" "outputs.tf in the archive differs from the tagged module" \
    env VERSION="$good_version" UPDATER_IMAGE="$image" "$SELF" check "$work/changed.tar.gz" "$tree"

  extra="$(tree_with "$tree" "$MODULE_PATH/extra.tf" "$work/outputs.tf")"
  VERSION="$good_version" UPDATER_IMAGE="$image" "$SELF" pack "$extra" "$work/extra.tar.gz" >/dev/null
  refuses "an archive with an extra file" "+extra.tf" \
    env VERSION="$good_version" UPDATER_IMAGE="$image" "$SELF" check "$work/extra.tar.gz" "$tree"

  jq -n --arg version "$good_version" '{version: $version, updater_image: null}' >"$work/half.json"
  archive_module "$module" "$work/half.json" "$work/half.tar.gz"
  refuses "an archive with a half-stamped release.json" "states updater_image null, want \"$image\"" \
    env VERSION="$good_version" UPDATER_IMAGE="$image" "$SELF" check "$work/half.tar.gz" "$tree"

  refuses "to pack an all-zeros digest" "has the all-zeros placeholder digest" \
    env VERSION="$good_version" UPDATER_IMAGE="registry.example.com/release-verifier@$ZERO_DIGEST" \
    "$SELF" pack "$tree" "$work/refused.tar.gz"
  refuses "to pack a localhost image" "is a localhost image" \
    env VERSION="$good_version" UPDATER_IMAGE="localhost/release-verifier@$digest" \
    "$SELF" pack "$tree" "$work/refused.tar.gz"
  refuses "to pack a version with a leading v" "VERSION \"v1.2.3\" is not a semantic version" \
    env VERSION=v1.2.3 UPDATER_IMAGE="$image" "$SELF" pack "$tree" "$work/refused.tar.gz"
  jq -n --arg version "$good_version" --arg updater_image "$image" '$ARGS.named' >"$work/stamped.json"
  stamped="$(tree_with "$tree" "$MODULE_PATH/$STAMP_PATH" "$work/stamped.json")"
  refuses "to pack a module already stamped in git" "is already stamped" \
    env VERSION="$good_version" UPDATER_IMAGE="$image" "$SELF" pack "$stamped" "$work/refused.tar.gz"

  mkdir "$work/unstamped" "$work/half"
  repo_git archive --format=tar "$module" | tar -xf - -C "$work/unstamped"
  if plan_module "$work/unstamped"; then
    fail "self-test: a module that is not a release plans without updater_image"
  fi
  # Terraform wraps its messages.
  flat="$(tr '\n' ' ' <"$work/plan/plan.txt" | tr -s ' ')"
  [[ "$flat" == *"This copy of the module is not a published release, so it names no updater image."* ]] || {
    cat "$work/plan/plan.txt" >&2
    fail "self-test: the plan without updater_image failed for another reason"
  }
  pass "a module that is not a release refuses to plan without updater_image"

  plan_module "$work/unstamped" "$image" || {
    cat "$work/plan/plan.txt" >&2
    fail "self-test: a module that is not a release does not plan with updater_image"
  }
  [ "$(planned_image)" = "$image" ] || fail "self-test: updater_image is set and the planned updater runs $(planned_image)"
  [ "$(planned_module_version)" = absent ] ||
    fail "self-test: a module that is not a release records module_version $(planned_module_version)"
  pass "with updater_image it plans, and records no module_version"

  tar -xzf "$work/half.tar.gz" -C "$work/half"
  if plan_module "$work/half" "$image"; then
    fail "self-test: a half-stamped module plans"
  fi
  flat="$(tr '\n' ' ' <"$work/plan/plan.txt" | tr -s ' ')"
  [[ "$flat" == *"files/release.json must set version and updater_image together, or neither."* ]] || {
    cat "$work/plan/plan.txt" >&2
    fail "self-test: the plan of a half-stamped module failed for another reason"
  }
  pass "a half-stamped module refuses to plan"

  # An override must not hide which release the module is.
  tar -xzf "$work/good.tar.gz" -C "$work/half"
  plan_module "$work/half" "$other_image" || {
    cat "$work/plan/plan.txt" >&2
    fail "self-test: a released module does not plan with updater_image"
  }
  [ "$(planned_image)" = "$other_image" ] || fail "self-test: updater_image does not override a released module's image"
  [ "$(planned_module_version)" = "\"$good_version\"" ] ||
    fail "self-test: a released module with updater_image records module_version $(planned_module_version)"
  pass "a released module with updater_image runs it, and still records module_version"
}

case "${1:-}" in
  check-version)
    [ $# -eq 1 ] || usage
    require_version
    pass "$VERSION is a release version"
    ;;
  check-unstamped)
    [ $# -le 2 ] || usage
    tree="$(module_tree "${2:-HEAD}")"
    require_unstamped "$tree" "${2:-HEAD}"
    pass "$MODULE_PATH/$STAMP_PATH in ${2:-HEAD} states no version and no updater image"
    ;;
  pack)
    [ $# -eq 3 ] || usage
    pack "$2" "$3"
    ;;
  check)
    [ $# -eq 3 ] || usage
    check "$2" "$3"
    ;;
  --self-test)
    [ $# -eq 1 ] || usage
    self_test
    ;;
  *) usage ;;
esac
