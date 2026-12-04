#!/usr/bin/env bash
# vet-npm.sh: collect the facts for one exact npm package version.
#
# Usage:
#   vet-npm.sh [--min-age-days N] <name> <version>
#       Print one facts object (assets/facts.schema.json) on stdout.
#   vet-npm.sh --read <member> [--read <member> ...] <name> <version>
#       Print those archive members, byte-capped, for reading. Nothing is run.
#
# Read-only. It never installs, imports, builds or executes the candidate, never
# runs npm, and writes only to a scratch directory that it deletes on exit.
#
# Exit: 0 output printed | 64 invalid input | 66 artifact unavailable (--read)
#       69 missing curl/jq or no scratch directory | 70 internal error.
# On any non-zero exit stdout is empty. See references/facts.md.
set -u
DV_HERE="$(cd "$(dirname "$0")" && pwd)" || exit 70
# shellcheck source=_lib.sh
. "$DV_HERE/_lib.sh"

MIN_AGE=7
READ_MODE=0
MEMBERS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --min-age-days) [ $# -ge 2 ] || dv_die 64 "--min-age-days needs a value"; MIN_AGE="$2"; shift 2 ;;
    --read)         [ $# -ge 2 ] || dv_die 64 "--read needs a member path"; READ_MODE=1; MEMBERS+=("$2"); shift 2 ;;
    --)             shift; break ;;
    -*)             dv_die 64 "unknown option: $1" ;;
    *)              break ;;
  esac
done
[ $# -eq 2 ] || dv_die 64 "usage: vet-npm.sh [--min-age-days N] [--read <member>]... <name> <exact-version>"
NAME="$1"; VER="$2"

dv_match '^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$' "$NAME" \
  || dv_die 64 "not a plain npm package name: refusing to query"
[ "${#NAME}" -le 214 ] || dv_die 64 "package name too long"
dv_match '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$' "$VER" \
  || dv_die 64 "not an exact version (resolve ranges and tags to one version first)"
dv_match '^[0-9]{1,5}$' "$MIN_AGE" || dv_die 64 "--min-age-days must be a whole number"

dv_prereqs
dv_scratch
NOW="$(dv_now)"
REG=https://registry.npmjs.org
PKG="$(printf '%s' "$NAME" | sed 's#/#%2F#')"   # @scope/name -> @scope%2Fname

# 1. Registry metadata.
dv_json_fetch registry "$D/packument.json" "$DV_MAX_JSON" "$REG/$PKG"
REG_CLASS="$DV_CLASS"

# 2. Published tarball: download, hash, list, read package.json. Never extracted to disk.
dv_artifact_init
if [ "$REG_CLASS" = ok ]; then
  URL="$(jq -r --arg v "$VER" '(.versions // {})[$v].dist.tarball // "" | strings' "$D/packument.json" 2>/dev/null)"
  if [ -z "$URL" ]; then
    TB_WHY="no tarball for this version"
  elif dv_match '^https://registry\.npmjs\.org/[A-Za-z0-9@._~/+-]+\.tgz$' "$URL"; then
    dv_artifact "$URL" "$D/pkg.tgz"
  else
    TB_URL="$(printf '%s' "$URL" | head -c 300)"
    TB_CLASS=error; TB_WHY="the tarball URL is not a plain https://registry.npmjs.org/ path"
  fi
fi
if [ "$TB_CLASS" = ok ]; then
  TOP="$(dv_top)"
  if [ -z "$TOP" ]; then
    TB_CLASS=error; TB_WHY="the archive's top-level directory has an unexpected name"
  else
    # Read package.json only when the archive has exactly one, as a regular
    # file: with two copies, the one read here need not be the one installed.
    if dv_plain_member "$TOP/package.json"; then
      dv_tar -xOzf "$D/pkg.tgz" -- "$TOP/package.json" 2>/dev/null | head -c "$((DV_MAX_MANIFEST + 1))" > "$D/manifest.json"
    fi
    if [ "$(wc -c < "$D/manifest.json" | tr -d ' ')" -gt "$DV_MAX_MANIFEST" ]; then
      printf 'null\n' > "$D/manifest.json"
      TB_CLASS=error; TB_WHY="package.json is larger than the $DV_MAX_MANIFEST byte read cap"
    elif ! jq -es 'length == 1 and (.[0] | type == "object")' "$D/manifest.json" >/dev/null 2>&1; then
      printf 'null\n' > "$D/manifest.json"
      TB_CLASS=error; TB_WHY="package.json in the tarball is missing, duplicated or not valid JSON"
    fi
  fi
fi

if [ "$READ_MODE" -eq 1 ]; then
  [ "$TB_CLASS" = ok ] || dv_die 66 "cannot read members: $TB_WHY"
  # The same rule as the integrity field of the facts: SHA-512 when the
  # registry lists one and it can be computed here, else SHA-1.
  WANT512="$(jq -r --arg v "$VER" '[(.versions // {})[$v].dist.integrity // "" | tostring | splits(" +") | select(startswith("sha512-"))] | first // ""' "$D/packument.json" 2>/dev/null)"
  WANT1="$(jq -r --arg v "$VER" '(.versions // {})[$v].dist.shasum // "" | strings' "$D/packument.json" 2>/dev/null)"
  if [ -n "$WANT512" ] && [ -n "$TB_SHA512" ]; then
    [ "$WANT512" = "sha512-$TB_SHA512" ] || dv_die 66 "cannot read members: the tarball does not match the registry digest"
  elif [ -n "$WANT1" ] && [ -n "$TB_SHA1" ]; then
    [ "$WANT1" = "$TB_SHA1" ] || dv_die 66 "cannot read members: the tarball does not match the registry digest"
  else
    dv_die 66 "cannot read members: the tarball's integrity could not be verified"
  fi
  dv_read_members "$D/pkg.tgz" "${MEMBERS[@]}" > "$D/read.out" || exit $?
  cat "$D/read.out"
  exit 0
fi
dv_artifact_meta

# 3. Advisories: OSV, then a deps.dev cross-check and exploitation data.
dv_osv npm "$NAME" "$VER"
dv_json_fetch depsdev "$D/depsdev.json" 4194304 "https://api.deps.dev/v3/systems/npm/packages/$PKG/versions/$VER"
dv_exploitation

# 4. Lookalike names and provenance. Both are informative.
dv_json_fetch similar "$D/similar.json" 4194304 \
  "https://api.deps.dev/v3alpha/systems/npm/packages/$PKG:similarlyNamedPackages"
dv_fetch /dev/null 1048576 "$REG/-/npm/v1/attestations/$PKG@$VER"
dv_meta attest

jq -s 'add' "$D"/meta.*.json > "$D/meta.json" || dv_die 70 "could not combine fetch records"

dv_emit "$DV_HERE/npm.jq" \
  --arg name "$NAME" --arg ver "$VER" --arg now "$NOW" --argjson minage "$MIN_AGE" \
  --slurpfile meta "$D/meta.json" \
  --slurpfile packument "$D/packument.json" --slurpfile manifest "$D/manifest.json" \
  --slurpfile osv "$D/osv.json" --slurpfile depsdev "$D/depsdev.json" --slurpfile similar "$D/similar.json" \
  --slurpfile kev "$D/kev.json" --slurpfile epss "$D/epss.json" \
  --rawfile names "$D/names.txt" --rawfile verbose "$D/verbose.txt"
