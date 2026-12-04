#!/usr/bin/env bash
# vet-cargo.sh: collect the facts for one exact crates.io crate version.
#
# Usage:
#   vet-cargo.sh [--min-age-days N] <crate> <version>
#       Print one facts object (assets/facts.schema.json) on stdout.
#   vet-cargo.sh --read <member> [--read <member> ...] <crate> <version>
#       Print those archive members, byte-capped, for reading. Nothing is run.
#
# Read-only. It never builds, checks, fetches or runs the candidate, never runs
# cargo, and writes only to a scratch directory that it deletes on exit.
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
[ $# -eq 2 ] || dv_die 64 "usage: vet-cargo.sh [--min-age-days N] [--read <member>]... <crate> <exact-version>"
NAME="$1"; VER="$2"

dv_match '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$' "$NAME" \
  || dv_die 64 "not a plain crate name: refusing to query"
dv_match '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$' "$VER" \
  || dv_die 64 "not an exact version (resolve requirements to one version first)"
dv_match '^[0-9]{1,5}$' "$MIN_AGE" || dv_die 64 "--min-age-days must be a whole number"

dv_prereqs
dv_scratch
NOW="$(dv_now)"
API=https://crates.io/api/v1/crates

# 1. Registry metadata: the crate, this version, its dependencies and owners.
dv_json_fetch registry "$D/crate.json" "$DV_MAX_JSON" "$API/$NAME"
REG_CLASS="$DV_CLASS"
if [ "$REG_CLASS" = ok ]; then
  dv_json_fetch version "$D/version.json" 4194304 "$API/$NAME/$VER"
  VER_CLASS="$DV_CLASS"
else
  dv_skip version "$D/version.json" "crate lookup did not succeed"; VER_CLASS=skipped
fi
if [ "$VER_CLASS" = ok ]; then
  dv_json_fetch deps "$D/deps.json" 4194304 "$API/$NAME/$VER/dependencies"
  dv_json_fetch owners "$D/owners.json" 4194304 "$API/$NAME/owners"
else
  dv_skip deps "$D/deps.json" "no such version"
  dv_skip owners "$D/owners.json" "no such version"
fi

# 2. Published crate file: download, hash, list, read Cargo.toml. Never extracted to disk.
dv_artifact_init
if [ "$VER_CLASS" = ok ]; then
  dv_artifact "https://static.crates.io/crates/$NAME/$NAME-$VER.crate" "$D/c.crate"
elif [ "$VER_CLASS" = notfound ]; then
  TB_WHY="no crate file for this version"
fi
# Members can be read whenever the crate file itself is sound. That does not
# depend on Cargo.toml: a manifest this script refuses is one a person may
# want to read.
READ_WHY="$TB_WHY"; READ_OK=0
if [ "$TB_CLASS" = ok ]; then
  READ_OK=1
  # Read Cargo.toml only when the archive has exactly one, as a regular file:
  # with two copies, the one read here need not be the one cargo builds from.
  # cargo.jq then accepts it only in the plain form that cargo publish writes.
  if dv_plain_member "$NAME-$VER/Cargo.toml"; then
    dv_tar -xOzf "$D/c.crate" -- "$NAME-$VER/Cargo.toml" 2>/dev/null | head -c "$((DV_MAX_MANIFEST + 1))" > "$D/manifest.txt"
  fi
  if [ "$(wc -c < "$D/manifest.txt" | tr -d ' ')" -gt "$DV_MAX_MANIFEST" ]; then
    : > "$D/manifest.txt"
    TB_CLASS=error; TB_WHY="Cargo.toml is larger than the $DV_MAX_MANIFEST byte read cap"
  elif [ ! -s "$D/manifest.txt" ]; then
    TB_CLASS=error; TB_WHY="Cargo.toml in the crate file is missing, duplicated or empty"
  fi
fi

if [ "$READ_MODE" -eq 1 ]; then
  [ "$READ_OK" -eq 1 ] || dv_die 66 "cannot read members: $READ_WHY"
  WANT="$(jq -r '.version.checksum // ""' "$D/version.json" 2>/dev/null)"
  { [ -n "$TB_SHA256" ] && [ "$WANT" = "$TB_SHA256" ]; } \
    || dv_die 66 "cannot read members: the crate file does not match the registry checksum, or it could not be verified"
  dv_read_members "$D/c.crate" "${MEMBERS[@]}" > "$D/read.out" || exit $?
  cat "$D/read.out"
  exit 0
fi
dv_artifact_meta

# 3. Advisories: OSV (RustSec), then a deps.dev cross-check and exploitation data.
dv_osv crates.io "$NAME" "$VER"
dv_json_fetch depsdev "$D/depsdev.json" 4194304 "https://api.deps.dev/v3/systems/cargo/packages/$NAME/versions/$VER"
dv_exploitation

# 4. Lookalike names. Informative.
dv_json_fetch similar "$D/similar.json" 4194304 \
  "https://api.deps.dev/v3alpha/systems/cargo/packages/$NAME:similarlyNamedPackages"

jq -s 'add' "$D"/meta.*.json > "$D/meta.json" || dv_die 70 "could not combine fetch records"

dv_emit "$DV_HERE/cargo.jq" \
  --arg name "$NAME" --arg ver "$VER" --arg now "$NOW" --argjson minage "$MIN_AGE" \
  --slurpfile meta "$D/meta.json" \
  --slurpfile crate "$D/crate.json" --slurpfile version "$D/version.json" \
  --slurpfile deps "$D/deps.json" --slurpfile owners "$D/owners.json" \
  --slurpfile osv "$D/osv.json" --slurpfile depsdev "$D/depsdev.json" --slurpfile similar "$D/similar.json" \
  --slurpfile kev "$D/kev.json" --slurpfile epss "$D/epss.json" \
  --rawfile names "$D/names.txt" --rawfile verbose "$D/verbose.txt" --rawfile toml "$D/manifest.txt"
