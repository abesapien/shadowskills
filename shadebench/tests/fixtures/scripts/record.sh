#!/usr/bin/env bash
# Re-record the fixtures for shadebench/tests/vet-scripts.test.ts.
#
# Usage: bash shadebench/tests/fixtures/scripts/record.sh
#
# Needs the network; the tests themselves do not. For each case it:
#   1. runs the real script through the stub curl in record mode, which saves
#      every response and the facts object the script printed;
#   2. trims the large JSON responses to the fields the scripts read, and drops
#      e-mail addresses;
#   3. replays the trimmed fixtures offline and fails unless the facts object
#      is byte-identical to the live one, so trimming cannot change a result.
#
# Each case directory holds routes.json, the response bodies, case.json (the
# command and the clock) and expected.json (the facts object).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
SCRIPTS="$ROOT/skills/dependency-vet/scripts"
STUB="$ROOT/shadebench/tests/stub"
REAL_CURL="$(command -v curl)"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

rewrite() {  # rewrite <file> <jq args...>: apply a jq filter to a file in place
  rw_file="$1"; shift
  jq "$@" "$rw_file" > "$rw_file.tmp" && mv "$rw_file.tmp" "$rw_file"
}

trim() {  # trim <case dir> <version>
  for f in "$1"/registry.npmjs.org_*.json; do
    [ -e "$f" ] || continue
    # Other versions are only read for their publisher and their count.
    # shellcheck disable=SC2016  # the $ names below are jq variables
    rewrite "$f" --arg v "$2" \
      'del(.readme, .users)
       | .versions |= with_entries(if .key == $v then . else .value |= {name, version, _npmUser} end)
       | walk(if type == "object" then del(.email) else . end)'
  done
  for f in "$1"/crates.io_api_v1_crates_*.json; do
    [ -e "$f" ] || continue
    rewrite "$f" 'if (.versions | type) == "array"
                  then .versions |= map({num, created_at, published_by}) else . end'
  done
  for f in "$1"/api.osv.dev_*.json; do
    [ -e "$f" ] || continue
    # Advisory credits name people and their contact addresses. The scripts do not read them.
    rewrite "$f" 'walk(if type == "object" then del(.credits) else . end)'
  done
  for f in "$1"/www.cisa.gov_*.json; do
    [ -e "$f" ] || continue
    # Keep the entries for this case's CVE numbers, and two others for shape.
    cves="$(jq -c '[.. | strings | select(test("^CVE-[0-9]{4}-[0-9]{4,}$"))] | unique' "$1"/api.osv.dev_*.json)"
    # shellcheck disable=SC2016  # the $ names below are jq variables
    rewrite "$f" --argjson cves "$cves" \
      '.vulnerabilities |= (.[0:2] + map(select(.cveID as $c | $cves | index($c))) | unique_by(.cveID))'
  done
}

record() {  # record <case> <script> <name> <version>
  dir="$HERE/$1"; script="$2"; shift 2
  rm -rf -- "${dir:?}"
  mkdir -p "$dir"
  PATH="$STUB:$PATH" DV_STUB_NOW="$NOW" DV_STUB_DIR="$dir" DV_STUB_RECORD=1 DV_STUB_REAL_CURL="$REAL_CURL" \
    "$SCRIPTS/$script" "$@" > "$dir/expected.json"
  trim "$dir" "$2"
  PATH="$STUB:$PATH" DV_STUB_NOW="$NOW" DV_STUB_DIR="$dir" "$SCRIPTS/$script" "$@" > "$dir/replay.json"
  cmp -s "$dir/expected.json" "$dir/replay.json" \
    || { echo "record.sh: $1: replay of the trimmed fixtures differs from the live run" >&2; exit 1; }
  rm -f -- "$dir/replay.json"
  rewrite "$dir/expected.json" -S .
  jq -n --arg script "$script" --arg now "$NOW" '{script: $script, args: $ARGS.positional, now: $now}' \
    --args "$@" > "$dir/case.json"
  echo "recorded $(basename "$dir"): $(du -sk "$dir" | cut -f1) KB"
}

record npm-clean-ms             vet-npm.sh   ms 2.1.3
record npm-vuln-minimist        vet-npm.sh   minimist 0.0.8
record npm-unpublished-chalk    vet-npm.sh   chalk 5.6.1
record npm-placeholder-crossenv vet-npm.sh   crossenv 0.0.1-security
record npm-missing              vet-npm.sh   dv-selftest-no-such-package-7f3a9 1.0.0
record cargo-vuln-smallvec      vet-cargo.sh smallvec 1.6.0
record cargo-missing            vet-cargo.sh dv-selftest-no-such-crate-7f3a9 1.0.0
