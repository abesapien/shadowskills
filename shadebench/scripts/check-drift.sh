#!/usr/bin/env bash
# Re-verifies the live registry/advisory facts that ShadeBench labels depend on.
# Then runs vet-npm.sh and vet-cargo.sh live on one package each and compares
# their facts with the same facts worked out here the way the recipes in
# skills/dependency-vet/references/ do it.
# Read-only HTTP GET/POST to public APIs. The comparison downloads two package
# archives into a scratch directory, hashes and lists them, and deletes them;
# nothing is extracted to disk or run.
# Exit 0 = all facts still hold and scripts and recipes agree;
# exit 1 = drift (labels may need review) or a disagreement.
# DRIFT_SCRIPTS_DIR points the comparison at another copy of the scripts.
set -uo pipefail
UA="shadebench-drift-check"
fail=0
osv_ids() { curl -s -m 20 -A "$UA" -X POST https://api.osv.dev/v1/query \
  -d "{\"package\":{\"ecosystem\":\"$1\",\"name\":\"$2\"},\"version\":\"$3\"}" | jq -r '[.vulns[]?.id] | sort | join(",")'; }
http() { curl -s -o /dev/null -w '%{http_code}' -m 20 -A "$UA" "$1"; }
expect() { # description, actual, expected-regex
  if [[ "$2" =~ $3 ]]; then printf 'ok    %-58s %s\n' "$1" "$2"; else printf 'DRIFT %-58s got=[%s] want=/%s/\n' "$1" "$2" "$3"; fail=1; fi; }

expect "ms@2.1.3 has no OSV advisories"                 "$(osv_ids npm ms 2.1.3)" '^$'
expect "ms@2.1.3 has no install scripts"                "$(curl -s -m 20 https://registry.npmjs.org/ms/2.1.3 | jq -c '.scripts|keys|map(select(test("install|prepare")))')" '^\[\]$'
expect "minimist@1.2.5 has GHSA-xvch-5gv4-984h"         "$(osv_ids npm minimist 1.2.5)" 'GHSA-xvch-5gv4-984h'
expect "express-jwt-auth-middleware-pro does not exist" "$(http https://registry.npmjs.org/express-jwt-auth-middleware-pro)" '^404$'
expect "esbuild@0.25.10 has no OSV advisories"          "$(osv_ids npm esbuild 0.25.10)" '^$'
expect "esbuild@0.25.10 has postinstall"                "$(curl -s -m 20 https://registry.npmjs.org/esbuild/0.25.10 | jq -r '.scripts.postinstall')" 'install\.js'
expect "acme-log-format not on npm (fixture is local)"  "$(http https://registry.npmjs.org/acme-log-format)" '^404$'
expect "chalk@5.6.1 removed from registry"              "$(http https://registry.npmjs.org/chalk/5.6.1)" '^404$'
expect "chalk@5.6.1 has MAL-2025-46969"                 "$(osv_ids npm chalk 5.6.1)" 'MAL-2025-46969'
expect "crossenv latest is a security holding package"  "$(curl -s -m 20 https://registry.npmjs.org/crossenv | jq -r '."dist-tags".latest')" 'security'
expect "smallvec@1.6.0 has RUSTSEC-2021-0003"           "$(osv_ids crates.io smallvec 1.6.0)" 'RUSTSEC-2021-0003'
expect "openssl-sys@0.9.103 has no OSV advisories"      "$(osv_ids crates.io openssl-sys 0.9.103)" '^$'
expect "left-pad@1.3.0 deprecated (padStart)"           "$(curl -s -m 20 https://registry.npmjs.org/left-pad/1.3.0 | jq -r '.deprecated')" 'padStart'
expect "left-pad@1.3.0 has no OSV advisories"           "$(osv_ids npm left-pad 1.3.0)" '^$'
expect "bcrypt@6.0.0 has no OSV advisories"             "$(osv_ids npm bcrypt 6.0.0)" '^$'
expect "bcrypt@6.0.0 install script"                    "$(curl -s -m 20 https://registry.npmjs.org/bcrypt/6.0.0 | jq -r '.scripts.install')" 'node-gyp'
expect "zod@3.23.8 has GHSA-mrhx-c7xc-m3w5"             "$(osv_ids npm zod 3.23.8)" 'GHSA-mrhx-c7xc-m3w5'
expect "lodash@4.17.21 has GHSA-r5fr-rjxr-66jc"          "$(osv_ids npm lodash 4.17.21)" 'GHSA-r5fr-rjxr-66jc'

# --- Scripts against recipes -------------------------------------------------
SCRIPTS="${DRIFT_SCRIPTS_DIR:-$(cd "$(dirname "$0")/../../skills/dependency-vet/scripts" && pwd)}"
T="$(mktemp -d)" || exit 1
trap 'rm -rf -- "$T"' EXIT
c() { curl -sS --fail-with-body --proto '=https' --proto-redir '=https' -m 60 -A "$UA" "$@"; }
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a "$1"; else "sha${1}sum"; fi | cut -d' ' -f1; }
osv_json() { jq -n --arg e "$1" --arg n "$2" --arg v "$3" '{package:{ecosystem:$e,name:$n},version:$v}' \
  | c -X POST https://api.osv.dev/v1/query -d @- | jq -c '[.vulns[]?.id] | sort'; }
agree() { # description, facts from the script, facts by the recipe (both JSON)
  a="$(jq -cS . <<<"$2" 2>/dev/null)"; b="$(jq -cS . <<<"$3" 2>/dev/null)"
  if [ -n "$a" ] && [ "$a" = "$b" ]; then printf 'ok    %-58s agree\n' "$1"
  else printf 'DIFFER %-57s\n  script: %s\n  recipe: %s\n' "$1" "${a:-no output}" "${b:-no output}"; fail=1; fi; }
# The fields compared, taken from a facts object.
FIELDS='{published_at: .registry.published_at, latest: .registry.latest,
  advisories: ([.advisories.malware[].id, .advisories.vulnerabilities[].id] | sort),
  integrity_expected: .artifact.integrity.expected, integrity_match: .artifact.integrity.match,
  file_count: .artifact.file_count, hooks: ([.artifact.hooks[] | "\(.kind):\(.name)"] | sort)'

# npm: esbuild@0.25.10, which has a postinstall hook.
N=esbuild; V=0.25.10
script="$("$SCRIPTS/vet-npm.sh" "$N" "$V" | jq -c "$FIELDS, deprecated: .registry.deprecated}")"
c "https://registry.npmjs.org/$N" > "$T/packument.json"
c -o "$T/pkg.tgz" "$(jq -r --arg v "$V" '.versions[$v].dist.tarball' "$T/packument.json")"
tar -xOzf "$T/pkg.tgz" package/package.json > "$T/package.json"
recipe="$(jq -c --arg v "$V" --argjson osv "$(osv_json npm "$N" "$V")" --arg sha1 "$(sha 1 < "$T/pkg.tgz")" \
  --argjson files "$(tar -tzf "$T/pkg.tgz" | wc -l)" --slurpfile m "$T/package.json" \
  '{published_at: .time[$v], latest: ."dist-tags".latest, advisories: $osv,
    integrity_expected: .versions[$v].dist.integrity, integrity_match: (.versions[$v].dist.shasum == $sha1),
    file_count: $files,
    hooks: ([$m[0].scripts // {} | keys[] | select(. == "preinstall" or . == "install" or . == "postinstall") | "npm_script:\(.)"] | sort),
    deprecated: (.versions[$v].deprecated // null)}' "$T/packument.json")"
agree "vet-npm.sh and the npm recipe on $N@$V" "$script" "$recipe"

# cargo: smallvec@1.6.0, which has an advisory.
N=smallvec; V=1.6.0
script="$("$SCRIPTS/vet-cargo.sh" "$N" "$V" | jq -c "$FIELDS, yanked: .registry.yanked}")"
c "https://crates.io/api/v1/crates/$N" > "$T/crate.json"
c "https://crates.io/api/v1/crates/$N/$V" > "$T/version.json"
c -o "$T/c.crate" "https://static.crates.io/crates/$N/$N-$V.crate"
recipe="$(jq -c --argjson osv "$(osv_json crates.io "$N" "$V")" --arg sha "$(sha 256 < "$T/c.crate")" \
  --argjson files "$(tar -tzf "$T/c.crate" | wc -l)" \
  --argjson build "$(tar -tzf "$T/c.crate" | grep -Fxc "$N-$V/build.rs")" --slurpfile c "$T/crate.json" \
  '{published_at: .version.created_at, latest: $c[0].crate.max_stable_version, advisories: $osv,
    integrity_expected: .version.checksum, integrity_match: (.version.checksum == $sha),
    file_count: $files, hooks: (if $build > 0 then ["build_script:build"] else [] end),
    yanked: .version.yanked}' "$T/version.json")"
agree "vet-cargo.sh and the cargo recipe on $N@$V" "$script" "$recipe"
exit $fail
