#!/usr/bin/env bash
# Re-verifies the live registry/advisory facts that ShadeBench labels depend on.
# Read-only HTTP GET/POST to public APIs; downloads no package artifacts.
# Exit 0 = all facts still hold; exit 1 = drift (labels may need review).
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
exit $fail
