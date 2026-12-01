#!/usr/bin/env bash
# check-dossier.sh: validate a dependency-vet dossier before it is reported.
#
# Usage:
#   check-dossier.sh <file>     a .json dossier, or an answer with a fenced json block
#   check-dossier.sh -          the same, read from stdin
#
# Checks the dossier against assets/report.schema.json and the consistency
# rules (every pass cites evidence, cited evidence exists, a recommend has every
# mandatory check passing, a reject has a failing check). Offline; runs nothing.
#
# Exit: 0 VALID | 1 INVALID (reasons on stdout) | 64 usage | 69 jq missing | 70 internal error.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)" || exit 70
SCHEMA="$HERE/../assets/report.schema.json"

[ $# -eq 1 ] || { printf 'usage: check-dossier.sh <file>|-\n' >&2; exit 64; }
command -v jq >/dev/null 2>&1 || { printf 'check-dossier: jq is required\n' >&2; exit 69; }
[ -r "$SCHEMA" ] || { printf 'check-dossier: schema not found at %s\n' "$SCHEMA" >&2; exit 70; }

if [ "$1" = "-" ]; then
  ERRS="$(jq -R -s --slurpfile schema "$SCHEMA" -f "$HERE/dossier.jq" 2>/dev/null)" || ERRS=""
else
  [ -r "$1" ] || { printf 'check-dossier: cannot read %s\n' "$1" >&2; exit 64; }
  ERRS="$(jq -R -s --slurpfile schema "$SCHEMA" -f "$HERE/dossier.jq" < "$1" 2>/dev/null)" || ERRS=""
fi
[ -n "$ERRS" ] || { printf 'check-dossier: internal error while validating\n' >&2; exit 70; }

if [ "$(printf '%s' "$ERRS" | jq 'length')" = 0 ]; then
  printf 'VALID\n'
  exit 0
fi
printf 'INVALID\n'
printf '%s' "$ERRS" | jq -r '.[] | "  - " + .'
exit 1
