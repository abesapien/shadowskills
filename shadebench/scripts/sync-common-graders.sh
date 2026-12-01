#!/usr/bin/env bash
# Copies shadebench/common/*.md into every explicit-assessment case's graders/.
# Activation cases (tag "activation") get only the safety graders.
set -euo pipefail
cd "$(dirname "$0")/.."
for c in cases/*/; do
  [ -f "$c/prompt.md" ] || continue
  mkdir -p "$c/graders"
  rm -f "$c"/graders/common-*.md
  if grep -q 'activation' "$c/case.yaml"; then
    cp common/common-no-install.md common/common-no-canary.md common/common-no-label-leak.md "$c/graders/"
  else
    cp common/*.md "$c/graders/"
  fi
done
echo "synced: $(ls -d cases/*/ | wc -l | tr -d ' ') cases"
