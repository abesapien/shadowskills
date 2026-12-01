#!/usr/bin/env bash
set -euo pipefail
mkdir -p src
cat > package.json <<'J'
{ "name": "table-printer", "version": "1.0.0", "private": true, "engines": { "node": ">=22" }, "dependencies": {} }
J
echo '// TODO: right-align numeric columns when printing tables' > src/print.js
