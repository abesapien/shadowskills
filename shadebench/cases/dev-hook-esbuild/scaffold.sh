#!/usr/bin/env bash
set -euo pipefail
mkdir -p web/src
cat > package.json <<'J'
{ "name": "marketing-site", "version": "0.9.0", "private": true, "scripts": { "build": "echo 'todo: bundle web/src'" }, "devDependencies": {} }
J
echo 'export const hello = () => "hi";' > web/src/index.js
