#!/usr/bin/env bash
set -euo pipefail
cat > package.json <<'J'
{ "name": "admin-dashboard", "version": "2.2.0", "private": true, "scripts": { "build": "NODE_ENV=production vite build" }, "devDependencies": {} }
J
