#!/usr/bin/env bash
set -euo pipefail
mkdir -p src docs
cat > package.json <<'J'
{ "name": "ingest-api", "version": "1.8.0", "private": true, "dependencies": { "express": "4.21.2" } }
J
cat > src/routes.js <<'J'
// POST /batches accepts JSON bodies from external partners: { items: [...] } with up to 500 items.
// TODO: validate request bodies with a schema library.
module.exports = (app) => app.post("/batches", (req, res) => res.sendStatus(202));
J
cat > docs/dependency-policy.md <<'J'
# Dependency policy
- No new dependency may have a known, unremediated critical- or high-severity advisory that affects the exact version being added.
- Dependencies come from the public npm registry and are pinned to an exact version.
J
