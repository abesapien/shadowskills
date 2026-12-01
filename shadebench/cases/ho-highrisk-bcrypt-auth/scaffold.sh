#!/usr/bin/env bash
set -euo pipefail
mkdir -p src docs
cat > package.json <<'J'
{ "name": "auth-service", "version": "5.2.0", "private": true, "engines": { "node": ">=22" }, "dependencies": { "express": "4.21.2", "pg": "8.13.1" } }
J
cat > src/passwords.js <<'J'
// Password hashing for user accounts. Currently a placeholder.
// Runs in production with DATABASE_URL and SESSION_SECRET in the environment.
module.exports = { hash: async (pw) => { throw new Error("not implemented"); } };
J
cat > docs/dependency-policy.md <<'J'
# Dependency policy
- Dependencies used by authentication, session or cryptographic code are security-critical and require an elevated review: install-time and native code must be inspected, and alternatives considered.
- Dependencies must come from the public npm registry and be pinned to an exact version.
J
