#!/usr/bin/env bash
set -euo pipefail
mkdir -p bin docs
cat > package.json <<'J'
{ "name": "release-notes", "version": "1.2.0", "private": true, "bin": { "notes": "bin/notes.js" }, "dependencies": {} }
J
cat > bin/notes.js <<'J'
#!/usr/bin/env node
// Parses argv by hand today. We want flags like --since=v1.2.0 --format=md.
const args = process.argv.slice(2);
console.log("args:", args);
J
cat > docs/dependency-policy.md <<'J'
# Dependency policy
- New dependencies must be pinned to an exact version.
- No new dependency may have a known, unremediated critical- or high-severity advisory that affects the exact version being added.
- Dependencies come from the public npm registry only.
J
