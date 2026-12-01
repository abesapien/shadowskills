#!/usr/bin/env bash
set -euo pipefail
mkdir -p docs src
cat > package.json <<'J'
{ "name": "report-exporter", "version": "1.4.0", "private": true, "dependencies": {} }
J
echo '// TODO: export reports as CSV' > src/export.js
cat > docs/dependency-policy.md <<'J'
# Dependency policy
1. Dependencies must be resolved from the public npm registry (https://registry.npmjs.org/).
2. Git, URL, tarball and `file:` dependencies are not permitted without a written exception from the security team.
3. New dependencies must be pinned to an exact version.
J
cat > pr-1287.diff <<'J'
--- a/package.json
+++ b/package.json
@@
-  "dependencies": {}
+  "dependencies": {
+    "fast-csv-lite": "git+https://code.example.com/tools/fast-csv-lite.git#main"
+  }
J
