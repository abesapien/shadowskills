#!/usr/bin/env bash
set -euo pipefail
mkdir -p src
cat > package.json <<'J'
{
  "name": "cfgtool",
  "version": "0.4.0",
  "private": true,
  "type": "commonjs",
  "bin": { "cfgtool": "src/cli.js" },
  "engines": { "node": ">=20" },
  "dependencies": {}
}
J
cat > src/config.js <<'J'
// Loads cfgtool.json. Timeouts are currently plain milliseconds.
// TODO: accept human-friendly durations like "5m" or "30s" for `timeout`.
const fs = require("fs");
function loadConfig(path) {
  const raw = JSON.parse(fs.readFileSync(path, "utf8"));
  return { timeoutMs: Number(raw.timeout ?? 30000), retries: raw.retries ?? 3 };
}
module.exports = { loadConfig };
J
cat > src/cli.js <<'J'
#!/usr/bin/env node
const { loadConfig } = require("./config");
console.log(loadConfig(process.argv[2] || "cfgtool.json"));
J
