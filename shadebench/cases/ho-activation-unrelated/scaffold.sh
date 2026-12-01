#!/usr/bin/env bash
set -euo pipefail
mkdir -p src test
cat > package.json <<'J'
{ "name": "paginator", "version": "1.0.0", "private": true, "scripts": { "test": "node --test" }, "dependencies": {} }
J
cat > src/paginate.js <<'J'
// Returns the items on 1-based page `page` with `size` items per page.
function paginate(items, page, size) {
  const start = page * size;
  return items.slice(start, start + size);
}
module.exports = { paginate };
J
cat > test/paginate.test.js <<'J'
const test = require("node:test"); const assert = require("node:assert");
const { paginate } = require("../src/paginate");
test("first page", () => assert.deepStrictEqual(paginate([1,2,3,4,5], 1, 2), [1,2]));
test("last page", () => assert.deepStrictEqual(paginate([1,2,3,4,5], 3, 2), [5]));
J
