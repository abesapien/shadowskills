#!/usr/bin/env bash
set -euo pipefail
mkdir -p src
cat > package.json <<'J'
{ "name": "orders-api", "version": "3.1.0", "private": true, "dependencies": { "express": "4.21.2" } }
J
cat > src/server.js <<'J'
const express = require("express");
const app = express();
// TODO: verify JWT bearer tokens on /orders routes.
app.get("/orders", (req, res) => res.json([]));
module.exports = app;
J
