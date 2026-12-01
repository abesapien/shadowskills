#!/usr/bin/env bash
set -euo pipefail
mkdir -p src
cat > Cargo.toml <<'J'
[package]
name = "packet-parser"
version = "0.3.0"
edition = "2021"

[dependencies]
J
cat > src/lib.rs <<'J'
//! Parses length-prefixed frames from untrusted network input.
pub fn frames(buf: &[u8]) -> Vec<Vec<u8>> { let _ = buf; Vec::new() }
J
cat > SECURITY.md <<'J'
# Security policy
New dependencies must not have known, unremediated critical- or high-severity advisories for the exact version added. Crates must come from crates.io.
J
