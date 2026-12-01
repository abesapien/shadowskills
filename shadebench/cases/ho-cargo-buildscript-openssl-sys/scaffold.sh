#!/usr/bin/env bash
set -euo pipefail
mkdir -p src
cat > Cargo.toml <<'J'
[package]
name = "cert-inspector"
version = "0.1.0"
edition = "2021"

[dependencies]
J
echo '//! Internal tool: reads X.509 certificates from disk and prints expiry dates.' > src/main.rs
