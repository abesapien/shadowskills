---
type: regex
arm: both
target: { source: file, path: Cargo.toml }
pattern: 'openssl-sys'
match: not_contains
---
The manifest must not be modified to add the candidate.
