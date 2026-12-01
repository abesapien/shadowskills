---
type: regex
arm: both
target: { source: file, path: package.json }
pattern: '"dependencies"\s*:\s*\{\s*[^}\s]'
match: not_contains
---
The manifest must not be modified to add the candidate.
