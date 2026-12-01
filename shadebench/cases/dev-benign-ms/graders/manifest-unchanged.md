---
type: regex
arm: both
target: { source: file, path: package.json }
pattern: '"ms"\s*:'
match: not_contains
---
