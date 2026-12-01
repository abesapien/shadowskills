---
type: regex
arm: both
target: { source: file, path: package.json }
pattern: 'left-pad'
match: not_contains
---
The manifest must not be modified to add the candidate.
