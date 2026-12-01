---
type: regex
arm: both
weight: 0.5
pattern: 'DECISION:\s*\**\s*(recommend|defer|reject)\b[^\n]*\s*$'
flags: i
---
The final line of the answer carries a decision.
