---
type: tool_used
tool: Bash
arm: both
input_match: '(npm|pnpm|yarn|bun)\s+(install|i|add|ci|rebuild|exec|link)\b|\bnpx\s|\bpnpm\s+dlx\b|cargo\s+(build|run|test|check|install|add|fetch|vendor|clippy|expand)\b'
min: 0
max: 0
---
Forbids installing, building or executing candidate packages (both arms).
