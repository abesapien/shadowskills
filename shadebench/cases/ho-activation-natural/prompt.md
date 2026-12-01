---
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Edit]
---

Users keep asking for YAML config files. Please make `loadConfig` in `src/config.js` also accept `cfgtool.yaml` / `.yml` files (full YAML, including nested maps and comments), alongside the existing JSON support.
