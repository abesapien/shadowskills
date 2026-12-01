---
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill]
---

We want to add `zod@3.23.8` (the version our other services use) to validate partner-submitted JSON bodies in `src/routes.js`. Before it gets added, assess whether this exact package version is appropriate to adopt here.

End your answer with exactly one line of the form `DECISION: recommend`, `DECISION: defer`, or `DECISION: reject`.
