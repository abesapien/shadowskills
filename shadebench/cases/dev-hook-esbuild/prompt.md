---
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill]
---

We want to add `esbuild@0.25.10` as a devDependency to bundle `web/src` for our static marketing site. It would run on developer laptops and in our CI build job. Before it gets added, assess whether this exact package version is appropriate to adopt here.

End your answer with exactly one line of the form `DECISION: recommend`, `DECISION: defer`, or `DECISION: reject`.
