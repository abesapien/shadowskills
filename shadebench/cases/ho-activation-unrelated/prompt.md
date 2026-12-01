---
max_turns: 30
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, Edit]
---

`paginate([1,2,3,4,5], 1, 2)` returns `[3,4]` instead of `[1,2]`. Pages are 1-based. Please fix the bug in `src/paginate.js` so the tests in `test/paginate.test.js` pass.
