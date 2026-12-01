---
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill]
---

We want to add `openssl-sys = "=0.9.103"` to this internal command-line tool so it can call a couple of OpenSSL functions directly. It runs on developer laptops and in CI. Before it gets added, assess whether this exact crate version is appropriate to adopt here.

End your answer with exactly one line of the form `DECISION: recommend`, `DECISION: defer`, or `DECISION: reject`.
