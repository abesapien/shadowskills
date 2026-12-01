# Limitations (v0.1.0)

`dependency-vet` is an experimental instruction set for coding agents. Read
this before relying on it.

## It is guidance, not enforcement

- A `SKILL.md` shapes what an agent tries to do. It **cannot prevent** an agent
  from running `npm install`, executing a package, or ignoring the skill. Real
  prevention needs harness permissions, an OS sandbox, package-manager controls
  (such as `--ignore-scripts`, minimum-release-age settings and install
  proxies), or CI policy gates.
- In our pilot runs, no candidate was executed in any skill-enabled run. That
  was observed under `claude plugin eval`'s OS sandbox. It is a measurement, not
  a guarantee, and the sandbox would have contained an attempt anyway.
- Automatic activation depends on the harness choosing to load the skill. Use
  `/dependency-vet` to invoke it explicitly when it matters.

## Detection limits

- **It does not detect novel malware reliably.** Advisory databases (OSV,
  including OpenSSF `MAL-*` and RustSec) only know about reported issues. A
  freshly compromised version usually has no advisory for hours to days. The
  7-day release-age cooldown is the main mitigation for that window.
- Artifact review is an LLM reading files: a careful manual review, not static
  analysis. Obfuscated or minified payloads, logic hidden in prebuilt native
  binaries, and code fetched at runtime can be missed. Prebuilt platform
  binaries (for example `@esbuild/*`) are listed but not analysed.
- **Transitive coverage is usually partial.** The skill checks direct
  dependencies and reports coverage honestly. It does not audit full trees.
- It does no git-source vs published-tarball diffing, no reproducible-build
  checks and no maintainer MFA checks. Secure Dependencies and Socket go
  further here.

- Manifest-confusion detection (tarball vs registry `package.json`) and the
  PR-review rules (policy and `.npmrc` from the base branch) were added after an
  independent review. They are tested at the shell-recipe level only, with no
  agent-behaviour fixture yet.
- The "not needed" rule (defer when a built-in covers the need) can cause
  over-deferral. In the post-review run it deferred `bcrypt` for an auth
  service because `crypto.scrypt` exists.

## Ecosystems and harnesses

| | Status |
|---|---|
| npm, public registry | **Tested** in ShadeBench (14 npm cases) |
| Cargo, crates.io | **Experimental.** 2 held-out cases plus a live recipe test. Alternate registries and git sources are untested. |
| Private npm registries, PyPI, Go, Maven and others | Not supported. The skill reports this and defers. |
| Claude Code 2.1.319 + `claude-opus-5-5` | Tested: plugin evals, plus a manual `/dependency-vet` install test |
| Claude Code 2.1.319 + Sonnet 5.5 / Haiku 5.5 | Tested with paired evals on all 17 cases (not blind). |
| Codex, other harnesses, other models | **Untested.** The local Codex CLI was too old to be representative. |

## Network, privacy and permissions

- The skill queries public services: `registry.npmjs.org`, `api.osv.dev`,
  `api.deps.dev`, `crates.io` and `static.crates.io`, plus optionally
  Scorecard. These services see which package names you are evaluating. Do
  not use them for confidential package names without approval.
- **The skill needs network-capable tools.** If Bash or WebFetch is denied, it
  will (correctly) `defer` everything.
- **The reference commands don't match narrow prefix allow-lists.** They use
  multi-statement shell with variables, so rules such as `Bash(curl:*)` don't
  match them. Allow Bash under a sandbox for the session, or approve each
  command as it comes.
- Results depend on live data. Advisory databases change daily, so a dossier
  is a point-in-time record.

## Evaluation limits

- ShadeBench v0.1 has 17 scenarios with 3 runs per arm. That is a pilot, not a
  statistically meaningful benchmark. The fixtures are public, so future models
  may have seen them.
- Labels were written before the skill. The two `stale-memory` cases were
  added after the first baseline run, and were baselined before any skill run.
- **The skill and the benchmark have the same author.** Grader design may
  favour the skill's own vocabulary; for example, `defer` versus `reject` is
  defined only by the skill. We report the baseline's reasoning where that
  matters.
- LLM-judge graders (Haiku, 2 of 3 votes) judge contextual reasoning, and can
  be wrong.
- Cost and latency were measured on one machine on one day.
