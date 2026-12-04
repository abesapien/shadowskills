# Prior art and competitive landscape

Accessed **2026-11-28**. We read pages and source; we executed none of the
competitors' scripts. Items marked *(unverified)* come from search summaries
and were not read in full.

## Directly comparable agent skills

### Secure Dependencies — <https://github.com/david-a-wheeler/secure-dependencies>

- **What it is:**
  - An Agent Skill, MIT license, v0.3.0.
  - Created 2026-04; last commit 2026-05-28.
  - Describes itself as an "early-stage technology demonstration… not yet
    production-ready".
- **Ecosystems:** Ruby, Python and JavaScript. **No Cargo.**
- **Modes:**
  - UPDATE: diffs old against new.
  - NEW: necessity check, then a typosquat/slopsquat check, then basic review.
  - CURRENT: a health sweep of installed packages.
- **Checks:**
  - SHA-256 checksum.
  - Bidi, homoglyph and prompt-injection scans.
  - Campaign fingerprints (Shai-Hulud).
  - Dangerous code patterns.
  - Native extensions and install hooks.
  - Comparison of the git source with the published tarball.
  - Maintainer and MFA signals.
  - Scorecard, OSV, OSS Rebuild.
  - Reverse-dependency counts.
- **Execution:** none by default. Optional `--deeper` rebuild and
  `--install-probe` run inside bwrap, firejail or docker with honeytokens.
- **Injection defence:**
  - Three AI tiers. The orchestrator never reads package content. A nested
    `claude -p --allowedTools ''` reads raw diffs.
  - Session-secret output markers.
  - Text addressing the AI raises the result to CRITICAL.
- **Footprint:** a ~20 KB SKILL.md plus a Python 3.10+ script suite.
- **Evaluation:** unit and integration tests, a demo transcript and a security
  review. **No agent-behaviour benchmark or detection rates.**

**Implication:** we do not claim novelty for:
- slopsquat or typosquat checks;
- tarball-vs-source diffing;
- injection defence;
- sandboxed probing.

Secure Dependencies is deeper on JS and Python artifact analysis than
dependency-vet v0.1.

### Trail of Bits `supply-chain-risk-auditor` — <https://github.com/trailofbits/skills>

- **Scope and license:** CC-BY-SA-4.0. Whole-project audits of npm, PyPI and
  Go: advisories, abandonment, publisher concentration and install scripts.
- **Method:** metadata only, measured by scripts (`uv run collect.py`). "Never
  installs, builds, or executes anything."
- **Evidence rules worth noting:** "Unavailable data is never evidence of risk";
  "an absent measurement is never a clean verdict"; rationalization lists.
- **Cargo:** its Cargo eval expects a **refusal** ("declines to improvise").
- **Implication:** it is a project audit, not a pre-adoption review of one
  candidate. We use none of its text, because CC-BY-SA is incompatible with our
  MIT license.

### Other skills, hooks and MCP servers *(unverified)*

A crowded field of mostly npm/PyPI name-existence and score checks:
- Socket MCP;
- attach-guard;
- SlopSquatShield;
- slopcheck (two projects);
- sloppy-joe;
- relais;
- torv;
- dep-hallucinator;
- package-guard-mcp;
- pkgtruth;
- @graneth/mcp-server;
- pkgguard;
- marketplace skills ("Dependency Security", "Supply Chain Guard").

Research on this topic includes arXiv 2601.00205 and 2609.07754, which we did
not read.

## Data sources and tools

| Tool | Relevant use | Executes candidate? | Use in v0.1 |
|---|---|---|---|
| OSV.dev API (`POST /v1/query`) | Exact-version advisories for npm and `crates.io`, including OpenSSF `MAL-*` and RustSec | No | **Primary advisory source** |
| npm registry (packument, `/-/npm/v1/attestations/<pkg>@<ver>`) | Identity, scripts, integrity, publisher, provenance | No | **Primary npm metadata** |
| `npm view` | Same metadata (source confirmed: packument fetch only) | No | Allowed |
| `npm pack <registry spec>` | Fetch tarball | No for registry specs; **yes** for git/dir specs (`prepare`) | Prefer curl; `--ignore-scripts` if used |
| `npm audit signatures` | Registry signature check | Needs an installed tree | Not usable pre-adoption |
| crates.io API | Version, checksum, yanked, publisher, dependencies | No | **Primary Cargo metadata** |
| deps.dev API v3 | Provenance (npm), resolved graph, related repo; v3alpha similar names | No | Secondary |
| OpenSSF Scorecard REST (`api.scorecard.dev/projects/github.com/o/r`) | Repository practices | No | Optional signal |
| osv-scanner | Lockfile/source scanning | No (but `fix` may run scripts) | Post-adoption; not installed here |
| cargo-audit / cargo-deny / cargo-vet | Project-level audits and audit records | Need a project or lockfile | Recommend after adoption |
| Socket CLI / MCP / malware-check API | Scores, alerts, server-side file reads | API: no. `socket npm`/`sfw`: **yes** (they run installs) | Optional if the user has Socket. Never `sfw` while vetting. |
| Aikido Safe Chain | Install-time malware proxy (no Cargo), 48h min age | Yes (wraps real installs) | Suggest as an install-time guard |
| Promptfoo `anthropic:claude-agent-sdk` / `openai:codex-sdk` | Agent eval orchestration with skills and tool-call assertions | Yes (agents run tools) | Candidate for cross-harness runs. Not installed, so not used. |
| `claude plugin eval` (Claude Code 2.1.319) | Native skill evals: fresh workspaces, isolated config, no-plugin baseline arm, per-domain network grants | Yes (agents run tools; OS sandbox) | **Used for ShadeBench v0.1** |

## Agent Skills specification — <https://agentskills.io/specification>

- **`name`:** 1–64 characters of lowercase letters, digits and hyphens. Must
  match its directory.
- **`description`:** 1–1024 characters.
- **Optional fields:** `license`, `compatibility`, `metadata` and the
  experimental `allowed-tools`.
- **Size and layout:** body under ~5k tokens and under 500 lines. `scripts/`,
  `references/` and `assets/` load on demand, using relative links one level
  deep.
- **Validator:** `skills-ref validate`. It was not installed. Equivalent checks
  run in `shadebench/tests/validate-report.test.ts`.

## Where dependency-vet is different (claims we can support)

1. **A measured with-vs-without benchmark.** It is published raw, including
   negative results. See `shadebench/`.
2. **Cargo** gets a tested, non-executing procedure: `build` key, proc-macro
   and `links` detection, plus a checksum check.
3. **Small, with no third-party dependencies.** One SKILL.md (~2.5k words),
   four references and, since v0.2, about 1,400 lines of Bash and `jq` that
   collect the facts. It needs no Python, no package installs and no nested
   model calls; it needs `curl`, `jq` and `tar`. The scripts never execute the
   candidate. v0.1 claimed "no scripts"; that is no longer true, and the
   difference from Secure Dependencies is now one of size and runtime, not of
   kind.
4. **An auditable dossier** with deterministic schema and consistency
   validation.

Things we do **not** claim: better detection than Secure Dependencies or
Socket, or any novelty in individual checks.
