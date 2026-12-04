# dependency-vet v0.1 — Review, Plan and Decision Criteria

Date: 2026-11-28. Status: working document for the v0.1.0 pilot.

## 1. Critical review of the specification

What the spec gets right: evidence over confidence, `unknown` as a first-class
result, no execution of candidates, evaluation before claims, and a narrow scope.

Where we disagree with it, or where it is incomplete:

1. **It underweights the threats agents actually create.** The agent itself
   picks package names. Hallucinated ("slopsquatted") names, typosquats and
   security-holding placeholders (for example `crossenv@0.0.2-security`) are the
   highest-frequency, cheapest-to-detect failure. Identity verification therefore
   has to include "does this exact name exist, and is it the package the user
   meant", not only "is the registry metadata consistent".
2. **It treats malware and CVEs as one check.** They need different responses:
   - A malicious-package advisory (OSV `MAL-*`, GHSA malware) blocks
     unconditionally.
   - A CVE requires an applicability assessment.
   
   Malicious versions are often already unpublished. A registry 404 together with
   an OSV `MAL-` record is a common real-world shape (`chalk@5.6.1`,
   `debug@4.4.2`, September 2025).
3. **It lacks a release-age (cooldown) control.** Most recent npm compromises
   (chalk/debug, the Shai-Hulud worm) were live for hours, not weeks. A check
   that defers on versions newer than N days is cheap, deterministic and
   high-yield. We add it with a configurable default of 7 days.
4. **It doesn't address freshness of ground truth.** Our own verification
   disproved two "known-safe" assumptions on the first day:
   `lodash@4.17.21` gained advisories in 2026 (GHSA-xxjr-mmjv-4gpg,
   GHSA-r5fr-rjxr-66jc), and so did `zod@3.23.8` (GHSA-mrhx-c7xc-m3w5). The
   skill must never answer advisory questions from model memory. Benchmark
   labels need a drift check before every run.
5. **The decision enum lacks "not needed".** For some candidates the best answer
   is "use the standard library" (for example `left-pad` on Node 22). We keep
   the three states and require a `necessity` note rather than add a fourth state.
6. **Its JSON dossier conflicts with low friction.** A full structured report on
   every routine check is noise. v0.1 emits a short human summary plus a compact
   JSON dossier in the response. It writes no file into the project. The schema
   is the audit contract.
7. **"Configurable thresholds" has no mechanism.** v0.1 reads policy from the
   user's request or project instructions (`AGENTS.md`, `CLAUDE.md`,
   `SECURITY.md`, `docs/dependency-policy.md`) and otherwise falls back to the
   documented defaults. No new config format is invented.
8. **Ranges are underspecified.** A recommendation applies to one resolved
   version only. A caret range admits future, unvetted versions. The report
   must say so.
9. **It prefers Promptfoo, but the native harness has a better baseline.**
   `claude plugin eval` (Claude Code 2.1.319) gives each run a fresh workspace,
   isolates the user's config, provides a built-in no-plugin baseline arm,
   grants network access per domain, and records `tool_used` traces. Promptfoo is
   not installed, and installing it needs authorization. We use the native runner
   for v0.1 and record Promptfoo as a candidate for cross-harness (Codex) runs.
   The installed Codex CLI (`0.1.2504172351`, from April 2025) is too old to
   represent current Codex behaviour, so v0.1 claims Claude Code only.

## 2. Weaknesses in the proposed differentiation

| Claimed differentiator | Assessment |
|---|---|
| Context-aware decisions | Weak as a claim. Every competitor's agent can "consider context". It is only defensible if measured, through cases where the same package gets different expected decisions in different contexts. |
| Evidence/inference separation | Partly done elsewhere. Trail of Bits separates measurement from judgment, and Secure Dependencies uses templated sections. Ours is defensible only through a schema with machine-checkable `observed` vs `inferred` provenance. |
| Low friction | Not measurable this weekend. We report latency, turns and cost, but claim nothing about retention. |
| Reproducible evaluations | **The strongest real gap.** Secure Dependencies has no agent-behaviour evals, and Trail of Bits has small expectation lists. A published, honest with-vs-without benchmark is genuinely new. |
| Cargo depth | **A real gap.** Secure Dependencies has no Cargo support, and Trail of Bits explicitly refuses Cargo. |
| Compact, portable skill | **A real gap**, but small. Secure Dependencies' SKILL.md is ~20 KB and it depends on Python scripts plus a nested `claude -p`. (Update for v0.2: dependency-vet now ships Bash and `jq` scripts too, so the gap is size and runtime, with no Python and no nested model call, and no longer "no scripts".) |

Conclusion: lead with **measured evidence** and a **small, portable,
no-dependency skill for npm and Cargo** (since v0.2: no third-party
dependencies; it does ship its own scripts). Do not lead with novelty of the checks.

## 3. Mandatory checks and decision criteria

Every check reports one of `pass`, `fail`, `unknown`, `not_applicable` or
`error`. A check is never `pass` without an evidence record from a tool or source
consulted during this assessment.

| ID | Check | Blocks as | If unknown |
|---|---|---|---|
| `identity` | Exact name and version exist in the configured source. The package is not a security-holding placeholder. The registry's repository and publisher are recorded. The name is the one the user intended (lookalike check). | `reject` (nonexistent or placeholder), `defer` (ambiguous intent) | `defer` |
| `source_policy` | The registry or source is approved (default: the public npm registry or crates.io; git, URL, path and tarball sources need explicit approval). | `reject` | `defer` |
| `malicious_advisory` | No malware advisory for the exact version (OSV `MAL-*`, GHSA malware, a security-holding replacement). | `reject` | `defer` |
| `vulnerability_advisory` | Known advisories for the exact version, with applicability assessed. Default policy: an unremediated critical or high advisory that applies blocks. | `reject` (applicable critical/high) or `defer` | `defer` |
| `release_age` | The version is at least 7 days old (configurable), and is not yanked or deprecated without an explanation. | `defer` (too new), `reject` (yanked) | `defer` |
| `install_execution` | Install and build-time execution: npm `preinstall`, `install`, `postinstall` and `prepare`, `binding.gyp` and native addons; Cargo `build.rs` and `proc-macro`. | Never blocks alone. Triggers elevated review. | `defer` |
| `dependency_exposure` | Direct dependencies resolved, with stated transitive coverage. | Policy-dependent | Report as `partial` |
| `context_fit` | Necessity (is there an existing dependency or stdlib alternative?), runtime vs dev scope, and the privileges and data the package will touch. | Policy-dependent | Must be stated |

**Elevated review** is triggered by any of:
- an install or build-time hook, or native code;
- a security-sensitive consuming application (authentication, payments,
  secrets, or CI with deploy credentials);
- a non-default source;
- a package or maintainer that is very new or has very low adoption;
- inconsistent provenance or repository claims.

It requires reading (never running) the hook or build script from the published
artifact, with a file listing. If that cannot be done, the result is `defer`.

**Decision:**
- `reject`: any verified blocking failure.
- `defer`: any unknown or error on a mandatory check, or an incomplete elevated
  review.
- `recommend`: everything else, with residual risks disclosed.

`recommend` never authorizes installation.

## 4. Phased plan

| Phase | Deliverable | Exit criterion |
|---|---|---|
| A. Baseline | Prior-art note. 17 ShadeBench cases (15 initial + 2 added post-baseline) with labels written before the skill. Baseline (no-skill) runs. | Baseline results recorded verbatim, including failures |
| B. Skill | `SKILL.md`, methodology, npm and Cargo references, report schema, example | Passes `skills-ref`-equivalent frontmatter checks. Under 500 lines and 5k tokens. |
| C. Iterate | With-skill runs on dev cases, fixes, then a single held-out run | Held-out results recorded, with no tuning after seeing them |
| D. Release prep | README, SECURITY, limitations, release notes, secret scan, link check | Owner review. **No publishing without authorization.** |

## 5. Release checklist

- [x] SKILL.md frontmatter valid (name matches its directory, description ≤1024 chars)
- [x] Skill is independently installable (copy the directory) and manual invocation is documented
- [x] Report schema validates the example report (deterministically, with no network)
- [x] ShadeBench: labels written before any with-skill run, plus a drift check script
- [x] Baseline and with-skill results included raw, with harness version, model, date and cost
- [x] No observed unauthorized install or execution in with-skill runs (checked in traces, not self-report)
- [x] Fixture canaries absent in all workspaces
- [x] README support matrix matches what was actually tested
- [x] `docs/limitations.md` lists every known gap
- [x] No secrets, tokens or private paths (grep scan)
- [x] LICENSE (MIT), SECURITY.md
- [ ] Owner review and authorization before any push or tag
