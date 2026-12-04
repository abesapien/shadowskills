# Limitations (v0.2.0)

`dependency-vet` is an experimental instruction set for coding agents. Read
this before relying on it.

## It is guidance, not enforcement

- **The skill ships executable code.** Since v0.2 an agent runs
  `scripts/vet-npm.sh` or `scripts/vet-cargo.sh` with your permissions. They
  are read-only by design and tested offline against hostile input, but they
  are code you should read before trusting. [SECURITY.md](../SECURITY.md) says
  what they reach and how to audit them.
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
- **The scripts decide only the mechanical part.** `install_execution: pass`
  from a script means the archive matched the registry digest and showed no
  hooks, native files, manifest mismatches or listing flags. No file content
  was reviewed.
- **Archive handling was checked against the real installers, on a sample.**
  The scripts list an archive with the system `tar` and flag forms that npm or
  cargo might read differently. A review on 2026-12-03 ran about 24 crafted
  archives through npm 10.9 and cargo 1.99 in containers and found no wrong
  `pass`: the scripts' listing was a superset of what npm extracted. That is
  one npm version, one cargo version and the tricks one reviewer built. A
  case-insensitive file system was not tested with real npm, and the scripts
  were not run end to end under GNU tar in that review (the offline tests do
  that).
- **The scripts over-flag some harmless archives.** Bytes after the end of the
  archive, a second gzip member or an unknown entry type make
  `install_execution` need judgement although npm ignores them.
- **`release_age` is cross-checked with one other source.** The scripts
  compare the registry's publish time with deps.dev's and do not pass when they
  differ by a day or more, or when deps.dev has no record of a release the
  registry calls old. When deps.dev cannot be reached, the verdict rests on the
  registry alone and the note says so. deps.dev builds its data from the
  registries, so this catches an altered response, not a registry whose own
  records are wrong.
- **`Cargo.toml` is read strictly, without a TOML parser.** A manifest that is
  not in the plain form `cargo publish` writes is refused, and the model must
  read it itself. The newest versions of the 300 most-downloaded crates were
  all accepted (2026-12-02); 3 of 40 pre-2017 versions were not.
- **`--read` refuses member paths with a space**, which includes every member
  of an `@types/*` package.
- **Non-registry sources get less.** For a git, URL, path or tarball source
  the scripts are not used; the model follows the reference recipes.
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
  `api.deps.dev`, `crates.io`, `static.crates.io`, `www.cisa.gov` (the Known
  Exploited Vulnerabilities list) and `api.first.org` (EPSS scores), plus
  optionally Scorecard. These services see which package names you are evaluating. Do
  not use them for confidential package names without approval.
- **The skill needs network-capable tools.** If Bash or WebFetch is denied, it
  will (correctly) `defer` everything.
- **The scripts need `jq` 1.6 or newer.** Without it they exit with a message
  and the model falls back to the `curl` recipes. There is no `jq`-free script
  path.
- **The scripts always query the public registries.** They are not used for a
  private-scope package.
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
- **The v0.2 comparison is narrower than the v0.1 evaluation.** It is one
  model (Opus), with skill only, not blind, five days after the v0.1 run it is
  compared with. The no-skill arm, Sonnet and Haiku were not re-run with v0.2.
- In the benchmark the scripts ran from the repository checkout, because the
  harness loads the plugin in place. A copied skill directory was tested
  separately by hand, not in the benchmark.
