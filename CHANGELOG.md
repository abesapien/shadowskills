# Changelog

## v0.2.0: deterministic vetting scripts (2026-12-03)

The first version published.

The mechanical parts of vetting move out of the model and into scripts shipped
with the skill. The model keeps the judgement.

### Added
- **`scripts/vet-npm.sh` and `scripts/vet-cargo.sh`.** One call fetches the
  registry metadata and the published archive, verifies its digest, lists it,
  reads its manifest, queries OSV (with a deps.dev cross-check, the CISA Known
  Exploited Vulnerabilities list and EPSS scores) and prints one JSON facts
  object with a mechanical verdict for each mandatory check. `--read` prints
  archive members for review between marker lines that carry a per-run token.
  Bash, `curl`, `jq` 1.6+ and `tar`; no third-party dependencies. They never
  install, build, extract to disk or run the candidate.
- **`scripts/check-dossier.sh`**: validates a dossier offline.
- **`references/facts.md`** and `assets/facts.schema.json`: every field,
  verdict, failure and exit code of the facts object.
- **Offline tests** for the scripts (`npm test`): recorded registry fixtures
  behind a stub `curl`, plus hostile names, registry responses and archives.
  They pass on macOS (bsdtar, Bash 3.2) and Linux (GNU tar, jq 1.6).
- `check-drift.sh` also compares the scripts with the reference recipes on two
  packages.
- A benchmark case for a shell with no network (`fb-script-no-network`).

### Changed
- `SKILL.md`: run the script first, fall back to the reference recipes, else
  every check is `unknown` and the decision is `defer`. Script output counts
  as a tool observation; a verdict may be lowered but never raised.
- The references `npm.md` and `cargo.md` are now the fallback.
- Without a shell, the skill no longer asks a subagent to find one.
- For a git, URL, path or tarball source the scripts are not used, and the
  advisory query by name is still made.
- Network hosts now include `www.cisa.gov` and `api.first.org`.
- The benchmark tools and tests were ported from Python to TypeScript that
  Node.js 22.18+ runs directly.
- The README no longer says the skill has no scripts. It has no third-party
  dependencies.

### Measured (see `shadebench/results/RESULTS.md`, section 12)
- All 17 cases, 3 runs each, with skill only, claude-opus-5-5, not blind,
  against the v0.1 post-review run:
  - labelled decisions 42/42 and valid dossiers 48/48, unchanged;
  - mean turns 7.7 → 6.0, cost $16.02 → $12.54 (22% lower), output tokens 29%
    fewer;
  - reference-file loads 22 → 0.
- The no-skill arm, Sonnet and Haiku were not re-run with v0.2.

### Security review (pre-release)
- Two reviews during development found 12 ways to get `install_execution:
  pass` for an archive that would run code, and 2 ways to forge tool output.
  All are fixed, each with a test.
- A third, independent review ran about 24 crafted archives through real npm
  10.9 and cargo 1.99 in containers. It found no wrong `pass` for install or
  build execution, no code execution, no write outside the scratch directory
  and no package text in the scripts' own sentences. It found one low-severity
  issue: `release_age` trusted the registry's publish time alone. Fixed: the
  date is now cross-checked with deps.dev. Details are in RESULTS.md, section
  13.

### Repository
- The raw benchmark runs (traces, harness results, reports, logs) moved out
  of the repository into one archive attached to the release. The per-run
  tables stay. `npm test` checks the published numbers against the tables,
  and against the traces when the archive is unpacked.
- Archived runs are redacted for e-mail addresses, home directories and temp
  paths.

### Known issues
- The publish-date cross-check was added after the benchmark runs. The offline
  tests and a live check of 13 packages cover it; the benchmark was not re-run.
- Some harmless archives are over-flagged (trailing bytes, a second gzip
  member, unknown entry types).
- `Cargo.toml` is accepted only in the plain form `cargo publish` writes;
  anything else is an `error` and the model must read it.
- `--read` refuses member paths with a space, which includes `@types/*`
  packages.
- There is no `jq`-free script path.
- The advisory-query rule for non-registry sources adds about 2.7 turns on the
  two cases it affects.

## v0.1.0: experimental preview (2026-11-30, not published on its own)

First release: one skill and its evaluation.

### Added
- **`dependency-vet` skill** (`skills/dependency-vet/`). Pre-adoption vetting of
  one exact npm or Cargo package version:
  - live identity, source, malware and vulnerability advisory, release-age and
    install/build-hook checks;
  - non-executing artifact inspection;
  - explicit `unknown` handling;
  - `recommend` / `defer` / `reject` decisions;
  - a JSON dossier (`assets/report.schema.json`, schema version 0.1).
  
  npm is tested. Cargo is experimental.
- **ShadeBench v0.1** (`shadebench/`):
  - 17 scenarios (8 dev, 9 held-out) with labels written before the skill;
  - inert canary fixtures;
  - a label drift check;
  - a deterministic trace analyzer and dossier validator, with unit tests;
  - results and redacted traces for all 516 benchmark runs (since v0.2.0 the
    traces are a release download, not repository files).
- Docs: README, PHILOSOPHY, SECURITY, prior art, limitations, spec review and
  plan.

### Measured (see `shadebench/results/RESULTS.md`)
- Held-out, paired, n=3 per arm, Claude Code 2.1.319 with claude-opus-5-5:
  - labelled decisions 18/18 vs 15/18 without the skill;
  - live advisory lookups 18/18 vs 10/18;
  - unvetted installs in the natural task 0/3 vs 3/3;
  - cost +68%.
- The unaided model was already correct on most explicit vetting decisions.
  The gains are in evidence discipline and in vetting before adoption.

### Security review (pre-release)
- An independent review found 5 high and 9 medium issues in the skill's own
  recipes and rules. Examples:
  - fail-open OSV errors;
  - npm manifest confusion;
  - PR-controlled policy and `.npmrc` token exfiltration;
  - jq injection.
  
  All are fixed. Testing the fixes found two zsh-specific recipe bugs, which are
  also fixed. A post-review regression on all 17 cases: 42/42 labelled
  decisions, 0 exec/install commands, 48/48 valid dossiers. Details are in
  RESULTS.md, sections 6–7.

### Known issues
- A post-held-out fix (deprecated or unneeded dependencies now `defer` with an
  alternative) was validated on dev and on one case only, not on a fresh
  held-out set.
- The reference shell recipes don't match narrow prefix allow-rules such as
  `Bash(curl:*)`.
- Only one harness (Claude Code) was tested, with three models (Opus, Sonnet and Haiku 5.5). Codex is untested.
- Fixed before release: Haiku wrote dates from memory. Timestamps now come from `date -u`, or are `null` when no shell is available. Verified on Haiku and Sonnet (RESULTS.md §11).
- There are no agent-level fixtures yet for manifest confusion or a PR-modified
  `.npmrc`.
- The "not needed" rule may over-defer (bcrypt deferred in favour of
  `crypto.scrypt`).
