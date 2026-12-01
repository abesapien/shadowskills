# Changelog

## v0.1.0: experimental preview (unreleased, pending owner review)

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
  - raw results and redacted traces for all 516 benchmark runs.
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
