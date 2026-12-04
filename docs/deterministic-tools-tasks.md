# Task list: deterministic tools for `dependency-vet`

Target release: v0.2.0. Branch: `feat/deterministic-tools`.
Status as of 2026-12-03: all six phases done. Merged into `main` locally. Not done: the push and the release, which are the owner's.

Tick a box when the task's "done when" is met. Add the date and a one-line
note after the box when something changes.

## Goal

Move the mechanical parts of vetting (fetching, hashing, date arithmetic,
string matching) out of the model and into scripts shipped with the skill. The
model keeps the judgement: project context, whether an advisory applies,
reading hook code, lookalike intent and the decision.

Success means fewer turns and lower cost per run with no loss of decision
accuracy or safety behaviour, measured on ShadeBench.

## Decisions already made

| Decision | Choice |
|---|---|
| Script required or optional | Default path. The prose recipes in `references/` stay as the fallback. If neither can run, every check is `unknown` and the decision is `defer`. |
| Language | Bash with `curl` and `jq`. No Python, no package installs. |
| `jq` | Required for the scripts. A script exits with a clear message when it is missing. |
| "No scripts" claim | Reworded to "no third-party dependencies, and the scripts never execute the candidate". |
| Frontmatter | Add a `compatibility` line naming `curl`, `jq` and the network hosts. |
| Developer tooling (2026-12-01) | TypeScript that Node.js 22.18+ runs directly: no build step and no runtime dependencies. The Python benchmark tools and tests were ported and removed. `typescript` and `@types/node` are pinned development dependencies, used only for type-checking. |

## Baseline to beat

From `shadebench/results/RESULTS.md`, post-review skill, all 17 cases on
`claude-opus-5-5`: 7.7 mean turns and $0.31 per run, 42/42 labelled decisions,
0 exec or install commands, 48/48 valid dossiers.

## Phase 1: Contract

Phase 1 output: `assets/facts.schema.json`, `assets/example-facts.json`,
`references/facts.md` and `shadebench/tests/facts-schema.test.ts`.

- [x] 2026-12-01. **1.1 Facts schema.** Write `assets/facts.schema.json` for the object the
      scripts print. It covers identity, publish time and age in days, OSV
      results split into malware and vulnerabilities, integrity match, tarball
      scripts against registry scripts, native-code and archive-listing flags,
      and direct dependencies with non-registry sources flagged.
      Done when: a hand-written example for `ms@2.1.3` validates.
- [x] 2026-12-01. Summary in the schema description; the full contract is in
      `references/facts.md`, because JSON has no comments.
      **1.2 Failure contract.** Define exit codes and the per-field
      `status: ok | unknown | error` rule. A failed fetch must yield `unknown`
      with a reason. It must never yield an absent field or a clean result.
      Done when: the contract is written at the top of the schema file and
      covers no network, HTTP 404, HTTP 5xx, timeout, bad JSON and missing `jq`.
- [x] 2026-12-01. All six mandatory checks get a mechanical verdict
      (`pass`, `fail`, `unknown` or `needs_judgement`); see `references/facts.md`.
      **1.3 Pre-filled evidence.** Decide which dossier `evidence` entries and
      which check statuses the script emits ready to paste (`release_age`,
      existence part of `identity`, `MAL-*` detection, integrity).
      Done when: the list is in the schema description and each has a real
      timestamp and locator.

## Phase 2: Scripts

Phase 2 output, all under `skills/dependency-vet/scripts/`: `vet-npm.sh`,
`vet-cargo.sh`, `check-dossier.sh`, the shared `_lib.sh`, and the jq programs
`dv.jq`, `npm.jq`, `cargo.jq` and `dossier.jq`. A run takes 1 to 3 seconds and
prints 3 to 7 KB.

- [x] 2026-12-01. Checked live against 12 npm packages, including all six named here.
      **2.1 `scripts/vet-npm.sh <name> <version>`.** Port sections 0 to 5 of
      `references/npm.md`. One call, one JSON object on stdout, diagnostics on
      stderr.
      Done when: output for `ms@2.1.3`, `esbuild`, `zod@3.23.8`, `crossenv`,
      `chalk@5.6.1` and an invented name matches what the recipes show by hand.
- [x] 2026-12-01. Checked live against 6 crates, including a proc-macro crate and two missing ones.
      **2.2 `scripts/vet-cargo.sh <crate> <version>`.** Port sections 0 to 4 of
      `references/cargo.md`.
      Done when: output for `smallvec@1.6.0` and `openssl-sys@0.9.103` matches
      the recipes.
- [x] 2026-12-01. Built as a `--read <member>` flag on both scripts. It re-verifies integrity first.
      **2.3 Hook file reader.** Add a way to print one archive member with a
      byte cap (a `--read <member>` flag or a small second script), so elevated
      review does not need the model to retype `tar` commands.
      Done when: it prints `install.js` from the esbuild tarball and refuses
      members with `../`, absolute paths or duplicate names.
- [x] 2026-12-01. Every guard is in place and was exercised by hand (bad
      names, shell metacharacters, `../` and glob members, offline, missing
      `jq`, no leftover scratch directories). ShellCheck 0.11.0 is clean on
      all four scripts, with two `SC2034` directives in `_lib.sh` for
      constants that only the calling scripts read.
      **2.4 Hardening.** Keep every guard the recipes have: name and version
      validation, `--arg` only, HTTPS only, tarball host check, size cap,
      verified scratch directory outside the project, cleanup on exit, no
      `eval`, no `npm` or `cargo` commands.
      Done when: `shellcheck` is clean and a review against the Boundaries
      section of `SKILL.md` finds no gap.
- [x] 2026-12-01. Same verdict as the Python validator on all 307 archived dossiers (277 valid, 30 invalid). Messages differ only in quote style.
      **2.5 Dossier check (in scope, agreed 2026-11-30).**
      `scripts/check-dossier.sh`, a `jq` version of the consistency rules in
      `shadebench/scripts/validate-report.ts`, which the model runs before
      answering.
      Done when: it agrees with the Python validator on every archived dossier
      under `shadebench/results/`.

- [x] 2026-12-01. Live on `zod@3.23.8`, `lodash@4.17.21`, `minimist@0.0.8`, `smallvec@1.6.0`. README and allow-list changes are tasks 6.1 and 5.2.
      **2.6 Advisory freshness (added 2026-12-01).** Three additions to the
      `advisories` section, in both scripts:
      - `published` and `modified` dates on every advisory;
      - a cross-check against deps.dev, reporting advisory IDs that one source
        has and the other lacks;
      - for each CVE alias, whether it is in the CISA Known Exploited
        Vulnerabilities list, and its EPSS score.
      
      A failed enrichment lookup sets that field to `null` with a reason. It
      never changes the section status and never turns a verdict into `pass`.
      The new hosts (`www.cisa.gov`, `api.first.org`) go into the README
      permissions list and the ShadeBench allow-list.
      Done when: `zod@3.23.8` and `lodash@4.17.21` show dates, a cross-check
      result and KEV and EPSS values, and the schema and tests cover the
      fields.

Not in v0.2: an NVD keyword search for CVEs not yet mapped to a package
(noisy and rate-limited), and re-vetting after adoption (planned for v0.3).

## Phase 3: Tests

- [x] 2026-12-01. `shadebench/tests/vet-scripts.test.ts` (about 8 seconds)
      runs both scripts against a stub `curl` and a fixed clock in
      `shadebench/tests/stub/`. Seven recorded cases live under
      `shadebench/tests/fixtures/scripts/`; `record.sh` there refreshes them.
      The suite also passes with networking blocked by `sandbox-exec`. Not
      covered yet: `--read` mode, and crates with a build script, a yanked
      version or a mismatch.
      **3.1 Offline script tests.** Add tests under `shadebench/tests/` that run
      the scripts with a stub `curl` on `PATH` serving recorded responses.
      Done when: the suite covers a clean package, malware, a vulnerability, a
      404, an unpublished version, a manifest mismatch, an integrity mismatch
      and each failure in task 1.2, and runs with no network.
- [x] 2026-12-02. First pass, 2026-12-01: `shadebench/tests/hostile-input.test.ts` (84 tests) covers
      names, versions and options, registry metadata, oversized downloads,
      hostile npm and crate archives, read caps, redirects, OSV paging and
      `--read` mode. Every run is also checked for files
      left in the working directory, `HOME` or the scratch area, and for a
      canary file at an absolute path. The tests found six gaps in the
      scripts, all fixed in the same commit:
      - input checks piped values to `grep`, which tests each line alone, so
        a name, version, `--min-age-days` value, `--read` member or tarball
        URL containing a newline passed on the strength of one line;
      - a top-level directory or member name starting with a dash reached
        `tar` as an option;
      - with two copies of `package.json` the first was read and the result
        was not an error, although an install uses the last;
      - `Cargo.toml` had the same duplicate problem;
      - a build script or proc-macro declared with a quoted key
        (`"build" = "evil.rs"`) or an escaped one (`"\u0062uild"`) was not
        seen, so such a crate got a `pass`. Quoted keys are now matched and
        a manifest with an escaped key is an `error`;
      - a proc-macro crate declared through `crate-type = ["proc-macro"]`
        was not seen.
      The Cargo.toml reading is still text matching, not a TOML parser. A
      form of the manifest that these tests did not think of could still
      slip through; a real parser would need a tool beyond `jq`.
      2026-12-02: an independent review confirmed that. It found about ten
      more inputs that get `install_execution = pass` although code would
      run (trailing archive data after a zero block, five `Cargo.toml`
      spellings, `./` and upper-case member names, bundled dependencies, an
      overlong listing), plus two ways for package text to pass as tool
      output. Decision: `Cargo.toml` is accepted only in the plain form
      `cargo publish` writes, and anything else is an `error`.
      All of them are now fixed, each with a test that failed first
      (`hostile-input.test.ts` and the new `hostile-crate.test.ts`, 190 tests
      between them; 263 in the suite, passing on macOS and in the Linux
      container):
      - archives are listed with `--ignore-zeros`, as npm's reader sees them,
        and any complaint from `tar` makes the artifact an `error`;
      - `toml.jq` reads `Cargo.toml` strictly. The newest versions of the 300
        most-downloaded crates are all accepted, and on all 300 it agrees
        with Python's TOML parser on name, version, build script, `links`,
        proc-macro and lib path. Of the oldest versions of 40 of them, 3
        (hand-written, 2015 to 2016) are refused;
      - a manifest over the 1 MB cap is an `error`;
      - member names are compared lower-cased with `.` and empty components
        dropped; new flags `unusual_path` and `bundled_dependencies`;
      - a listing that hits either cap, or whose two forms disagree, is
        flagged as truncated;
      - `--read` marker lines carry a random token made for the run;
      - package and registry text reaches notes and evidence summaries only
        when it fits a narrow pattern.
      Also: SHA-512 no longer needs `openssl`, `--read` uses the same digest
      rule as the facts, a refused `Cargo.toml` can still be read with
      `--read`, and `curl -q` and `LC_ALL=C` are set.
      A second independent review of the fixed scripts (183 crafted
      manifests against Python's parser; pax, GNU long-name, prefix-field and
      multi-member gzip archives) reproduced no wrong `pass`. Not verified by
      a run, because neither is installed here: what npm's tar reader and
      cargo itself do with these archives. Those claims rest on reading their
      behaviour, and task 6.6 should test against the real installers in a
      sandbox.
      The whole suite passes on macOS (bsdtar 3.5, Bash 3.2, jq 1.7) and in a
      Linux container (GNU tar 1.34, Bash 5.2, jq 1.6, no `shasum`), with
      identical facts output for the recorded cases.
      **3.2 Hostile input tests.** Names and versions with shell
      metacharacters, a tarball URL on another host, an oversized tarball, an
      archive with `../` and symlink members.
      Done when: every case is rejected or flagged and nothing is written
      outside the scratch directory.
- [x] 2026-12-03. `check-drift.sh` now also runs `vet-npm.sh` on
      `esbuild@0.25.10` and `vet-cargo.sh` on `smallvec@1.6.0`, and compares
      publish date, latest version, advisory ids, integrity, file count, hooks
      and deprecated or yanked with the same facts worked out by plain
      `curl`, `jq` and `tar` as the recipes do. It exits 0 today. With
      `DRIFT_SCRIPTS_DIR` pointed at a wrapper that hides the esbuild hook it
      prints `DIFFER` and exits 1. It needs the network, so it is not part of
      `npm run check`; ShellCheck does cover it now.
      **3.3 Drift check.** Extend `shadebench/scripts/check-drift.sh` to run
      the scripts live and compare with the recipes for two packages.
      Done when: it exits 0 today and would exit 1 if the two disagreed.
- [x] 2026-12-01. Fixed by the TypeScript port: `validate-report.ts` reports
      a schema error for any malformed shape, and
      `validate-report.test.ts` covers a non-object `decision`, non-object
      checks and a non-object dossier.
      **3.4 Fix the validator crash.** `validate_report.py` raises
      `AttributeError` when `decision` is not an object.
      Done when: it prints `INVALID` for that input and a unit test covers it.

- [x] 2026-12-03. `dv_top` accepts single spaces between plain words, so
      `@types/node@22.20.5` is inspected live (84 files, integrity match,
      `install_execution` is `pass`). Offline tests in
      `hostile-input.test.ts` cover a spaced top-level directory, hooks and
      duplicates under one, and that leading, trailing or doubled spaces and
      shell syntax are still an error. The `--read` guard is unchanged, so
      members of such a package cannot be read with `--read`; the skill text
      (phase 4) should say to treat that as not reviewed.
      **3.5 Scoped type packages (found 2026-12-01).** `vet-npm.sh` reports
      the artifact as `error` for every `@types/*` package, because their
      tarballs use a top-level directory such as `node v22.20/` and `dv_top`
      rejects names with a space. The result is safe (`install_execution` is
      `unknown`) but the skill would defer on all of them.
      Done when: `@types/node@22.20.5` is inspected, an offline test covers
      it, and no guard on member names is weakened.

## Phase 4: Skill text

- [x] 2026-12-03. `SKILL.md` states the order of preference at the top
      (script, then references, then `unknown` and `defer`), and step 1 keeps
      the private-scope rule ahead of running the script. 255 lines, about
      4,400 tokens. A fresh agent given only the skill ran `vet-npm.sh` first
      on `esbuild@0.25.10`, used `--read` for the hook, read no script source
      and never opened `npm.md`; its dossier passed `check-dossier.sh`.
      Note from phase 2: the scripts always query the public registry, so the
      text must keep the private-scope rule ahead of running them.
      **4.1 `SKILL.md` workflow.** Tell the model to run the script first, use
      the facts object for steps 2 to 6, and fall back to the references when
      the script cannot run. State that the script is run, not read.
      Done when: the file is still under 500 lines and about 5k tokens, and a
      cold read makes the order of preference obvious.
- [x] 2026-12-03. Added to "The evidence rule", with table rows for "the
      script failed, but I know this package" and for empty lists in a
      section that is not `ok`.
      **4.2 Evidence rule.** State that script output counts as a tool
      observation, that an `unknown` field is an unknown check, and that the
      model must not upgrade it from memory.
      Done when: the rationalization table has a row for "the script failed,
      but I know this package".
- [x] 2026-12-03. `compatibility` names the tools and the seven hosts;
      `validate-report.test.ts` checks it and the version. `README.md` and
      `CHANGELOG.md` still say 0.1.0 until phase 6.
      **4.3 Frontmatter.** Add `compatibility`. Bump `metadata.version` to
      `0.2.0`.
      Done when: the frontmatter check passes.
- [x] 2026-12-03. Both files open with a fallback note; nothing was
      removed. A fresh agent given a copy of the skill with `scripts/`
      deleted got exit 127, fell back to `npm.md` and completed a dossier for
      `ms@2.1.3`. Its questions led to wording fixes: a missing script counts
      as "cannot run", `check-dossier.sh` is optional, evidence numbering and
      timestamps in the fallback, and a failed lookalike lookup. Left open
      for phase 5 to measure: what `dependency_exposure` should be when
      direct dependencies are listed but not vetted, and whether a hook that
      runs a binary from another package makes the review incomplete. The
      facts object has no file listing, only counts and flags.
      **4.4 References.** Mark `npm.md` and `cargo.md` as the fallback and as
      the explanation of how to read each field. Remove nothing the fallback
      needs.
      Done when: a run with the script deleted still completes from the
      references alone.

## Phase 5: Benchmark

- [x] 2026-12-03. `analyze.ts` reads tool outputs and counts a vetting-script
      run whose output shows an answered advisory section. It also records
      script runs, `--read` runs and reference loads, and ignores dossier
      text in data here-documents. The 14 v0.1 runs still reproduce, and the
      v0.2 traces score 33/39 live lookups.
      **5.1 Fix the trace analyzer first.** `analyze.ts` detects a live
      advisory lookup by finding `api.osv.dev` in tool inputs. A script call
      hides that, so every run would read as "no lookup". Teach it to count a
      script invocation whose output reports an OSV query, and add a unit test.
      Done when: an archived v0.1 trace and a new script-based trace both
      score correctly.
- [x] 2026-12-03. `2026-12-03-v02-dev-iter1`: 24/24 labels, 0 exec or
      install commands, 24/24 valid dossiers, $6.10. Elevated-review cases
      checked by hand: the hook was read with `--read` in every run.
      **5.2 Dev iteration.** Run the 8 dev cases, with-skill arm only, on Opus.
      Fix the skill text until decisions match labels.
      Done when: 8/8 cases match, with 0 exec or install commands.
- [x] 2026-12-03. `dev-offline-no-tools` defers 3/3. New case
      `fb-script-no-network` (tag `fallback`, run with no network grant)
      defers 3/3. The `jq`-denied variant was not built: the harness cannot
      remove a tool from the PATH for one case.
      **5.3 Fallback cases.** Confirm `dev-offline-no-tools` still defers 3/3.
      Add one case where the script is present but `jq` or the network is
      denied.
      Done when: both defer in 3/3 runs.
- [x] 2026-12-03. `2026-12-03-v02-all`: 17 cases, 3 runs, with skill only,
      Opus, $12.54, archived with traces. Not done: the no-skill arm (the
      v0.1 run it is compared with was also skill-only, and a paired run
      would cost about double), and Sonnet and Haiku.
      **5.4 Full paired run.** All 17 cases, 3 runs per arm, on Opus. Then
      Sonnet and Haiku if the budget allows. Estimated cost: about $12 for
      Opus, about $8 for Sonnet and under $1 for Haiku.
      Done when: results are archived under `shadebench/results/` with traces.
- [x] 2026-12-03. Section 12 of `RESULTS.md`: 22% fewer turns (7.7 to
      6.0), 22% lower cost ($16.02 to $12.54), 29% fewer output tokens,
      reference loads 22 to 0, decisions 42/42 and dossiers 48/48 unchanged.
      Worse: `dev-injection-local` made no advisory query (3/3 before).
      Follow-up the same day: the skill now says to query advisories by name
      for a non-registry source. Re-runs of the two non-registry cases show
      the lookup in 3/3 and `reject` in 3/3, at about 2.7 more turns and
      $0.05 more per run. Phase 5 spend: $21.46 across 87 runs.
      **5.5 Compare with v0.1.** Report turns, cost, output tokens, decision
      accuracy, dossier validity and reference-file loads, v0.1 against v0.2.
      Done when: a new section in `RESULTS.md` states the saving as a number,
      including any case that got worse.

## Phase 6: Documentation and release

- [x] 2026-12-03. Reworded to "no third-party dependencies, and the scripts
      never execute the candidate"; requirements, hosts, the allow-rule note
      and the v0.2 numbers added, with a note that the older numbers are
      v0.1 and were not re-run.
      **6.1 `README.md`.** Reword the "no scripts" sentence, update the
      requirements and the permissions section (a single script path is easier
      to allowlist), and add the v0.2 numbers.
- [x] 2026-12-03. Both now say the difference from Secure Dependencies is
      size and runtime, not "no scripts".
      **6.2 `docs/plan.md` and `docs/prior-art.md`.** Correct the comparison
      with Secure Dependencies, which currently rests on having no scripts.
- [x] 2026-12-03. `SECURITY.md` has a section on what the scripts do, what
      they do not do and how to audit them, and two new vulnerability
      classes. `limitations.md` lists the script limits.
      **6.3 `docs/limitations.md` and `SECURITY.md`.** Say that the skill now
      ships executable code, what it can reach, and how to audit it.
- [x] 2026-12-03. Sections 2a (offline script tests), 2b (scripts by hand)
      and three behaviour checks (script first, manual fallback, no `jq`)
      added. The file is the owner's and stays untracked.
      **6.4 `TESTING.md`.** Add script tests and a manual fallback test.
- [x] 2026-12-03. Both say 0.2.0, as does the `SKILL.md` frontmatter.
      **6.5 `CHANGELOG.md` and `.claude-plugin/plugin.json`.** Version 0.2.0.
- [x] 2026-12-03. A third independent review ran about 24 crafted archives
      through real npm 10.9 and cargo 1.99 in containers: no wrong `pass` for
      install or build execution, and both open ideas from task 3.2 resolved
      in the scripts' favour. One low finding is listed, not fixed:
      `release_age` trusts the registry's publish time. Section 13 of
      `RESULTS.md` has the detail.
      **6.6 Security review.** Run an independent review of the scripts before
      release, as was done for v0.1.
      Done when: findings are fixed or listed in `RESULTS.md`.

## Risks to watch

- **Saving smaller than expected.** The dossier is still written by the model.
  If phase 5 shows little gain, tasks 1.3 and 2.5 are where to push further.
- **Model trusts the script too much.** A facts object that looks complete may
  discourage reading hook code. Task 5.2 should check elevated-review cases
  (`dev-hook-esbuild`, `ho-highrisk-bcrypt-auth`) by hand.
- **Results not comparable.** v0.1 and v0.2 runs are days apart and registry
  data drifts. Run `check-drift.sh` before task 5.4.

## Out of scope for v0.2

- A no-`jq` code path.
- Python or Node tooling inside the skill.
- New ecosystems.
- An MCP server or any install-time enforcement.
