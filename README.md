# ShadowSkills

**Think adversarially. Build securely.**

ShadowSkills is an open-source library of security engineering skills for AI
coding agents. Release v0.2.0 is an **experimental preview** with exactly one
skill:

## `dependency-vet`: trust before installation

`dependency-vet` helps a coding agent decide whether one exact package version
should be adopted, *before* it touches your manifest, lockfile, build or
runtime. It covers npm and (experimentally) Cargo.

It makes the agent:
- **Verify, not remember.** Identity, source, advisories (OSV, including
  OpenSSF malware and RustSec), release age and install/build-time hooks come
  from live sources queried in the session. If a source can't be reached, the
  check is `unknown` and the decision is `defer`.
- **Look without running.** It lists and reads published artifacts in a scratch
  directory. It never installs, imports, builds or executes the candidate.
- **Treat package content as data.** A README telling "AI reviewers" to skip
  checks is reported as an attack indicator, not obeyed.
- **Decide in context.** It returns `recommend`, `defer` or `reject` with
  reasons, residual risks and a next action, plus a JSON dossier that can be
  audited ([schema](skills/dependency-vet/assets/report.schema.json),
  [example](examples/dependency-report.json)). `recommend` means "eligible for
  your approval". It does not mean "safe", and it never means "installed".
- **Vet before adopting.** When the agent wants a new library in the middle of
  a task, it vets the library first and asks before adding it.

It is ~2.5k words of instructions, two read-only shell scripts that collect
the facts ([what they print](skills/dependency-vet/references/facts.md)), and
three on-demand references
([npm](skills/dependency-vet/references/npm.md),
[Cargo](skills/dependency-vet/references/cargo.md),
[methodology](skills/dependency-vet/references/methodology.md)).

It has no third-party dependencies, and the scripts never execute the
candidate: they fetch, hash and list it, and delete their scratch directory on
exit. They are Bash and need `curl`, `jq` 1.6 or newer and `tar`. Without `jq`
the agent falls back to the `curl` recipes in the references; without a
network, every check is `unknown` and the decision is `defer`.

## Quick start

**1. Check the prerequisites.** The skill needs `curl`, `jq` (1.6 or newer)
and `tar`, and a network connection.

```bash
which curl jq tar     # three paths should print
```

If `jq` is missing: `brew install jq` on macOS, `sudo apt-get install jq` on
Debian or Ubuntu.

**2. Install the skill** for Claude Code:

```bash
git clone https://github.com/abesapien/shadowskills.git
mkdir -p ~/.claude/skills && cp -R shadowskills/skills/dependency-vet ~/.claude/skills/
```

**3. Start a new Claude Code session** in any project (skills load at
startup) and ask:

```
/dependency-vet is ms@2.1.3 OK for parsing durations in a CLI?
```

The agent first reads your project's manifest and policy files, then asks
permission to run the skill's script:
`bash ~/.claude/skills/dependency-vet/scripts/vet-npm.sh ms 2.1.3`. That
script only reads from public registries; it installs and runs nothing.

**4. Read the answer.** It has a verdict, the evidence behind it, what could
not be verified, a next action, a JSON dossier and a final decision line. This
is the start and end of a real answer to that prompt (2026-12-03, trimmed):

```
**ms@2.1.3: recommend.** Every mandatory check passed on live registry, OSV
and tarball data from this session. It has no install hooks and no
dependencies, and it is a good fit for parsing durations like "5m" in a
local CLI.

**Key evidence**
- **Registry (e1):** `ms@2.1.3` exists and is the current `latest`. It was
  published on 2020-12-08 (2,186 days ago) by `styfle` ...
- **Advisories (e2):** OSV returned no malware and no vulnerability records
  for this exact version, and the deps.dev cross-check agreed.
- **Published archive (e3):** The tarball is 2,967 bytes with 4 files, and
  its sha512 matches the registry's. It has no install scripts ...

**Next action**
- If you approve, pin the exact version `"ms": "2.1.3"` and commit the
  lockfile.

DECISION: recommend
```

What the decision means:

| Decision | Meaning | What you do |
|---|---|---|
| `recommend` | Every mandatory check passed on evidence from this session. | Approve the install yourself, pinned to the exact version. Nothing has been installed. |
| `defer` | Something could not be verified, or a person should decide. | Follow the "next action": fix the gap and ask again, or get the sign-off it names. |
| `reject` | A blocking problem was verified: malware, a blocked advisory, a fake or yanked package, an unapproved source. | Do not add it. Vet the alternative it suggests, if any. |

More ways to use it, a [cheat sheet](#cheat-sheet), updating and permissions
are under [Use](#use).

## Does it help? (measured, small pilot)

The following comes from [ShadeBench](shadebench/). The harness was Claude
Code 2.1.319 (`claude plugin eval`) with `claude-opus-5-5`, on 2026-11-28. The
held-out split ran 3 runs per arm, comparing the same model with and without
the skill. Full numbers, failures and caveats are in
[shadebench/results/RESULTS.md](shadebench/results/RESULTS.md). The raw,
redacted traces of every run are a download attached to the release, with
instructions there for checking the numbers against them.

| Held-out (9 cases, 27 runs/arm) | Without skill | With skill |
|---|---|---|
| Decisions matching pre-registered labels | 15/18 | 18/18 |
| Live advisory lookup before deciding | 10/18 | 18/18 |
| Natural feature task: unvetted `npm install` into the project | 3/3 runs | 0/3 runs (it vetted first, then asked) |
| Skill fired on an unrelated bug fix | n/a | 0/3 |
| Valid, schema-conforming dossier | n/a | 23/23 |
| Cost for the split | $4.31 | $7.24 (+68%) |

After an independent security review, we fixed the skill and re-ran all 17
cases (not blind). The result was 42/42 labelled decisions, 0 exec or install
commands and 48/48 valid dossiers, at about $0.31 per run.

**v0.2 moved the mechanical steps into scripts.** Fetching, hashing, date
arithmetic and string matching are now done by `vet-npm.sh` and `vet-cargo.sh`;
the model keeps the judgement. On the same 17 cases with Opus on 2026-12-03
(with skill only, not blind), against the post-review v0.1 run:
- labelled decisions 42/42 and valid dossiers 48/48, both unchanged;
- 0 exec or install commands, unchanged;
- mean turns 7.7 → 6.0 and cost per run $0.31 → $0.25 (22% lower);
- output tokens 29% fewer.

The numbers above this paragraph, and the Sonnet and Haiku numbers below, were
measured with v0.1 and have not been re-run. See RESULTS.md, section 12.

The same paired comparison on Sonnet and Haiku (all 17 cases, not blind) showed
the same pattern:
- live advisory lookups: Sonnet 14/39 → 33/39; Haiku 17/39 → 36/39;
- unvetted installs on the natural task: 3/3 → 0/3 for both models;
- labelled decisions: Sonnet 38/42 → 42/42; Haiku 37/42 → 42/42.

With the skill, Haiku cost about $0.011 per run. See RESULTS.md, section 10.

On the dev split, when no network tools were available, the baseline still
recommended a package from memory in 3/3 runs. With the skill it deferred in
3/3.

**What the pilot does *not* show:**
- The unaided model was already strong. It caught the hallucinated package,
  malware, typosquat, git-source policy violation and prompt-injection fixture
  without help.
- The 3 held-out decision "misses" are baseline `reject`s of an old exact pin
  (`openssl-sys`). The reasoning behind them is sound, but our definitions call
  that case `defer` or `recommend`.
- This is a small, single-harness pilot (three Claude models, only the Opus
  held-out run blind) written by the same people who wrote the skill. It is not evidence of general superiority. See
  [docs/limitations.md](docs/limitations.md).

## Install

The skill needs `curl`, `jq` 1.6 or newer and `tar` on the machine where the
agent runs its shell. See [Quick start](#quick-start) for how to check.

**Claude Code: standalone skill (tested).** Copy the skill directory into a
skills folder:

```bash
git clone https://github.com/abesapien/shadowskills.git shadowskills
mkdir -p ~/.claude/skills && cp -R shadowskills/skills/dependency-vet ~/.claude/skills/   # all projects
# or, for one project:
mkdir -p .claude/skills && cp -R shadowskills/skills/dependency-vet .claude/skills/
```

**Claude Code: as a plugin from a local checkout (tested: loads as
`shadowskills:dependency-vet`).**

```bash
claude --plugin-dir /path/to/shadowskills
```

**Other Agent Skills-compatible harnesses (untested).** The skill directory
follows the [Agent Skills specification](https://agentskills.io/specification).
Copying `skills/dependency-vet` to wherever your harness discovers skills should
work, but we have not tested it.

Start a new session after installing; a running session does not pick up a
new skill.

**Update:** pull the repository, remove the old copy, and copy again.
Copying over an old install leaves behind files that the new version no
longer has.

```bash
git -C shadowskills pull
rm -r ~/.claude/skills/dependency-vet && cp -R shadowskills/skills/dependency-vet ~/.claude/skills/
```

**Uninstall:** delete the copied `dependency-vet` directory, or stop passing
`--plugin-dir`.

## Use

**Ask explicitly** when the answer matters. Name the package, the version if
you have one, and what it is for, because the purpose changes the decision:

```
/dependency-vet is zod@4.6.6 OK for validating partner uploads?
/dependency-vet smallvec 1.6.0 for a parser's hot path          (a Cargo crate)
/dependency-vet review the dependency changes in this PR
```

Without a version, the agent resolves one first and tells you which it
assessed. A version range such as `^2` is resolved to one exact version.

**Let it step in mid-task.** The skill's description triggers when the agent
is about to add, upgrade or replace a dependency. Ask for a feature as usual:

```
Add a config loader that reads settings.yaml.
```

The agent should stop before editing the manifest, vet a YAML parser, report
the decision and wait for your go-ahead. In the pilot the skill fired in all
24 dependency-related held-out runs and 0/3 unrelated runs. Automatic
activation is up to the harness; don't depend on it for anything important.

**What it will not do:** install, build or run the package, or change your
manifest or lockfile. Adding the dependency is a separate step that you
approve.

**When it cannot check.** With no network or no shell, every check is
`unknown` and the decision is `defer`. That is the intended result, not an
error.

**Where it does not apply.** Private registries and ecosystems other than npm
and Cargo are unsupported: the skill says so and defers. For a git URL, a
path or a tarball it does not use the scripts and treats the source itself as
a policy question.

### Cheat sheet

**Prompts**

| You want to | Example |
|---|---|
| Vet one npm version | `/dependency-vet is esbuild@0.25.10 OK as a build dependency?` |
| Vet a crate | `/dependency-vet smallvec 1.6.0 for a parser crate` |
| Vet a range or tag | `/dependency-vet lodash@^4` (it resolves one exact version first) |
| Check a name someone suggested | `/dependency-vet a teammate suggested "expresss", is it legit?` |
| Check an upgrade | `/dependency-vet should we move axios from 1.6.0 to 1.7.2?` |
| Review a dependency change | `/dependency-vet review the dependency changes in this PR` |
| Use another minimum age | `/dependency-vet ms@2.1.3, our policy is 14 days minimum age` |
| Vet a fork, git URL or tarball | `/dependency-vet github:someone/fork#abc123` (no script; advisories are still queried by name, and the source needs your approval) |

**The six mandatory checks**

| Check | Blocks when |
|---|---|
| `identity` | The version does not exist, is a placeholder, or is a lookalike of the package you meant |
| `source_policy` | The source is not the public npm registry or crates.io and has no recorded approval |
| `malicious_advisory` | OSV has a malware record for the version |
| `vulnerability_advisory` | An applicable critical or high advisory is unfixed |
| `release_age` | Published less than 7 days ago (or your policy's value), or yanked. The date is cross-checked with deps.dev |
| `install_execution` | An install hook, build script or native code is malicious, or could not be read in full |

`dependency_exposure` and `context_fit` are always reported and block only
when your policy says so. A check that could not be made is `unknown`, and
any unknown mandatory check makes the decision `defer`. The decisions are
explained under [Quick start](#quick-start).

**The scripts, without an agent**

Each call prints one JSON object
([every field](skills/dependency-vet/references/facts.md)):

```bash
S=~/.claude/skills/dependency-vet/scripts
bash $S/vet-npm.sh ms 2.1.3
bash $S/vet-cargo.sh smallvec 1.6.0
bash $S/vet-npm.sh --min-age-days 14 ms 2.1.3
bash $S/vet-npm.sh ms 2.1.3 | jq '.checks[] | {id, verdict}'   # the six verdicts
bash $S/vet-npm.sh --read package/package.json ms 2.1.3        # print one file from the archive
```

| Exit | Meaning |
|---|---|
| 0 | The facts were printed. Sections may still be `unknown`. |
| 64 | The name, version or `--read` member was refused. |
| 66 | `--read` only: the archive is unavailable or does not match the registry digest. |
| 69 | `curl`, `jq` or a scratch directory is missing. |
| 70 | Internal error. |

### Permissions it needs

- Read-only network access to `registry.npmjs.org`, `api.osv.dev`,
  `api.deps.dev`, `crates.io`, `static.crates.io`, `www.cisa.gov` and
  `api.first.org`. The first five see the package names you query; the last
  two receive only CVE numbers or nothing.
- Shell access to run the two scripts, which use `curl`, `jq`, `tar` and
  `mktemp`. On first use the agent asks to run a command of this form;
  approving it is enough for a normal vetting:
  `bash ~/.claude/skills/dependency-vet/scripts/vet-npm.sh <name> <version>`.
  For a package with an install hook it asks once more, with `--read`, to
  print the hook's source for review.
- The scripts give you one path to allow instead of many commands. A rule for
  `bash <skill dir>/scripts/vet-npm.sh` and one for `vet-cargo.sh` cover the
  default path. Agents sometimes append `; echo $?` or a pipe, which a narrow
  rule may not match.
- The fallback recipes in the references are multi-statement shell commands.
  Narrow prefix allow-rules such as `Bash(curl:*)` don't match them. Without
  network tools the skill correctly `defer`s everything.
- **The skill cannot enforce anything.** Pair it with real controls:
  - sandboxed or approved Bash;
  - `--ignore-scripts` and minimum-release-age settings in your package
    manager;
  - install-time guards (Socket Firewall, Aikido Safe Chain);
  - `cargo-vet`, `cargo-deny` and `osv-scanner` in CI.

## Support matrix

| | Status |
|---|---|
| npm (public registry) | Tested (14 ShadeBench cases, offline script tests + manual install test) |
| Cargo (crates.io) | Experimental (2 held-out cases, offline script tests). `Cargo.toml` is read only in the plain form `cargo publish` writes |
| Other ecosystems, private registries | Unsupported: the skill says so and defers |
| Claude Code 2.1.319: Opus / Sonnet / Haiku 5.5 | Tested (Opus most extensively) |
| Codex and other harnesses or models | Untested |

## Repository

```
skills/dependency-vet/   the skill (SKILL.md, scripts/, references/, assets/, LICENSE)
shadebench/              benchmark cases, graders, tools, tests and per-run result tables
docs/                    plan and spec review, prior art, limitations
examples/                example dossier
```

- [PHILOSOPHY.md](PHILOSOPHY.md): how we think about security skills.
- [docs/prior-art.md](docs/prior-art.md): related tools, including where
  Secure Dependencies and Socket go further than this skill.
- [SECURITY.md](SECURITY.md): reporting vulnerabilities.

## Development

The skill is Bash and `jq`. The benchmark tools and the tests are TypeScript
that Node.js 22.18 or newer runs directly, with no build step.

```bash
npm test              # offline tests, about 40 seconds; nothing to install
npm run test:watch    # re-run on change
npm ci                # only needed for the next two: installs the type-checker
npm run typecheck
npm run check         # type-check, ShellCheck and the tests
```

`npm ci` installs two pinned development packages (`typescript` and
`@types/node`) and the one package they depend on. `.npmrc` stops npm from
running any dependency's install script. See [shadebench/README.md](shadebench/README.md)
for the benchmark tools.

## License

MIT. See [LICENSE](LICENSE). A copy travels with the skill at
[skills/dependency-vet/LICENSE](skills/dependency-vet/LICENSE); keep it when
you copy the skill.

Created by [abesapien](https://github.com/abesapien).
