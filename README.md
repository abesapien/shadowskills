# ShadowSkills

**Think adversarially. Build securely.**

ShadowSkills is an open-source library of security engineering skills for AI
coding agents. Release v0.1.0 is an **experimental preview** with exactly one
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

It is ~1.8k words of instructions plus three on-demand references
([npm](skills/dependency-vet/references/npm.md),
[Cargo](skills/dependency-vet/references/cargo.md),
[methodology](skills/dependency-vet/references/methodology.md)). It has no
scripts and no runtime dependencies. It needs `curl`; `jq`, `tar` and `openssl`
are optional.

## Does it help? (measured, small pilot)

The following comes from [ShadeBench](shadebench/). The harness was Claude
Code 2.1.319 (`claude plugin eval`) with `claude-opus-5-5`, on 2026-11-28. The
held-out split ran 3 runs per arm, comparing the same model with and without
the skill. Full numbers, failures and caveats are in
[shadebench/results/RESULTS.md](shadebench/results/RESULTS.md).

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

**Uninstall:** delete the copied `dependency-vet` directory, or stop passing
`--plugin-dir`.

## Use

- **Explicitly** (recommended when it matters): `/dependency-vet is zod@4.6.6 OK
  for validating partner uploads?`
- **Automatically:** the description triggers when the agent is about to add,
  upgrade or replace a dependency. In the pilot it fired in all 24
  dependency-related held-out runs and 0/3 unrelated runs. Automatic activation
  is up to the harness; don't depend on it.

### Permissions it needs

- Read-only network access to `registry.npmjs.org`, `api.osv.dev`,
  `api.deps.dev`, `crates.io` and `static.crates.io`. These services see the
  package names you query.
- Shell access for `curl`, `tar -t` / `tar -xO` and `mktemp`.
- The reference recipes are multi-statement shell commands. Narrow prefix
  allow-rules such as `Bash(curl:*)` don't match them. Without network tools
  the skill correctly `defer`s everything.
- **The skill cannot enforce anything.** Pair it with real controls:
  - sandboxed or approved Bash;
  - `--ignore-scripts` and minimum-release-age settings in your package
    manager;
  - install-time guards (Socket Firewall, Aikido Safe Chain);
  - `cargo-vet`, `cargo-deny` and `osv-scanner` in CI.

## Support matrix

| | Status |
|---|---|
| npm (public registry) | Tested (14 ShadeBench cases + manual install test) |
| Cargo (crates.io) | Experimental (2 held-out cases, live recipe tests) |
| Other ecosystems, private registries | Unsupported: the skill says so and defers |
| Claude Code 2.1.319: Opus / Sonnet / Haiku 5.5 | Tested (Opus most extensively) |
| Codex and other harnesses or models | Untested |

## Repository

```
skills/dependency-vet/   the skill (SKILL.md, references/, assets/report.schema.json)
shadebench/              benchmark cases, graders, scripts, raw results and traces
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
npm test              # 126 offline tests, about 10 seconds; nothing to install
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

MIT. See [LICENSE](LICENSE).
