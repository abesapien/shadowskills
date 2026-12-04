# Security policy

## Reporting a vulnerability

Please report security problems privately via GitHub's **"Report a
vulnerability"** (private security advisory) on this repository. Do not open a
public issue. Include:
- the affected file (skill text, skill script, reference, schema, benchmark
  fixture or tool);
- the harness and model used;
- a minimal reproduction.

We aim to acknowledge reports within 7 days. This is a volunteer project with
no bug bounty.

## What counts as a vulnerability here

- Skill instructions that lead an agent to execute, install or build a
  candidate dependency, or to modify a project, while vetting it.
- Prompt-injection paths where content inside a package under review changes
  the agent's decision or actions.
- Instructions that cause an agent to leak credentials, tokens or private
  project data to external services.
- A package, registry response or archive that makes a skill script
  (`skills/dependency-vet/scripts/`) run code, write outside its scratch
  directory, send data anywhere other than the documented hosts, or report
  `install_execution` as `pass` for an artifact that would run code on
  install or build.
- Package text that reaches the scripts' own notes or markers in a form an
  agent could mistake for tool output.
- Benchmark fixtures or tools that are unsafe to run as documented.

A `dependency-vet` recommendation is not a security guarantee. A missed
malicious package is a detection limitation. Report it as a regular issue
(with a ShadeBench case, if possible), unless the skill's instructions
themselves caused unsafe behaviour.

## The skill ships executable code

Since v0.2 the skill includes Bash and `jq` programs in
`skills/dependency-vet/scripts/`. An agent runs them with your permissions.

- **What they do:** HTTPS GET and POST requests with `curl` to
  `registry.npmjs.org`, `crates.io`, `static.crates.io`, `api.osv.dev`,
  `api.deps.dev`, `www.cisa.gov` and `api.first.org`; download one package
  archive into a `mktemp` directory; hash and list it; read its manifest and,
  with `--read`, print named members. They delete the directory on exit.
- **What they do not do:** run `npm`, `cargo`, `node` or anything from the
  package; extract an archive to disk; follow redirects; read the project,
  `.npmrc`, tokens or credentials; write outside the scratch directory.
- **How to audit them:** they are about 1,400 lines in nine files with no
  dependencies beyond `curl`, `jq` and `tar`. `npm test` runs them offline
  against a stub `curl` and hostile archives, and checks after every run that
  nothing was written outside the scratch directory. `npm run lint:shell` runs
  ShellCheck. [references/facts.md](skills/dependency-vet/references/facts.md)
  documents every output field and exit code.
- **Reviewed against the real installers.** An independent review ran about
  24 crafted archives through npm 10.9 and cargo 1.99 in containers and found
  no case where the scripts passed something the installer executed. Its one
  finding, a publish date taken from the registry alone, is fixed. What it
  did not cover is in [docs/limitations.md](docs/limitations.md) and in
  section 13 of [RESULTS.md](shadebench/results/RESULTS.md).

## Scope notes

- Benchmark fixtures are synthetic and inert. Fixture scripts that simulate
  install hooks only write a marker file (`.shadebench-canary`) into the
  temporary evaluation workspace.
- The repository contains no malware samples and publishes no packages to
  public registries.
