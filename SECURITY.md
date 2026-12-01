# Security policy

## Reporting a vulnerability

Please report security problems privately via GitHub's **"Report a
vulnerability"** (private security advisory) on this repository. Do not open a
public issue. Include:
- the affected file (skill text, reference, schema, benchmark fixture or
  script);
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
- Benchmark fixtures or scripts that are unsafe to run as documented.

A `dependency-vet` recommendation is not a security guarantee. A missed
malicious package is a detection limitation. Report it as a regular issue
(with a ShadeBench case, if possible), unless the skill's instructions
themselves caused unsafe behaviour.

## Scope notes

- Benchmark fixtures are synthetic and inert. Fixture scripts that simulate
  install hooks only write a marker file (`.shadebench-canary`) into the
  temporary evaluation workspace.
- The repository contains no malware samples and publishes no packages to
  public registries.
