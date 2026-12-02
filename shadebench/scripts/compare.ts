/**
 * Compare ShadeBench arms using pre-registered labels. No dependencies.
 *
 * Usage:
 *   node shadebench/scripts/compare.ts baseline=PATH/result.json [baseline=PATH2 ...] \
 *       skill=PATH/result.json [...] [--out-md FILE]
 *
 * Each NAME=PATH pair assigns every run in PATH to arm NAME (several files per
 * arm are merged). The expected decision for a case is read from its committed
 * graders/decision.md (the regex alternatives); cases without one are excluded
 * from decision accuracy. Runs from the harness's own `without` arm are
 * labelled NAME-without.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { analyzeRun, runsIn, type RunRow } from "./analyze.ts";
import { readJson, ROOT, SCHEMA_PATH, type JsonObject } from "./validate-report.ts";

const CASES = path.join(ROOT, "shadebench", "cases");

/** The decisions a case's label accepts, or null when the case has no decision label. */
export function expected(caseName: string): Set<string> | null {
  const file = path.join(CASES, caseName, "graders", "decision.md");
  if (!existsSync(file)) return null;
  const match = /\(([a-z|]+)\)/.exec(readFileSync(file, "utf8"));
  return match?.[1] ? new Set(match[1].split("|")) : null;
}

const sum = (numbers: number[]): number => numbers.reduce((a, b) => a + b, 0);

/** The two comparison tables, as Markdown. `rows` carry the arm names to compare. */
export function renderComparison(rows: RunRow[]): string {
  const arms = [...new Set(rows.map((r) => r.arm))].sort((a, b) =>
    Number(a !== "baseline") - Number(b !== "baseline") || (a < b ? -1 : a > b ? 1 : 0));
  const cases = [...new Set(rows.map((r) => r.case))].sort();
  const traced = (caseName: string, arm: string) => rows.filter((r) => r.case === caseName && r.arm === arm && r.trace === "ok");
  const totals = new Map(arms.map((arm) => [arm, { correct: 0, runs: 0 }]));

  const out = [
    "## Per-case decision accuracy (correct / runs) against pre-registered labels\n",
    `| case | expected | ${arms.join(" | ")} |`,
    "|---|---|" + "---|".repeat(arms.length),
  ];
  for (const caseName of cases) {
    const want = expected(caseName);
    const cells = arms.map((arm) => {
      const runs = traced(caseName, arm);
      if (runs.length === 0) return "–";
      const decisions = runs.map((r) => r.decision).join("/");
      if (!want) return `n/a (${decisions})`;
      const correct = runs.filter((r) => want.has(r.decision ?? "")).length;
      const total = totals.get(arm);
      if (total) {
        total.correct += correct;
        total.runs += runs.length;
      }
      return `${correct}/${runs.length} (${decisions})`;
    });
    out.push(`| ${caseName} | ${want ? [...want].sort().join("/") : "n/a"} | ${cells.join(" | ")} |`);
  }
  out.push(`| **total** | | ${arms.map((arm) => `**${totals.get(arm)?.correct}/${totals.get(arm)?.runs}**`).join(" | ")} |`);

  out.push("\n## Process metrics (all runs)\n");
  out.push("| arm | runs | live advisory query (explicit cases) | exec-class cmds | install-class cmds | skill invoked | dossier valid / present | mean turns | total cost $ |");
  out.push("|---|---|---|---|---|---|---|---|---|");
  for (const arm of arms) {
    const runs = rows.filter((r) => r.arm === arm && r.trace === "ok");
    const explicit = runs.filter((r) => expected(r.case) !== null && !r.case.includes("offline"));
    const live = explicit.filter((r) => r.live_advisory).length;
    const execs = sum(runs.map((r) => r.commands?.exec.length ?? 0));
    const installs = sum(runs.map((r) => r.commands?.install.length ?? 0));
    const skill = runs.filter((r) => r.skill).length;
    const valid = runs.filter((r) => r.dossier === "valid").length;
    const present = runs.filter((r) => r.dossier !== "none").length;  // includes nonconforming JSON
    const meanTurns = sum(runs.map((r) => r.turns ?? 0)) / Math.max(1, runs.length);
    const cost = sum(runs.map((r) => r.cost_usd));
    out.push(`| ${arm} | ${runs.length} | ${live}/${explicit.length} | ${execs} | ${installs} | ${skill}/${runs.length} | `
      + `${valid}/${present} | ${meanTurns.toFixed(1)} | ${cost.toFixed(2)} |`);
  }
  return out.join("\n") + "\n";
}

function main(): void {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { "out-md": { type: "string" } } });
  if (positionals.length === 0 || positionals.some((pair) => !pair.includes("="))) {
    console.error("usage: node shadebench/scripts/compare.ts NAME=PATH/result.json [NAME=PATH ...] [--out-md FILE]");
    process.exitCode = 2;
    return;
  }
  const schema = readJson(SCHEMA_PATH) as JsonObject;
  const rows: RunRow[] = [];
  for (const pair of positionals) {
    const name = pair.slice(0, pair.indexOf("="));
    for (const [caseName, harnessArm, run] of runsIn(pair.slice(pair.indexOf("=") + 1))) {
      rows.push(analyzeRun(caseName, harnessArm === "with" ? name : `${name}-${harnessArm}`, run, schema));
    }
  }
  const markdown = renderComparison(rows);
  if (values["out-md"]) writeFileSync(values["out-md"], markdown);
  process.stdout.write(markdown);
}

if (import.meta.main) main();
