/**
 * The tools must keep reproducing the published v0.1 results from the archived
 * traces under shadebench/results/. Offline. Run: npm test
 */
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, test } from "node:test";
import { analyzeRun, parseTrace, renderMarkdown, runsIn, type RunRow } from "../scripts/analyze.ts";
import { renderComparison } from "../scripts/compare.ts";
import { checkText, readJson, ROOT, SCHEMA_PATH, type JsonObject } from "../scripts/validate-report.ts";

const RESULTS = path.join(ROOT, "shadebench", "results");
const SCHEMA = readJson(SCHEMA_PATH) as JsonObject;
const RUNS = readdirSync(RESULTS).filter((d) => existsSync(path.join(RESULTS, d, "result.json"))).sort();

const analyze = (run: string, arm?: string): RunRow[] =>
  [...runsIn(path.join(RESULTS, run, "result.json"))].map(([caseName, harnessArm, entry]) =>
    analyzeRun(caseName, arm === undefined ? harnessArm : harnessArm === "with" ? arm : `${arm}-${harnessArm}`, entry, SCHEMA));

// The archived summaries were written with advisory IDs checked against OSV,
// which adds this note to some rows. The offline analysis leaves it out.
const withoutIdNotes = (markdown: string): string => markdown.replaceAll(/ \(not OSV primary ID, review: [^)]*\)/g, "");

describe("published results", () => {
  test("there are 14 archived runs", () => assert.equal(RUNS.length, 14));

  for (const run of RUNS) {
    test(`${run}: the per-run table matches the archived analysis.md`, () => {
      let archived = withoutIdNotes(readFileSync(path.join(RESULTS, run, "analysis.md"), "utf8"));
      if (run === "2026-11-28-dev-iter1") {
        // This run predates the rule that timestamps are full ISO 8601, so one
        // dossier that was valid when archived is invalid under today's schema.
        archived = archived.replace(/(\| dev-hook-esbuild \| with \| defer \|.*?\| )valid( \|)/, "$1invalid$2");
      }
      assert.equal(renderMarkdown(analyze(run)), archived);
    });
  }

  test("the post-review run reproduces the headline numbers in RESULTS.md", () => {
    const table = renderComparison(analyze("2026-11-28-postreview-all", "skill"));
    assert.ok(table.includes("| **total** | | **42/42** |"), table);
    assert.ok(table.includes("| skill | 51 | 36/39 | 0 | 0 | 48/51 | 48/48 | 7.7 | 16.02 |"), table);
  });

  test("the 307 archived dossiers split into 277 valid and 30 invalid", () => {
    let valid = 0;
    let invalid = 0;
    for (const run of RUNS) {
      for (const trace of readdirSync(path.join(RESULTS, run, "traces"))) {
        const { final } = parseTrace(path.join(RESULTS, run, "traces", trace));
        if (!final.includes('"schema_version"')) continue;
        if (checkText(final, SCHEMA).length === 0) valid += 1;
        else invalid += 1;
      }
    }
    assert.deepEqual({ valid, invalid }, { valid: 277, invalid: 30 });
  });
});
