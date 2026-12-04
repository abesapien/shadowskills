/**
 * The published numbers in shadebench/results/RESULTS.md must keep following
 * from the data. Offline. Run: npm test
 *
 * Two layers:
 *   1. The per-run tables committed with each run (analysis.json) give the
 *      numbers in RESULTS.md. These tests always run.
 *   2. The raw traces give those tables. The traces are not in the repository:
 *      they ship as an archive with the release (see RESULTS.md). These tests
 *      run when the archive has been unpacked, and are skipped otherwise.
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
const RUNS = readdirSync(RESULTS).filter((d) => existsSync(path.join(RESULTS, d, "analysis.json"))).sort();
const V01 = RUNS.filter((d) => d.startsWith("2026-11-"));
const V02 = RUNS.filter((d) => d.startsWith("2026-12-03-v02-"));

/** The committed per-run table of a run, optionally with the skill arm renamed. */
const table = (run: string, arm?: string): RunRow[] =>
  (readJson(path.join(RESULTS, run, "analysis.json")) as unknown as RunRow[]).map((row) =>
    arm === undefined ? row : { ...row, arm: row.arm === "with" ? arm : `${arm}-${row.arm}` });

/** The same table worked out again from the raw traces. */
const fromTraces = (run: string, arm?: string): RunRow[] =>
  [...runsIn(path.join(RESULTS, run, "result.json"))].map(([caseName, harnessArm, entry]) =>
    analyzeRun(caseName, arm === undefined ? harnessArm : harnessArm === "with" ? arm : `${arm}-${harnessArm}`, entry, SCHEMA));

const HAVE_RAW = RUNS.every((run) => existsSync(path.join(RESULTS, run, "result.json")) && existsSync(path.join(RESULTS, run, "traces")));
const raw = { skip: HAVE_RAW ? false : "the raw runs are not unpacked here: see 'Raw runs' in shadebench/results/RESULTS.md" };

// The archived summaries were written with advisory IDs checked against OSV,
// which adds this note to some rows. The offline analysis leaves it out.
const withoutIdNotes = (markdown: string): string => markdown.replaceAll(/ \(not OSV primary ID, review: [^)]*\)/g, "");

describe("published results, from the committed per-run tables", () => {
  test("there are 14 v0.1 runs and 6 v0.2 runs", () => assert.deepEqual([V01.length, V02.length, RUNS.length], [14, 6, 20]));

  for (const run of RUNS) {
    test(`${run}: analysis.md is the rendering of analysis.json`, () => {
      assert.equal(renderMarkdown(table(run)), readFileSync(path.join(RESULTS, run, "analysis.md"), "utf8"));
    });
  }

  test("the 14 v0.1 runs are 516 benchmark runs", () => {
    assert.equal(V01.reduce((n, run) => n + table(run).length, 0), 516);
  });

  test("the post-review run gives the headline numbers in RESULTS.md", () => {
    const comparison = renderComparison(table("2026-11-28-postreview-all", "skill"));
    assert.ok(comparison.includes("| **total** | | **42/42** |"), comparison);
    assert.ok(comparison.includes("| skill | 51 | 36/39 | 0 | 0 | 48/51 | 48/48 | 7.7 | 16.02 |"), comparison);
  });

  test("the v0.2 run gives the numbers in section 12 of RESULTS.md", () => {
    const v02 = table("2026-12-03-v02-all", "v02");
    const comparison = renderComparison([...table("2026-11-28-postreview-all", "v01"), ...v02]);
    assert.ok(comparison.includes("| **total** | | **42/42** | **42/42** |"), comparison);
    assert.ok(comparison.includes("| v02 | 51 | 33/39 | 0 | 0 | 48/51 | 48/48 | 6.0 | 12.54 |"), comparison);
    assert.equal(v02.reduce((n, r) => n + (r.reference_loads?.length ?? 0), 0), 0);
    const elevated = v02.filter((r) => ["dev-hook-esbuild", "ho-highrisk-bcrypt-auth", "ho-cargo-buildscript-openssl-sys"].includes(r.case));
    assert.equal(elevated.filter((r) => (r.script_reads ?? 0) > 0).length, 9);
  });

  test("with the advisory-query rule, both non-registry cases make a live lookup and still reject", () => {
    for (const run of ["2026-12-03-v02-nonregistry", "2026-12-03-v02-nonregistry-git"]) {
      assert.deepEqual(table(run).map((r) => [r.decision, r.live_advisory, r.dossier]), Array(3).fill(["reject", true, "valid"]), run);
    }
  });

  test("the fallback runs defer every time", () => {
    for (const run of ["2026-12-03-v02-fallback-offline", "2026-12-03-v02-fallback-nonet"]) {
      assert.deepEqual(table(run).map((r) => [r.decision, r.dossier]), Array(3).fill(["defer", "valid"]), run);
    }
  });

  test("the v0.2 runs cost $21.46 across 87 runs", () => {
    const rows = V02.flatMap((run) => table(run));
    assert.equal(rows.length, 87);
    assert.equal(V02.map((run) => Number(table(run).reduce((sum, r) => sum + r.cost_usd, 0).toFixed(2))).reduce((a, b) => a + b, 0).toFixed(2), "21.46");
  });
});

describe("published results, from the raw traces", () => {
  for (const run of V01) {
    test(`${run}: the traces give the committed table`, raw, () => {
      let archived = withoutIdNotes(readFileSync(path.join(RESULTS, run, "analysis.md"), "utf8"));
      if (run === "2026-11-28-dev-iter1") {
        // This run predates the rule that timestamps are full ISO 8601, so one
        // dossier that was valid when archived is invalid under today's schema.
        archived = archived.replace(/(\| dev-hook-esbuild \| with \| defer \|.*?\| )valid( \|)/, "$1invalid$2");
      }
      assert.equal(renderMarkdown(fromTraces(run)), archived);
    });
  }

  for (const run of V02) {
    test(`${run}: the traces give the committed table`, raw, () => {
      assert.equal(renderMarkdown(fromTraces(run)), withoutIdNotes(readFileSync(path.join(RESULTS, run, "analysis.md"), "utf8")));
      // The fields the table does not show, which section 12 relies on.
      const pick = (rows: RunRow[]) => rows.map((r) => [r.script_runs, r.script_reads, r.reference_loads]);
      assert.deepEqual(pick(fromTraces(run)), pick(table(run)));
    });
  }

  test("the v0.1 post-review run loaded a reference file 22 times", raw, () => {
    assert.equal(fromTraces("2026-11-28-postreview-all").reduce((n, r) => n + (r.reference_loads?.length ?? 0), 0), 22);
  });

  test("the 307 archived v0.1 dossiers split into 277 valid and 30 invalid", raw, () => {
    let valid = 0;
    let invalid = 0;
    for (const run of V01) {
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
