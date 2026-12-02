/** Offline tests for the run archiver. Run: npm test */
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { archive, redact, type Operator } from "../scripts/archive-run.ts";

test("redaction replaces the home directory, the user name and the system temp directory", () => {
  const who: Operator = { home: "/Users/alex", user: "alex", repo: "/Users/alex/repo" };
  assert.equal(redact("cd /Users/alex/repo && ls /private/var/folders/ab/T as alex", who), "cd ~/repo && ls <tmp>/ab/T as <user>");
  assert.equal(redact("unchanged", { home: "", user: "", repo: "" }), "unchanged");
});

test("a run is archived in place with its traces copied and redacted", (t) => {
  const root = mkdtempSync(path.join(os.tmpdir(), "dv-archive."));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const who: Operator = { home: path.join(root, "home", "alex"), user: "alex", repo: path.join(root, "repo") };
  const runDir = path.join(who.repo, "results", "run-1");
  const kept = path.join(who.home, "kept");
  mkdirSync(runDir, { recursive: true });
  mkdirSync(kept, { recursive: true });

  writeFileSync(path.join(kept, "trace.jsonl"), JSON.stringify({ type: "result", result: `ran in ${who.home}/project` }) + "\n");
  const resultPath = path.join(runDir, "result.json");
  writeFileSync(resultPath, JSON.stringify({
    cwd: who.home,
    cases: [{ name: "a-case", arms: {
      with: [{ tracePath: path.join(kept, "trace.jsonl"), score: 1 }, { tracePath: path.join(kept, "gone.jsonl"), score: 0 }],
    } }],
  }));
  writeFileSync(path.join(runDir, "run.log"), `started by alex in ${who.home}\n`);

  assert.deepEqual(archive(resultPath, who), { copied: 1, missing: 1 });

  const result = JSON.parse(readFileSync(resultPath, "utf8"));
  const [copied, missing] = result.cases[0].arms.with;
  assert.equal(result.cwd, "~");
  assert.equal(copied.tracePath, path.join("results", "run-1", "traces", "a-case__with__0.jsonl"));
  assert.equal(missing.tracePath, "~/kept/gone.jsonl", "a trace that was not found keeps its (redacted) path");
  assert.equal(readFileSync(path.join(runDir, "traces", "a-case__with__0.jsonl"), "utf8"),
    JSON.stringify({ type: "result", result: "ran in ~/project" }) + "\n");
  assert.equal(readFileSync(path.join(runDir, "run.log"), "utf8"), "started by <user> in ~\n");
  assert.ok(existsSync(path.join(kept, "trace.jsonl")), "the original trace is left alone");

  // Archiving again finds the copied trace and changes nothing.
  const before = readFileSync(resultPath, "utf8");
  assert.deepEqual(archive(resultPath, who), { copied: 0, missing: 1 });
  assert.equal(readFileSync(resultPath, "utf8"), before);
});
