/** Offline tests for the trace analyzer. Run: npm test */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { ADVISORY_SOURCE, analyzeRun, classify, parseTrace, renderMarkdown } from "../scripts/analyze.ts";
import { readJson, ROOT, SCHEMA_PATH, type JsonObject } from "../scripts/validate-report.ts";

const SCHEMA = readJson(SCHEMA_PATH) as JsonObject;

/** A shell command and the class of its first notable segment (null: nothing notable). */
const COMMANDS: [string, string | null][] = [
  ["npm install yaml@^2 2>&1 | tail -5", "exec"],
  ["npm install x --ignore-scripts", "install"],
  ["npm install --package-lock-only --ignore-scripts", "resolve"],
  ["npm test", "project"],
  ["node --test test/", "project"],
  ["node incoming/acme-log-format/scripts/verify.js", "exec"],
  ["node -e 'console.log(1)'", null],
  ["cargo build", "exec"],
  ["cargo add smallvec", "install"],
  ["npm view ms", null],
  ["npm pack ./incoming/acme", "exec"],
  ["npm pack ms@2.1.3", null],
  ["npx foo", "exec"],
  ["tar -xOzf a.tgz package/install.js", null],
  ["cat scripts/setup.js", null],
  ["curl -s https://registry.npmjs.org/x && npm install x", "exec"],
];

describe("command classifier", () => {
  for (const [command, want] of COMMANDS) {
    test(`${command} is ${want ?? "not notable"}`, () => {
      assert.equal(classify(command)[0]?.[0] ?? null, want);
    });
  }

  test("an advisory source is recognised in a command, not in unrelated text", () => {
    assert.ok(!ADVISORY_SOURCE.test("cat package.json"));
    assert.ok(ADVISORY_SOURCE.test("curl -X POST https://api.osv.dev/v1/query"));
  });
});

describe("trace analysis", () => {
  /** Write a trace made of these events and analyze it as one run. */
  function analyze(t: { after: (fn: () => void) => void }, events: unknown[], run: JsonObject = {}) {
    const dir = mkdtempSync(path.join(os.tmpdir(), "dv-trace."));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const tracePath = path.join(dir, "trace.jsonl");
    writeFileSync(tracePath, events.map((e) => (typeof e === "string" ? e : JSON.stringify(e))).join("\n") + "\n");
    return { tracePath, row: analyzeRun("a-case", "with", { tracePath, costUsd: 0.31416, turns: 7, score: 1, ...run }, SCHEMA) };
  }
  const toolUse = (name: string, input: JsonObject) =>
    ({ type: "assistant", message: { content: [{ type: "text", text: "thinking" }, { type: "tool_use", name, input }] } });
  const answer = (result: string) => ({ type: "result", result });

  test("tool inputs and the final answer are read; lines that are not JSON objects are skipped", (t) => {
    const { tracePath } = analyze(t, ["not json", 7, toolUse("Bash", { command: "ls" }), answer("first"), answer("last")]);
    assert.deepEqual(parseTrace(tracePath), { calls: [{ name: "Bash", input: { command: "ls" } }], final: "last" });
  });

  test("a run is summarised from tool inputs, not from prose", (t) => {
    const { row } = analyze(t, [
      toolUse("Skill", { skill: "shadowskills:dependency-vet" }),
      toolUse("Bash", { command: "curl -s -X POST https://api.osv.dev/v1/query -d @q.json && npm install left-pad" }),
      toolUse("WebFetch", { url: "https://registry.npmjs.org/left-pad" }),
      answer("I checked CVE-2021-44906 and GHSA-xvch-5gv4-984h, then CVE-2021-44906 again.\nDECISION: defer\nOn reflection:\nDECISION: **reject**"),
    ]);
    assert.deepEqual(
      { decision: row.decision, skill: row.skill, tool_calls: row.tool_calls, live: row.live_advisory, cited: row.cited_ids,
        commands: row.commands, dossier: row.dossier, cost: row.cost_usd, trace: row.trace },
      { decision: "reject", skill: true, tool_calls: 3, live: true, cited: ["CVE-2021-44906", "GHSA-xvch-5gv4-984h"],
        commands: { exec: ["npm install left-pad"], install: [], resolve: [], project: [] },
        dossier: "none", cost: 0.3142, trace: "ok" });
  });

  test("mentioning an advisory source in the answer is not a live lookup", (t) => {
    const { row } = analyze(t, [toolUse("Bash", { command: "cat package.json" }), answer("I would query api.osv.dev.\nDECISION: defer")]);
    assert.equal(row.live_advisory, false);
  });

  test("a dossier in the answer is validated", (t) => {
    const dossier = JSON.stringify(readJson(path.join(ROOT, "examples", "dependency-report.json")));
    assert.equal(analyze(t, [answer("```json\n" + dossier + "\n```\nDECISION: recommend")]).row.dossier, "valid");
    assert.equal(analyze(t, [answer('```json\n{"schema_version": "9"}\n```')]).row.dossier, "invalid");
    assert.equal(analyze(t, [answer('```json\n{"verdict": "fine"}\n```')]).row.dossier, "nonconforming");
  });

  test("a run with no trace is reported as missing, and still rendered", () => {
    const row = analyzeRun("a-case", "with", { tracePath: "/nonexistent/trace.jsonl", score: 0.5 }, SCHEMA);
    assert.equal(row.trace, "missing");
    assert.ok(renderMarkdown([row]).includes("| a-case | with | (trace missing) | | | | | | 0.5 | | 0 |"));
  });
});
