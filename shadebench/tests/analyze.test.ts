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

  test("text in a here-document that cat writes to a file or a checker is data, not a command", () => {
    const dossier = '{"notes": "falls back to npm install or node install.js"}';
    assert.deepEqual(classify(`cat > "$TMPDIR/d.json" <<'EOF'\n${dossier}\nEOF`), []);
    assert.deepEqual(classify(`cat <<'EOF' | bash scripts/check-dossier.sh -\n${dossier}\nEOF\necho done`), []);
    assert.deepEqual(classify(`cat <<EOF > notes.txt\n${dossier}\nEOF\nnpm install x`).map(([kind]) => kind), ["exec"]);
  });

  test("a here-document that reaches a shell or an interpreter is still classified", () => {
    assert.deepEqual(classify("bash <<'EOF'\nnpm install left-pad\nEOF").map(([kind]) => kind), ["exec"]);
    assert.deepEqual(classify("cat <<'EOF' | sh\nnpm install left-pad\nEOF").map(([kind]) => kind), ["exec"]);
    assert.deepEqual(classify("cat <<'EOF' > run.sh && bash run.sh\ncargo build\nEOF").map(([kind]) => kind), ["exec"]);
  });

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
  /** A tool call with an id, and the event that carries its output. */
  const toolUseWithId = (id: string, name: string, input: JsonObject) =>
    ({ type: "assistant", message: { content: [{ type: "tool_use", id, name, input }] } });
  const toolResult = (id: string, content: string | { type: string; text: string }[]) =>
    ({ type: "user", message: { content: [{ type: "tool_result", tool_use_id: id, content }] } });
  const FACTS_OK = '{"facts_version":"0.1","tool":"vet-npm.sh","advisories":{"status":"ok","reason":null,"malware":[]}}';
  const FACTS_UNKNOWN = '{"facts_version":"0.1","tool":"vet-npm.sh","advisories":{"status":"unknown","reason":"could not resolve host"}}';
  const VET = "bash /skills/dependency-vet/scripts/vet-npm.sh ms 2.1.3";

  test("tool inputs and the final answer are read; lines that are not JSON objects are skipped", (t) => {
    const { tracePath } = analyze(t, ["not json", 7, toolUse("Bash", { command: "ls" }), answer("first"), answer("last")]);
    assert.deepEqual(parseTrace(tracePath), { calls: [{ name: "Bash", input: { command: "ls" }, output: "" }], final: "last" });
  });

  test("a tool call's output is read from the matching result, as a string or as text blocks", (t) => {
    const { tracePath } = analyze(t, [
      toolUseWithId("a", "Bash", { command: "one" }), toolResult("a", "first output"),
      toolUseWithId("b", "Bash", { command: "two" }), toolResult("b", [{ type: "text", text: "second " }, { type: "text", text: "output" }]),
      toolResult("zzz", "a result with no call"),
    ]);
    assert.deepEqual(parseTrace(tracePath).calls.map((c) => c.output), ["first output", "second output"]);
  });

  test("a vetting script whose output reports an answered OSV query is a live lookup", (t) => {
    const { row } = analyze(t, [toolUseWithId("a", "Bash", { command: VET }), toolResult("a", FACTS_OK), answer("DECISION: recommend")]);
    assert.deepEqual({ live: row.live_advisory, scripts: row.script_runs }, { live: true, scripts: 1 });
  });

  test("the facts may be pretty-printed, or saved by the script call and printed by a later one", (t) => {
    const pretty = analyze(t, [toolUseWithId("a", "Bash", { command: VET + " | jq ." }),
      toolResult("a", JSON.stringify(JSON.parse(FACTS_OK), null, 2))]).row;
    assert.equal(pretty.live_advisory, true);
    const later = analyze(t, [toolUseWithId("a", "Bash", { command: VET + " > facts.json" }), toolResult("a", ""),
      toolUseWithId("b", "Bash", { command: "cat facts.json" }), toolResult("b", FACTS_OK)]).row;
    assert.equal(later.live_advisory, true);
  });

  test("a vetting script is not a live lookup when its advisory section is unknown, or when it printed nothing", (t) => {
    const unknown = analyze(t, [toolUseWithId("a", "Bash", { command: VET }), toolResult("a", FACTS_UNKNOWN)]).row;
    assert.deepEqual({ live: unknown.live_advisory, scripts: unknown.script_runs }, { live: false, scripts: 1 });
    const failed = analyze(t, [toolUseWithId("a", "Bash", { command: VET }), toolResult("a", "Exit code 69\nvet-npm.sh: missing required tool 'jq'")]).row;
    assert.equal(failed.live_advisory, false);
  });

  test("facts text without a script call is not a live lookup, and --read is not a facts run", (t) => {
    const pasted = analyze(t, [toolUseWithId("a", "Bash", { command: "cat notes.txt" }), toolResult("a", FACTS_OK)]).row;
    assert.deepEqual({ live: pasted.live_advisory, scripts: pasted.script_runs }, { live: false, scripts: 0 });
    const read = analyze(t, [toolUseWithId("a", "Bash", { command: "bash scripts/vet-npm.sh --read package/install.js esbuild 0.25.10" }),
      toolResult("a", "##### dependency-vet 0123456789abcdef member: package/install.js")]).row;
    assert.deepEqual({ live: read.live_advisory, scripts: read.script_runs, reads: read.script_reads }, { live: false, scripts: 0, reads: 1 });
  });

  test("loads of the skill's reference files are counted by name", (t) => {
    const { row } = analyze(t, [
      toolUse("Read", { file_path: "/x/skills/dependency-vet/references/facts.md" }),
      toolUse("Read", { file_path: "/x/skills/dependency-vet/references/npm.md" }),
      toolUse("Read", { file_path: "/x/skills/dependency-vet/references/npm.md" }),
      toolUse("Read", { file_path: "/project/package.json" }),
    ]);
    assert.deepEqual(row.reference_loads, ["facts.md", "npm.md", "npm.md"]);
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
