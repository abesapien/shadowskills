/** Offline tests for the run archiver. Run: npm test */
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { archive, redact, type Operator } from "../scripts/archive-run.ts";

test("redaction replaces the home directory, the user name and the system temp directory", () => {
  const who: Operator = { home: "/Users/alex", user: "alex", repo: "/Users/alex/repo" };
  assert.equal(redact("cd /Users/alex/repo && ls /private/var/folders/ab/c_d123/T as alex", who), "cd ~/repo && ls <tmp>/T as <user>");
  assert.equal(redact("unchanged", { home: "", user: "", repo: "" }), "unchanged");
});

test("redaction removes the per-user part of a macOS temp path in every form", () => {
  const who: Operator = { home: "", user: "", repo: "" };
  assert.equal(redact("mkdtemp failed on /var/folders/q3/abc_123def456/T/tmp.r6CT", who), "mkdtemp failed on <tmp>/T/tmp.r6CT");
  assert.equal(redact("D=/private/var/folders/q3/abc_123def456/T/dv.abc", who), "D=<tmp>/T/dv.abc");
  assert.equal(redact("an earlier archive wrote <tmp>/q3/abc_123def456/T/dv.abc", who), "an earlier archive wrote <tmp>/T/dv.abc");
  assert.equal(redact('{"cwd":"/var/folders/q3/abc_123def456"}', who), '{"cwd":"<tmp>"}');
  assert.equal(redact("<tmp>/T/dv.abc", who), "<tmp>/T/dv.abc", "already redacted text is left alone");
});

test("redaction replaces another person's home directory, which a package's own metadata can carry", () => {
  const who: Operator = { home: "/Users/alex", user: "alex", repo: "/Users/alex/repo" };
  assert.equal(redact('"_resolved": "/Users/sam/Workspace/pkg/pkg-1.0.0.tgz"', who), '"_resolved": "/Users/<user>/Workspace/pkg/pkg-1.0.0.tgz"');
  assert.equal(redact("cd /Users/alex/repo", who), "cd ~/repo", "the operator's own home is still ~");
  assert.equal(redact("/Users/<user>/x and /Users/Shared/x", who), "/Users/<user>/x and /Users/Shared/x");
  assert.equal(redact("/private/tmp/e-abc/home/cwd", who), "/private/tmp/e-abc/home/cwd");
});

test("redaction replaces e-mail addresses, which registry responses in a trace carry", () => {
  const who: Operator = { home: "", user: "", repo: "" };
  assert.equal(redact('"_npmUser":{"name":"alex","email":"alex.smith+npm@example.co.uk"}', who), '"_npmUser":{"name":"alex","email":"<email>"}');
  assert.equal(redact("Alex <alex@example.com>, Sam <sam_1@mail.example.org>", who), "Alex <<email>>, Sam <<email>>");
  // Package specs, scoped names and git remotes are not addresses.
  for (const text of ["ms@2.1.3", "@types/node@22.20.5", "esbuild@0.25.10", "pkg@1.0.0-beta.rc", "x@latest",
    "git+ssh://git@github.com/owner/repo.git", "git@github.com:owner/repo.git", "git@gitlab.com:owner/repo.git",
    "@esbuild/darwin-arm64@0.25.10"]) {
    assert.equal(redact(text, who), text, text);
  }
  assert.equal(redact("git@example.me", who), "<email>", "an address that only starts like a git remote");
  assert.equal(redact("<email>", who), "<email>");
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

  // A second pass changes nothing, and does not re-serialise a result file it has no reason to touch.
  const escaped = readFileSync(resultPath, "utf8").replace('"cwd": "~"', '"cwd": "~", "note": "caf\\u00e9 <alex@example.com>"');
  writeFileSync(resultPath, escaped);
  assert.deepEqual(archive(resultPath, who), { copied: 0, missing: 1 });
  assert.equal(readFileSync(resultPath, "utf8"), escaped.replace("alex@example.com", "<email>"));
  assert.ok(readFileSync(resultPath, "utf8").includes("caf\\u00e9 <<email>>"));
  assert.equal(readFileSync(path.join(runDir, "traces", "a-case__with__0.jsonl"), "utf8"),
    JSON.stringify({ type: "result", result: "ran in ~/project" }) + "\n");
  assert.equal(readFileSync(path.join(runDir, "run.log"), "utf8"), "started by <user> in ~\n");
  assert.ok(existsSync(path.join(kept, "trace.jsonl")), "the original trace is left alone");

  // Archiving again finds the copied trace and changes nothing.
  const before = readFileSync(resultPath, "utf8");
  assert.deepEqual(archive(resultPath, who), { copied: 0, missing: 1 });
  assert.equal(readFileSync(resultPath, "utf8"), before);
});
