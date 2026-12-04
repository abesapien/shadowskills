/** Offline tests for the dossier validator, and for how the skill is packaged. Run: npm test */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { checkText, consistency, MANDATORY, readJson, ROOT, validate, type Json, type JsonObject } from "../scripts/validate-report.ts";

const SKILL = path.join(ROOT, "skills", "dependency-vet");
const SCHEMA = readJson(path.join(SKILL, "assets", "report.schema.json")) as JsonObject;
const EXAMPLE = readJson(path.join(ROOT, "examples", "dependency-report.json"));

// Dossiers are altered freely below, so they are handled untyped.
type Dossier = any;
const errors = (doc: Json): string[] => [...validate(doc, SCHEMA), ...consistency(doc)];
const altered = (change: (doc: Dossier) => void): Dossier => {
  const doc = structuredClone(EXAMPLE);
  change(doc);
  return doc;
};
const setCheck = (doc: Dossier, id: string, status: string) => {
  for (const check of doc.checks) if (check.id === id) check.status = status;
};

/** Named dossiers and whether each is valid. Also used to hold dossier.jq to the same answers. */
const DOSSIERS: [string, Dossier, boolean][] = [
  ["the example", EXAMPLE, true],
  ["installation authorized", altered((d) => { d.decision.installation_authorized = true; }), false],
  ...MANDATORY.map((id): [string, Dossier, boolean] =>
    [`recommend with ${id} unknown`, altered((d) => setCheck(d, id, "unknown")), false]),
  ["recommend with a mandatory check absent", altered((d) => { d.checks = d.checks.filter((c: Dossier) => c.id !== "malicious_advisory"); }), false],
  ["a pass with no evidence", altered((d) => { d.checks[0].evidence_ids = []; }), false],
  ["a finding citing missing evidence", altered((d) => { d.findings[0].evidence_ids = ["e42"]; }), false],
  ["a reject with no failing check", altered((d) => { d.decision.status = "reject"; }), false],
  ["a defer with an unknown check", altered((d) => { d.decision.status = "defer"; d.checks[3].status = "unknown"; d.checks[3].evidence_ids = []; }), true],
  ["a date-only assessment time", altered((d) => { d.assessment_time = "2026-11-28"; }), false],
  ["a date-only evidence time", altered((d) => { d.evidence[0].observed_at = "2026-11-28"; }), false],
  ["null timestamps", altered((d) => { d.assessment_time = null; d.evidence[0].observed_at = null; }), true],
  ["an unknown field", altered((d) => { d.score = 97; }), false],
  ["duplicate check ids", altered((d) => { d.checks.push(structuredClone(d.checks[0])); }), false],
  ["a decision that is not an object", altered((d) => { d.decision = "maybe"; }), false],
  ["checks that are not objects", altered((d) => { d.checks = ["identity"]; d.evidence = [7]; }), false],
];

describe("dossier validator", () => {
  for (const [name, doc, valid] of DOSSIERS) {
    test(`${name} is ${valid ? "valid" : "invalid"}`, () => {
      const found = errors(doc);
      if (valid) assert.deepEqual(found, []);
      else assert.ok(found.length > 0);
    });
  }

  test("a decision that is not an object is reported, not a crash", () => {
    const found = checkText(JSON.stringify(altered((d) => { d.decision = "maybe"; })), SCHEMA);
    assert.ok(found.some((e) => e.startsWith("$.decision: expected type")), found.join("\n"));
  });

  test("a dossier that is not an object is reported", () => {
    assert.deepEqual(checkText("```json\n[\"schema_version\"]\n```", SCHEMA), ['$: expected type ["object"], got array']);
  });

  test("an unsupported schema keyword fails loudly", () => {
    assert.deepEqual(validate("x", { type: "string", maxLength: 3 }), ['$: validator does not support keywords ["maxLength"]']);
  });

  const fenced = "```json\n" + JSON.stringify(EXAMPLE) + "\n```\nDECISION: recommend\n";
  test("a dossier is found in a Markdown answer", () => {
    assert.deepEqual(checkText("Summary\n" + fenced, SCHEMA), []);
  });

  test("a dossier is found after another code block", () => {
    assert.deepEqual(checkText("Use:\n```js\nconst a = 1;\n```\nDossier:\n" + fenced, SCHEMA), []);
  });

  test("an answer with no dossier is invalid", () => {
    assert.deepEqual(checkText("DECISION: recommend", SCHEMA), ["parse: no JSON dossier found"]);
  });

  test("check-dossier.sh reports exactly the same errors", (t) => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "dv-dossier."));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    for (const [name, doc] of DOSSIERS) {
      const file = path.join(dir, "dossier.json");
      writeFileSync(file, JSON.stringify(doc));
      const done = spawnSync(path.join(SKILL, "scripts", "check-dossier.sh"), [file], { encoding: "utf8" });
      const fromJq = done.stdout.split("\n").filter((line) => line.startsWith("  - ")).map((line) => line.slice(4));
      const fromTs = checkText(JSON.stringify(doc), SCHEMA);
      assert.deepEqual(fromJq, fromTs, name);
      assert.equal(done.status, fromTs.length === 0 ? 0 : 1, name);
    }
  });
});

describe("skill packaging", () => {
  const skillText = readFileSync(path.join(SKILL, "SKILL.md"), "utf8");

  test("the example dossier in the skill is the one in examples/", () => {
    assert.deepEqual(readJson(path.join(SKILL, "assets", "example-report.json")), EXAMPLE);
  });

  test("links in SKILL.md stay inside the skill directory and resolve", () => {
    for (const [, target] of skillText.matchAll(/\]\(([^)#]+)\)/g)) {
      if (!target || target.startsWith("http")) continue;
      const resolved = path.normalize(path.join(SKILL, target));
      assert.ok(resolved.startsWith(SKILL + path.sep), target);
      assert.ok(existsSync(resolved), target);
    }
  });

  test("the frontmatter is well formed and SKILL.md is under 500 lines", () => {
    const frontmatter = /^---\n(.*?)\n---\n/s.exec(skillText)?.[1];
    assert.ok(frontmatter, "no frontmatter");
    const name = /^name:\s*(\S+)\s*$/m.exec(frontmatter)?.[1] ?? "";
    const description = /^description:\s*(.+)$/m.exec(frontmatter)?.[1] ?? "";
    assert.equal(name, "dependency-vet");
    assert.match(name, /^[a-z0-9]+(-[a-z0-9]+)*$/);
    assert.ok(name.length <= 64);
    assert.ok(description.length > 0 && description.length <= 1024);
    assert.ok(skillText.split("\n").length < 500);
  });

  test("the skill carries its own copy of the licence, the same as the repository's", () => {
    assert.equal(readFileSync(path.join(SKILL, "LICENSE"), "utf8"), readFileSync(path.join(ROOT, "LICENSE"), "utf8"));
  });

  test("the frontmatter names the tools and hosts the scripts need, and the version is 0.2.0", () => {
    const frontmatter = /^---\n(.*?)\n---\n/s.exec(skillText)?.[1] ?? "";
    const compatibility = /^compatibility:\s*(.+)$/m.exec(frontmatter)?.[1] ?? "";
    assert.ok(compatibility.length > 0 && compatibility.length <= 500, `compatibility is ${compatibility.length} characters`);
    for (const word of ["curl", "jq", "tar", "registry.npmjs.org", "crates.io", "static.crates.io", "api.osv.dev",
      "api.deps.dev", "www.cisa.gov", "api.first.org"]) {
      assert.ok(compatibility.includes(word), word);
    }
    assert.match(frontmatter, /^ {2}version: "0\.2\.0"$/m);
  });

  test("the skill text puts the scripts first, the references second and unknown last", () => {
    const body = skillText.replace(/\s+/g, " ");
    const order = ["scripts/vet-npm.sh", "exits 69 or 70", "every mandatory check is `unknown`"].map((t) => body.indexOf(t));
    assert.ok(order.every((at) => at >= 0), JSON.stringify(order));
    assert.deepEqual(order, [...order].sort((a, b) => a - b));
    for (const phrase of ["scripts/vet-cargo.sh", "do not look for one elsewhere", "still make the advisory query", "--read", "references/facts.md",
      "The script failed, but I know this package", "Run the script; do not read"]) {
      assert.ok(body.includes(phrase), phrase);
    }
    // Rough size limit: about 5k tokens.
    assert.ok(skillText.split(/\s+/).length <= 2600, `${skillText.split(/\s+/).length} words`);
  });
});
