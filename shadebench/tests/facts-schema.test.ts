/** Offline tests for the facts schema that vet-npm.sh and vet-cargo.sh print. Run: npm test */
import assert from "node:assert/strict";
import path from "node:path";
import { describe, test } from "node:test";
import { readJson, ROOT, validate, type JsonObject } from "../scripts/validate-report.ts";

const ASSETS = path.join(ROOT, "skills", "dependency-vet", "assets");
const SCHEMA = readJson(path.join(ASSETS, "facts.schema.json")) as JsonObject;
const REPORT_SCHEMA = readJson(path.join(ASSETS, "report.schema.json")) as JsonObject;
const EXAMPLE = readJson(path.join(ASSETS, "example-facts.json"));

const SECTIONS = ["registry", "advisories", "artifact", "dependencies", "provenance"];
const MANDATORY = ["identity", "source_policy", "malicious_advisory", "vulnerability_advisory", "release_age", "install_execution"];

// Facts objects are altered freely below, so they are handled untyped.
type Facts = any;
const example = (): Facts => structuredClone(EXAMPLE);
const errors = (doc: Facts): string[] => validate(doc, SCHEMA);
const assertValid = (doc: Facts) => assert.deepEqual(errors(doc), []);
const assertInvalid = (doc: Facts, label?: string) => assert.ok(errors(doc).length > 0, label);

describe("facts schema", () => {
  test("the example is valid", () => assertValid(example()));

  test("the example has every mandatory check exactly once", () => {
    assert.deepEqual(example().checks.map((c: Facts) => c.id).sort(), [...MANDATORY].sort());
  });

  test("every check in the example cites evidence that exists", () => {
    const ids = example().evidence.map((e: Facts) => e.id);
    for (const check of example().checks) {
      assert.ok(check.evidence_ids.length > 0, check.id);
      for (const id of check.evidence_ids) assert.ok(ids.includes(id), check.id);
    }
  });

  test("evidence entries fit the dossier schema, so they can be pasted into one", () => {
    const item = ((REPORT_SCHEMA.properties as JsonObject).evidence as JsonObject).items as JsonObject;
    for (const entry of example().evidence) assert.deepEqual(validate(entry, item), [], entry.id);
  });

  test("a section status is required and limited to ok, unknown and error", () => {
    for (const section of SECTIONS) {
      const missing = example();
      delete missing[section].status;
      assertInvalid(missing, section);
      const wrong = example();
      wrong[section].status = "pass";
      assertInvalid(wrong, section);
    }
  });

  test("a missing section is rejected", () => {
    for (const section of [...SECTIONS, "checks", "evidence"]) {
      const doc = example();
      delete doc[section];
      assertInvalid(doc, section);
    }
  });

  test("an unknown section with null data is valid", () => {
    const doc = example();
    doc.advisories = {
      status: "unknown", reason: "curl exit 6: could not resolve api.osv.dev",
      locator: "POST https://api.osv.dev/v1/query", malware: [], vulnerabilities: [],
      cross_check: { status: "skipped", reason: "primary advisory query failed", source: "deps.dev", only_osv: [], only_other: [] },
      exploitation: { kev: "skipped", epss: "skipped", reason: "primary advisory query failed", cves: [] },
    };
    Object.assign(doc.artifact, {
      status: "unknown", reason: "no network", locator: null, coverage: "not_inspected",
      integrity: { algorithm: null, expected: null, actual: null, match: null },
      size_bytes: null, file_count: null, native_file_count: null,
    });
    assertValid(doc);
  });

  test("a verdict cannot use decision vocabulary", () => {
    for (const verdict of ["recommend", "defer", "reject", "not_applicable"]) {
      const doc = example();
      doc.checks[0].verdict = verdict;
      assertInvalid(doc, verdict);
    }
  });

  test("an unexpected property is rejected", () => {
    const doc = example();
    doc.decision = { status: "recommend" };
    assertInvalid(doc);
  });

  test("a version range is rejected", () => {
    const doc = example();
    doc.candidate.version = "^2.1.3";
    assertInvalid(doc);
  });

  test("an advisory requires aliases", () => {
    const doc = example();
    doc.advisories.vulnerabilities = [{
      id: "GHSA-xxxx-xxxx-xxxx", summary: "s", severity: "HIGH", informational: null, fixed: [],
      published: "2026-10-01T18:32:46Z", modified: null,
    }];
    assertInvalid(doc);
    doc.advisories.vulnerabilities[0].aliases = ["CVE-2026-0001"];
    assertValid(doc);
  });

  test("exploitation data may be null but not a string", () => {
    const doc = example();
    const cve: Facts = { cve: "CVE-2026-0001", known_exploited: null, epss: null, epss_percentile: null };
    doc.advisories.exploitation = { kev: "unknown", epss: "unknown", reason: "KEV: HTTP 503", cves: [cve] };
    assertValid(doc);
    cve.known_exploited = "no";
    assertInvalid(doc);
  });

  test("enrichment sections cannot be omitted", () => {
    for (const key of ["cross_check", "exploitation"]) {
      const doc = example();
      delete doc.advisories[key];
      assertInvalid(doc, key);
    }
  });
});
