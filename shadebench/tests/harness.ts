/**
 * Shared set-up for the tests that run vet-npm.sh and vet-cargo.sh offline.
 *
 * A test picks a recorded case, optionally alters a private copy of it, and
 * runs the real script with the stand-in `curl` and `date` from tests/stub
 * first on PATH. The script gets an empty working directory, an empty HOME and
 * its own scratch area, so anything it leaves behind is visible.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after } from "node:test";
import { gunzipSync, gzipSync } from "node:zlib";
import { readJson, ROOT, validate, type JsonObject } from "../scripts/validate-report.ts";
import { readTar, writeTar, type TarEntry } from "./tar.ts";

export const SCRIPTS = path.join(ROOT, "skills", "dependency-vet", "scripts");
export const STUB = path.join(ROOT, "shadebench", "tests", "stub");
export const FIXTURES = path.join(ROOT, "shadebench", "tests", "fixtures", "scripts");
const FACTS_SCHEMA = readJson(path.join(ROOT, "skills", "dependency-vet", "assets", "facts.schema.json")) as JsonObject;

export const SECTIONS = ["registry", "advisories", "artifact", "dependencies", "provenance"];
export const CHECKS = ["identity", "install_execution", "malicious_advisory", "release_age", "source_policy", "vulnerability_advisory"];

export const OSV = "POST https://api.osv.dev/v1/query";
export const MS_PACKUMENT = "GET https://registry.npmjs.org/ms";
export const MS_TARBALL = "GET https://registry.npmjs.org/ms/-/ms-2.1.3.tgz";

/** What the stub curl answers for one request. See tests/stub/curl. */
export type Route =
  | { status: number; body: string | null; unsized?: boolean }
  | { exit: number; stderr: string };
/** A list answers successive requests in turn, repeating its last entry. */
export type Routes = Record<string, Route | Route[]>;
export const NO_NETWORK: Routes = { "*": { exit: 6, stderr: "curl: (6) Could not resolve host" } };
export const HTTP_503: Route = { status: 503, body: null };
export const TIMEOUT: Route = { exit: 28, stderr: "curl: (28) Operation timed out" };

// The facts object is checked against its schema on every run, so tests read it untyped.
export type Facts = any;

/** A private copy of a recorded case that a test may alter before the script runs. */
export class Scenario {
  readonly dir: string;
  routes: Routes;

  constructor(dir: string) {
    this.dir = dir;
    this.routes = readJson(path.join(dir, "routes.json")) as Routes;
  }

  /** The one route key that starts with `prefix`. */
  key(prefix: string): string {
    const found = Object.keys(this.routes).filter((k) => k.startsWith(prefix));
    assert.equal(found.length, 1, `expected one route starting with ${prefix}`);
    return found[0] as string;
  }

  /** Path of the recorded body for a route. */
  body(key: string): string {
    const route = this.routes[key];
    assert.ok(route && !Array.isArray(route) && "body" in route && route.body !== null, `no recorded body for ${key}`);
    return path.join(this.dir, route.body);
  }

  /** Answer a route with this body instead of the recording. */
  serve(key: string, body: string | Buffer, extra: { status?: number; unsized?: boolean } = {}): void {
    const name = `altered-${Object.keys(this.routes).indexOf(key)}.body`;
    writeFileSync(path.join(this.dir, name), body);
    this.routes[key] = { status: extra.status ?? 200, body: name, ...(extra.unsized ? { unsized: true } : {}) };
  }

  /** Answer successive requests for a route with these bodies in turn, repeating the last. */
  serveInTurn(key: string, bodies: string[]): void {
    this.routes[key] = bodies.map((body, i) => {
      writeFileSync(path.join(this.dir, `turn-${i}.body`), body);
      return { status: 200, body: `turn-${i}.body` };
    });
  }

  /** Replace the route with this key, or else the one route whose key starts with it. */
  fail(key: string, route: Route): void {
    this.routes[key in this.routes ? key : this.key(key)] = route;
  }

  /** Change the recorded JSON body of a route in place. */
  editJson(key: string, change: (doc: Facts) => void): void {
    const doc = readJson(this.body(key));
    change(doc);
    writeFileSync(this.body(key), JSON.stringify(doc));
  }
}

/** The entries of the recorded ms@2.1.3 tarball. */
export function msEntries(scenario: Scenario): TarEntry[] {
  return readTar(gunzipSync(readFileSync(scenario.body(MS_TARBALL))));
}

/** Point the registry metadata for ms@2.1.3 at this digest. */
export function setMsDigest(scenario: Scenario, integrity: string, shasum: string): void {
  scenario.editJson(MS_PACKUMENT, (packument) => Object.assign(packument.versions["2.1.3"].dist, { integrity, shasum }));
}

/**
 * Serve these tar entries as the ms@2.1.3 tarball, and make the registry
 * metadata list its digest, so that integrity verification passes and the
 * archive's content is what gets judged.
 */
export function serveMsTarball(scenario: Scenario, entries: Buffer[]): Buffer {
  const tarball = gzipSync(writeTar(entries));
  writeFileSync(scenario.body(MS_TARBALL), tarball);
  setMsDigest(scenario, "sha512-" + createHash("sha512").update(tarball).digest("base64"),
    createHash("sha1").update(tarball).digest("hex"));
  return tarball;
}

export const CRATE_FILE = "GET https://static.crates.io/crates/smallvec/smallvec-1.6.0.crate";
export const CRATE_VERSION = "GET https://crates.io/api/v1/crates/smallvec/1.6.0";

/** The entries of the recorded smallvec@1.6.0 crate file. */
export function crateEntries(scenario: Scenario): TarEntry[] {
  return readTar(gunzipSync(readFileSync(scenario.body(CRATE_FILE))));
}

/** Serve these tar entries as the smallvec@1.6.0 crate file, with the registry listing its checksum. */
export function serveCrate(scenario: Scenario, entries: Buffer[]): void {
  const crate = gzipSync(writeTar(entries));
  writeFileSync(scenario.body(CRATE_FILE), crate);
  scenario.editJson(CRATE_VERSION, (doc) => { doc.version.checksum = createHash("sha256").update(crate).digest("hex"); });
}

export interface RunOptions {
  /** Alter the scenario before the run. */
  mutate?: (scenario: Scenario) => void;
  /** Replace every recorded route. */
  routes?: Routes;
  /** Clock value, in place of the time the case was recorded. */
  now?: string;
  /** Script options that go before the package name. */
  options?: string[];
  /** Package name and version, in place of the recorded case's own. */
  args?: string[];
  /** PATH for the script, in place of the stubs followed by the caller's PATH. */
  path?: string;
}

export interface Result {
  script: string;
  code: number | null;
  stdout: string;
  stderr: string;
  /** One entry per request the script made through the stub curl. */
  requests: { key: string; url: string; argv: string[]; recorded: boolean }[];
  /** Whatever the script left in its scratch area, working directory or HOME. Should be nothing. */
  leftovers: string[];
  /** The parsed facts object, or null when the script failed or printed something else. */
  facts: Facts;
}

const tempDirs: string[] = [];
after(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

export function tempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

/** Run a recorded case's script against a private copy of its fixtures. */
export function run(caseName: string, options: RunOptions = {}): Result {
  const tmp = tempDir("dv-test.");
  cpSync(path.join(FIXTURES, caseName), path.join(tmp, "case"), { recursive: true });
  const scenario = new Scenario(path.join(tmp, "case"));
  if (options.routes) scenario.routes = { ...options.routes };
  options.mutate?.(scenario);
  writeFileSync(path.join(scenario.dir, "routes.json"), JSON.stringify(scenario.routes));

  const spec = readJson(path.join(scenario.dir, "case.json")) as { script: string; args: string[]; now: string };
  const watched = ["scratch", "work", "home"].map((name) => path.join(tmp, name));
  for (const dir of watched) mkdirSync(dir);
  const [scratch, work, home] = watched as [string, string, string];
  const log = path.join(tmp, "requests.log");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: options.path ?? STUB + path.delimiter + process.env.PATH,
    TMPDIR: scratch,
    HOME: home,
    DV_STUB_DIR: scenario.dir,
    DV_STUB_LOG: log,
    DV_STUB_NOW: options.now ?? spec.now,
  };
  delete env.DV_STUB_RECORD;
  const done = spawnSync(path.join(SCRIPTS, spec.script), [...(options.options ?? []), ...(options.args ?? spec.args)],
    { env, cwd: work, encoding: "utf8", timeout: 120_000, maxBuffer: 64 * 1024 * 1024 });
  let facts: Facts = null;
  if (done.status === 0) {
    try {
      facts = JSON.parse(done.stdout);
    } catch {
      facts = null;  // --read mode prints file content, not a facts object
    }
  }
  return {
    script: spec.script,
    code: done.status,
    stdout: done.stdout,
    stderr: done.stderr,
    requests: existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line)) : [],
    leftovers: watched.flatMap((dir) => readdirSync(dir).map((name) => `${path.basename(dir)}/${name}`)),
    facts,
  };
}

/** Run a case that must print a facts object, and apply the checks that hold for every such run. */
export function vet(caseName: string, options: RunOptions = {}): Result {
  const result = run(caseName, options);
  assert.equal(result.code, 0, result.stderr);
  assert.ok(result.facts, "stdout is not a JSON object");
  assert.deepEqual(validate(result.facts, FACTS_SCHEMA), [], "output does not fit facts.schema.json");
  assert.deepEqual(result.leftovers, [], "the script left files behind");
  assert.deepEqual(result.facts.checks.map((c: Facts) => c.id).sort(), CHECKS);
  const evidenceIds: string[] = result.facts.evidence.map((e: Facts) => e.id);
  for (const check of result.facts.checks) {
    for (const id of check.evidence_ids) assert.ok(evidenceIds.includes(id), `${check.id} cites missing evidence ${id}`);
    if (check.verdict === "pass" || check.verdict === "fail") {
      assert.ok(check.evidence_ids.length > 0, `${check.id} is ${check.verdict} with no evidence`);
    }
  }
  return result;
}

export const verdicts = (result: Result): Record<string, string> =>
  Object.fromEntries(result.facts.checks.map((c: Facts) => [c.id, c.verdict]));
export const statuses = (result: Result): Record<string, string> =>
  Object.fromEntries(SECTIONS.map((s) => [s, result.facts[s].status]));
export const every = (keys: string[], value: string): Record<string, string> =>
  Object.fromEntries(keys.map((k) => [k, value]));

/** The script refused before doing anything: no output, no request, nothing left behind. */
export function assertRefused(result: Result, code: number, label: string): void {
  assert.equal(result.code, code, `${label}: exit code (stderr: ${result.stderr.trim()})`);
  assert.equal(result.stdout, "", `${label}: stdout must be empty`);
  assert.deepEqual(result.leftovers, [], `${label}: files left behind`);
}

/** The artifact was inspected and something about it needs a person: the install check must not pass. */
export function assertFlagged(result: Result, flag: string): void {
  const artifact = result.facts.artifact;
  assert.equal(artifact.status, "ok", artifact.reason);
  assert.equal(artifact.integrity.match, true);
  assert.ok(artifact.listing_flags.includes(flag), `expected listing flag ${flag}, got ${JSON.stringify(artifact.listing_flags)}`);
  assert.equal(verdicts(result).install_execution, "needs_judgement");
}

/** The artifact could not be trusted at all: nothing about it is reported and the install check is unknown. */
export function assertNotInspected(result: Result, status: string, reason: string): void {
  const artifact = result.facts.artifact;
  assert.deepEqual([artifact.status, artifact.coverage], [status, "not_inspected"], artifact.reason);
  assert.ok(artifact.reason.includes(reason), `reason was: ${artifact.reason}`);
  assert.deepEqual([artifact.hooks, artifact.native_files, artifact.review_members], [[], [], []]);
  assert.equal(verdicts(result).install_execution, "unknown");
}
