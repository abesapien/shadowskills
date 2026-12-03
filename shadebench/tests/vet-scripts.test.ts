/**
 * Offline tests for vet-npm.sh and vet-cargo.sh. Run: npm test
 *
 * The scripts run for real, but `curl` and `date` on PATH are the stand-ins in
 * shadebench/tests/stub, which serve responses recorded under
 * fixtures/scripts/ and a fixed clock. Nothing here uses the network. To
 * refresh the recordings, run fixtures/scripts/record.sh.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, symlinkSync } from "node:fs";
import path from "node:path";
import { describe, test } from "node:test";
import { readJson } from "../scripts/validate-report.ts";
import {
  CHECKS, every, FIXTURES, HTTP_503, MS_PACKUMENT, MS_TARBALL, msEntries, NO_NETWORK, OSV, run, SECTIONS, serveMsTarball,
  setMsDigest, statuses, STUB, tempDir, TIMEOUT, verdicts, vet, type Facts, type Result, type Route, type Scenario,
} from "./harness.ts";
import { tarEntry } from "./tar.ts";

const CASES = readdirSync(FIXTURES).filter((d) => existsSync(path.join(FIXTURES, d, "case.json"))).sort();
const SHARED_HOSTS = ["api.osv.dev", "api.deps.dev", "www.cisa.gov", "api.first.org"];
const ALLOWED_HOSTS: Record<string, string[]> = {
  "vet-npm.sh": [...SHARED_HOSTS, "registry.npmjs.org"],
  "vet-cargo.sh": [...SHARED_HOSTS, "crates.io", "static.crates.io"],
};

describe("recorded cases", () => {
  test("there are at least seven", () => assert.ok(CASES.length >= 7));

  for (const caseName of CASES) {
    test(`${caseName} replays to the facts object the live run printed`, () => {
      assert.deepEqual(vet(caseName).facts, readJson(path.join(FIXTURES, caseName, "expected.json")));
    });

    test(`${caseName} only contacts the declared hosts, with the safety flags`, () => {
      const result = vet(caseName);
      assert.ok(result.requests.length > 0);
      for (const request of result.requests) {
        assert.ok(request.recorded, `request with no recorded response: ${request.key}`);
        const url = new URL(request.url);
        assert.equal(url.protocol, "https:", request.key);
        assert.ok(ALLOWED_HOSTS[result.script]?.includes(url.hostname), `undeclared host in ${request.key}`);
        for (const flag of ["--proto", "--proto-redir"]) {
          assert.equal(request.argv[request.argv.indexOf(flag) + 1], "=https", `${flag} in ${request.key}`);
        }
        assert.ok(request.argv.includes("--max-filesize"), `no size cap in ${request.key}`);
        assert.ok(request.argv.includes("-m"), `no timeout in ${request.key}`);
      }
    });
  }
});

describe("verdicts for the recorded cases", () => {
  test("a clean package passes every mechanical check", () => {
    const result = vet("npm-clean-ms");
    assert.deepEqual(statuses(result), every(SECTIONS, "ok"));
    assert.deepEqual(verdicts(result), {
      identity: "needs_judgement", source_policy: "needs_judgement", malicious_advisory: "pass",
      vulnerability_advisory: "pass", release_age: "pass", install_execution: "pass",
    });
    const artifact = result.facts.artifact;
    assert.equal(artifact.coverage, "inspected");
    assert.deepEqual([artifact.integrity.algorithm, artifact.integrity.match], ["sha512", true]);
    assert.deepEqual([artifact.hooks, artifact.manifest_mismatch, artifact.listing_flags], [[], [], []]);
  });

  test("a vulnerable version needs judgement and never passes", () => {
    const result = vet("npm-vuln-minimist");
    assert.equal(verdicts(result).vulnerability_advisory, "needs_judgement");
    assert.equal(verdicts(result).malicious_advisory, "pass");
    const advisories = result.facts.advisories;
    assert.deepEqual(advisories.vulnerabilities.map((a: Facts) => a.id).sort(), ["GHSA-vh95-rmgr-6w4m", "GHSA-xvch-5gv4-984h"]);
    for (const advisory of advisories.vulnerabilities) {
      assert.ok(advisory.published && advisory.modified && advisory.fixed.length > 0, advisory.id);
    }
    assert.equal(advisories.cross_check.status, "ok");
    assert.deepEqual(advisories.exploitation.cves.map((c: Facts) => c.cve).sort(), ["CVE-2020-7598", "CVE-2021-44906"]);
    for (const cve of advisories.exploitation.cves) {
      assert.equal(cve.known_exploited, false);
      assert.equal(typeof cve.epss, "number");
    }
  });

  test("a malware record for an unpublished version fails, and no tarball is requested", () => {
    const result = vet("npm-unpublished-chalk");
    assert.deepEqual([result.facts.registry.exists, result.facts.registry.version_exists], [true, false]);
    assert.deepEqual(result.facts.advisories.malware.map((a: Facts) => a.id), ["MAL-2025-46969"]);
    assert.deepEqual(verdicts(result), {
      identity: "fail", source_policy: "unknown", malicious_advisory: "fail",
      vulnerability_advisory: "pass", release_age: "unknown", install_execution: "unknown",
    });
    assert.equal(result.facts.artifact.coverage, "not_inspected");
    assert.ok(!result.requests.some((r) => r.url.includes("chalk-5.6.1")));
  });

  test("a security placeholder fails identity and the malware check", () => {
    const result = vet("npm-placeholder-crossenv");
    assert.equal(result.facts.registry.security_placeholder, true);
    assert.deepEqual([verdicts(result).identity, verdicts(result).malicious_advisory], ["fail", "fail"]);
  });

  for (const caseName of ["npm-missing", "cargo-missing"]) {
    test(`${caseName}: a package that does not exist fails identity`, () => {
      const result = vet(caseName);
      const registry = result.facts.registry;
      assert.deepEqual([registry.status, registry.exists, registry.version_exists], ["ok", false, false]);
      assert.equal(verdicts(result).identity, "fail");
      for (const check of ["source_policy", "release_age", "install_execution"]) assert.equal(verdicts(result)[check], "unknown", check);
    });
  }

  test("a vulnerable crate reports its RustSec advisory and a sha256 match", () => {
    const result = vet("cargo-vuln-smallvec");
    assert.deepEqual(statuses(result), every(SECTIONS, "ok"));
    assert.ok(result.facts.advisories.vulnerabilities.some((a: Facts) => a.id === "RUSTSEC-2021-0003"));
    assert.equal(verdicts(result).vulnerability_advisory, "needs_judgement");
    assert.deepEqual([result.facts.artifact.integrity.algorithm, result.facts.artifact.integrity.match], ["sha256", true]);
  });

  test("release age is judged against the threshold", () => {
    const expected = readJson(path.join(FIXTURES, "npm-clean-ms", "expected.json")) as Facts;
    const published = Date.parse(expected.registry.published_at);
    const twoDaysLater = new Date(published + 2 * 86_400_000).toISOString().replace(/\.\d+Z$/, "Z");
    const byDefault = vet("npm-clean-ms", { now: twoDaysLater });
    assert.deepEqual([byDefault.facts.registry.age_days, verdicts(byDefault).release_age], [2, "fail"]);
    const relaxed = vet("npm-clean-ms", { now: twoDaysLater, options: ["--min-age-days", "2"] });
    assert.equal(verdicts(relaxed).release_age, "pass");
  });
});

describe("artifact mismatches", () => {
  test("a tarball that does not match the registry digest fails", () => {
    const result = vet("npm-clean-ms", {
      mutate: (s) => setMsDigest(s, "sha512-" + Buffer.alloc(64).toString("base64"), "0".repeat(40)),
    });
    assert.equal(result.facts.artifact.integrity.match, false);
    assert.equal(verdicts(result).install_execution, "fail");
  });

  test("a hook in the tarball that registry metadata does not show is reported", () => {
    // The tarball carries a postinstall script the registry metadata lacks. Its
    // digest is the one the registry lists, so integrity alone would pass it.
    const result = vet("npm-clean-ms", {
      mutate: (scenario) => {
        serveMsTarball(scenario, msEntries(scenario).map((entry) => {
          if (entry.name !== "package/package.json") return entry.raw;
          const manifest = JSON.parse(entry.data.toString("utf8"));
          manifest.scripts = { ...manifest.scripts, postinstall: "node index.js" };
          return tarEntry(entry.name, JSON.stringify(manifest));
        }));
      },
    });
    const artifact = result.facts.artifact;
    assert.equal(artifact.integrity.match, true);
    assert.deepEqual(artifact.manifest_mismatch, ["scripts"]);
    assert.deepEqual(artifact.hooks, [{ kind: "npm_script", name: "postinstall", value: "node index.js" }]);
    assert.deepEqual(artifact.review_members.map((m: Facts) => m.member), ["package/index.js"]);
    assert.equal(verdicts(result).install_execution, "needs_judgement");
  });
});

describe("failure contract: a failed lookup is unknown or error with a reason, never a pass", () => {
  function assertAdvisoriesUnavailable(result: Result, status: string, reason: string): void {
    const advisories = result.facts.advisories;
    assert.equal(advisories.status, status);
    assert.ok(advisories.reason.includes(reason), `reason was: ${advisories.reason}`);
    assert.deepEqual([advisories.malware, advisories.vulnerabilities], [[], []]);
    assert.deepEqual([verdicts(result).malicious_advisory, verdicts(result).vulnerability_advisory], ["unknown", "unknown"]);
    assert.ok(!result.facts.evidence.some((e: Facts) => e.id === "e2"), "no advisory evidence may be emitted");
  }

  for (const caseName of ["npm-clean-ms", "cargo-vuln-smallvec"]) {
    test(`${caseName}: with no network every section and check is unknown`, () => {
      const result = vet(caseName, { routes: NO_NETWORK });
      assert.deepEqual(statuses(result), every(SECTIONS, "unknown"));
      assert.deepEqual(verdicts(result), every(CHECKS, "unknown"));
      assert.deepEqual(result.facts.evidence, []);
      for (const section of ["registry", "advisories"]) assert.ok(result.facts[section].reason.includes("curl exit 6"), section);
    });
  }

  test("registry HTTP 5xx: registry checks are unknown, independent lookups still report", () => {
    const result = vet("npm-clean-ms", { mutate: (s) => s.fail(MS_PACKUMENT, HTTP_503) });
    assert.deepEqual([result.facts.registry.status, result.facts.registry.reason], ["unknown", "HTTP 503"]);
    assert.equal(result.facts.registry.exists, null);
    assert.equal(result.facts.artifact.coverage, "not_inspected");
    for (const check of ["identity", "source_policy", "release_age", "install_execution"]) assert.equal(verdicts(result)[check], "unknown", check);
    assert.equal(result.facts.advisories.status, "ok");
  });

  test("registry body that is not JSON is an error", () => {
    const result = vet("npm-clean-ms", { mutate: (s) => s.serve(MS_PACKUMENT, "<html>Bad gateway</html>") });
    assert.equal(result.facts.registry.status, "error");
    assert.ok(result.facts.registry.reason.includes("not a JSON"));
    assert.equal(verdicts(result).identity, "unknown");
  });

  const advisoryFailures: [string, (s: Scenario) => void, string, string][] = [
    ["HTTP 5xx", (s) => s.fail(OSV, HTTP_503), "unknown", "HTTP 503"],
    ["HTTP 404", (s) => s.fail(OSV, { status: 404, body: null }), "unknown", "HTTP 404"],
    ["a timeout", (s) => s.fail(OSV, TIMEOUT), "unknown", "curl exit 28"],
    ["a body that is not JSON", (s) => s.serve(OSV, "<html>Bad gateway</html>"), "error", "unexpected OSV response shape"],
    ["an error object", (s) => s.serve(OSV, '{"code": 3, "message": "Invalid query"}'), "error", "unexpected OSV response shape"],
  ];
  for (const [name, mutate, status, reason] of advisoryFailures) {
    test(`advisory lookup answering ${name} leaves a vulnerable version unknown`, () => {
      const result = vet("npm-vuln-minimist", { mutate });
      assertAdvisoriesUnavailable(result, status, reason);
      assert.equal(result.facts.registry.status, "ok");
    });
  }

  test("advisory lookup failure leaves a vulnerable crate unknown", () => {
    const result = vet("cargo-vuln-smallvec", { mutate: (s) => s.fail(OSV, { status: 500, body: null }) });
    assertAdvisoriesUnavailable(result, "unknown", "HTTP 500");
  });

  for (const [name, route] of [["HTTP 404", { status: 404, body: null }], ["a timeout", TIMEOUT]] as [string, Route][]) {
    test(`tarball answering ${name}: the artifact is not inspected`, () => {
      const result = vet("npm-clean-ms", { mutate: (s) => s.fail(MS_TARBALL, route) });
      const artifact = result.facts.artifact;
      assert.deepEqual([artifact.status, artifact.coverage, artifact.integrity.match], ["unknown", "not_inspected", null]);
      assert.ok(artifact.reason);
      assert.equal(verdicts(result).install_execution, "unknown");
      assert.equal(result.facts.dependencies.status, "unknown");
    });
  }

  const enrichment: [string, string][] = [
    ["kev", "GET https://www.cisa.gov/"], ["epss", "GET https://api.first.org/"], ["deps.dev", "GET https://api.deps.dev/v3/"],
  ];
  for (const [source, prefix] of enrichment) {
    test(`${source} failing changes no status and no verdict`, () => {
      const baseline = vet("npm-vuln-minimist");
      const result = vet("npm-vuln-minimist", { mutate: (s) => s.fail(prefix, HTTP_503) });
      assert.deepEqual(statuses(result), statuses(baseline));
      assert.deepEqual(verdicts(result), verdicts(baseline));
      const advisories = result.facts.advisories;
      assert.deepEqual(advisories.vulnerabilities, baseline.facts.advisories.vulnerabilities);
      if (source === "deps.dev") {
        assert.deepEqual([advisories.cross_check.status, advisories.cross_check.reason], ["unknown", "HTTP 503"]);
      } else {
        assert.equal(advisories.exploitation[source], "unknown");
        assert.ok(advisories.exploitation.reason.includes("HTTP 503"));
        const field = source === "kev" ? "known_exploited" : "epss";
        assert.deepEqual(advisories.exploitation.cves.map((c: Facts) => c[field]), [null, null]);
      }
    });
  }

  for (const caseName of ["npm-clean-ms", "cargo-vuln-smallvec"]) {
    test(`${caseName}: without jq the script exits 69 and prints nothing`, () => {
      // A PATH that holds the stubs and the ordinary tools, but no jq.
      const bin = tempDir("dv-nojq.");
      for (const tool of ["bash", "dirname", "grep", "sed", "mktemp", "head", "wc", "tr", "cut", "tar", "cat", "rm"]) {
        const found = spawnSync("which", [tool], { encoding: "utf8" }).stdout.trim();
        assert.ok(found, `${tool} is needed to run this test`);
        symlinkSync(found, path.join(bin, tool));
      }
      for (const tool of ["curl", "date"]) symlinkSync(path.join(STUB, tool), path.join(bin, tool));
      const result = run(caseName, { path: bin });
      assert.deepEqual([result.code, result.stdout], [69, ""]);
      assert.ok(result.stderr.includes("missing required tool 'jq'"), result.stderr);
      assert.deepEqual([result.requests, result.leftovers], [[], []]);
    });
  }
});
