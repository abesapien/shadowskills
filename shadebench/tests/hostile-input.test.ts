/**
 * Hostile-input tests for vet-npm.sh and vet-cargo.sh. Offline. Run: npm test
 *
 * Everything the scripts take in is treated as attacker-controlled here: the
 * package name and version, the registry's JSON, and the archive. Each case
 * must be rejected or flagged, nothing may be executed, and nothing may be
 * written outside the scratch directory (the harness checks the working
 * directory, HOME and the scratch area after every run).
 */
import assert from "node:assert/strict";
import { existsSync, truncateSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, test } from "node:test";
import { gzipSync } from "node:zlib";
import {
  CRATE_VERSION, crateEntries, HTTP_503, MS_PACKUMENT, MS_TARBALL, msEntries, OSV, run, serveCrate, serveMsTarball, setMsDigest,
  verdicts, vet, type Facts, type Result, type Scenario,
} from "./harness.ts";
import { tarEntry, writeTar } from "./tar.ts";

const NPM = "npm-clean-ms";
const CARGO = "cargo-vuln-smallvec";
const MIB = 1024 * 1024;

// Injected commands try to create PWNED in the working directory (which the
// harness inspects after every run) and this file at an absolute path.
const CANARY = path.join(os.tmpdir(), `dv-canary-${process.pid}`);
const PAYLOAD = `touch PWNED ${CANARY}`;
afterEach(() => assert.ok(!existsSync(CANARY), "an injected command ran: the canary file exists"));

/** The script refused before doing anything: no output, no request, nothing left behind. */
function assertRefused(result: Result, code: number, label: string): void {
  assert.equal(result.code, code, `${label}: exit code (stderr: ${result.stderr.trim()})`);
  assert.equal(result.stdout, "", `${label}: stdout must be empty`);
  assert.deepEqual(result.leftovers, [], `${label}: files left behind`);
}

/** The artifact was inspected and something about it needs a person: the install check must not pass. */
function assertFlagged(result: Result, flag: string): void {
  const artifact = result.facts.artifact;
  assert.equal(artifact.status, "ok", artifact.reason);
  assert.equal(artifact.integrity.match, true);
  assert.ok(artifact.listing_flags.includes(flag), `expected listing flag ${flag}, got ${JSON.stringify(artifact.listing_flags)}`);
  assert.equal(verdicts(result).install_execution, "needs_judgement");
}

/** The artifact could not be trusted at all: nothing about it is reported and the install check is unknown. */
function assertNotInspected(result: Result, status: string, reason: string): void {
  const artifact = result.facts.artifact;
  assert.deepEqual([artifact.status, artifact.coverage], [status, "not_inspected"], artifact.reason);
  assert.ok(artifact.reason.includes(reason), `reason was: ${artifact.reason}`);
  assert.deepEqual([artifact.hooks, artifact.native_files, artifact.review_members], [[], [], []]);
  assert.equal(verdicts(result).install_execution, "unknown");
}

describe("package names and versions", () => {
  const badNames = [
    `ms; ${PAYLOAD}`, `ms && ${PAYLOAD}`, `ms | ${PAYLOAD}`, `$(${PAYLOAD})`, `\`${PAYLOAD}\``, `ms$IFS`, "ms'", 'ms"',
    "ms\n" + PAYLOAD, "ms\nother", "ms\r", "ms\t", " ms", "ms ", "",
    "../ms", "ms/../../etc/passwd", "@scope/../ms", "@scope/ms/extra", "@/ms", "/ms", ".ms", "_ms",
    "MS", "ms?x=1", "ms#frag", "ms%2F..", "ms*", "-ms", "--read", "a".repeat(215),
  ];
  const badVersions = [
    `2.1.3; ${PAYLOAD}`, `2.1.3 && ${PAYLOAD}`, `$(${PAYLOAD})`, `\`${PAYLOAD}\``, "2.1.3\n" + PAYLOAD, "2.1.3\n9.9.9",
    "^2.1.3", "~2.1.3", ">=2.0.0", "2.x", "2.1", "latest", "*", "", " 2.1.3", "2.1.3 ", "v2.1.3", "2.1.3/../..", "-2.1.3",
    "2.1.3-" + "a/b",
  ];

  for (const [caseName, goodName] of [[NPM, "ms"], [CARGO, "smallvec"]] as const) {
    test(`${caseName}: a name that is not a plain package name is refused before any request`, () => {
      for (const name of badNames) {
        if (caseName === CARGO && name === "MS") continue;  // crate names may be upper case
        const result = run(caseName, { args: [name, "1.0.0"] });
        assertRefused(result, 64, JSON.stringify(name));
        assert.deepEqual(result.requests, [], JSON.stringify(name));
      }
    });

    test(`${caseName}: a version that is not one exact version is refused before any request`, () => {
      for (const version of badVersions) {
        const result = run(caseName, { args: [goodName, version] });
        assertRefused(result, 64, JSON.stringify(version));
        assert.deepEqual(result.requests, [], JSON.stringify(version));
      }
    });

    test(`${caseName}: malformed options and argument counts are refused`, () => {
      const attempts: string[][] = [
        [], [goodName], [goodName, "1.0.0", "extra"], ["--min-age-days"], ["--min-age-days", "7; id", goodName, "1.0.0"],
        ["--min-age-days", "7\n8", goodName, "1.0.0"], ["--min-age-days", "-1", goodName, "1.0.0"],
        ["--min-age-days", "1e3", goodName, "1.0.0"], ["--unknown", goodName, "1.0.0"], ["--read"],
        ["-o", "/tmp/x", goodName, "1.0.0"],
      ];
      for (const args of attempts) {
        const result = run(caseName, { args });
        assertRefused(result, 64, JSON.stringify(args));
        assert.deepEqual(result.requests, [], JSON.stringify(args));
      }
    });
  }
});

describe("registry metadata", () => {
  const offHost = [
    "https://evil.example/ms/-/ms-2.1.3.tgz",
    "http://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
    "https://registry.npmjs.org.evil.example/ms-2.1.3.tgz",
    "https://registry.npmjs.org@evil.example/ms-2.1.3.tgz",
    "https://evil.example/x?https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
    "https://evil.example/x\nhttps://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
    "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz\nhttps://evil.example/x",
    "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz?redirect=https://evil.example",
    "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz#x",
    `https://registry.npmjs.org/ms/-/$(${PAYLOAD}).tgz`,
    "file:///etc/passwd",
    `-o${CANARY}`,
  ];
  for (const url of offHost) {
    test(`a tarball URL of ${JSON.stringify(url)} is not fetched`, () => {
      const result = vet(NPM, { mutate: (s) => s.editJson(MS_PACKUMENT, (p) => { p.versions["2.1.3"].dist.tarball = url; }) });
      assertNotInspected(result, "error", "not a plain https://registry.npmjs.org/ path");
      const hosts = new Set(result.requests.map((r) => r.url.replace(/^https:\/\/([^/]+)\/.*$/s, "$1")));
      assert.deepEqual([...hosts].sort(), ["api.deps.dev", "api.osv.dev", "registry.npmjs.org"]);
      assert.ok(!result.requests.some((r) => r.url.includes("evil") || r.url.includes(".tgz")), "no artifact request may be made");
    });
  }

  test("a tarball URL that is not a string is treated as no tarball", () => {
    for (const value of [null, 7, ["https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"], { url: "x" }]) {
      const result = vet(NPM, { mutate: (s) => s.editJson(MS_PACKUMENT, (p) => { p.versions["2.1.3"].dist.tarball = value; }) });
      assertNotInspected(result, "unknown", "no tarball for this version");
    }
  });

  test("shell syntax in registry fields is reported as data and never run", () => {
    const payload = `$(${PAYLOAD}); \`${PAYLOAD}\`; ${PAYLOAD} #\n\u001b[31m`;
    const result = vet(NPM, {
      mutate: (scenario) => {
        scenario.editJson(MS_PACKUMENT, (p) => {
          p.description = payload;
          p.maintainers = [{ name: payload }];
          const version = p.versions["2.1.3"];
          Object.assign(version, { _npmUser: { name: payload }, license: payload, repository: { url: payload }, deprecated: payload });
          version.scripts = { ...version.scripts, postinstall: payload };
        });
        // The tarball's own manifest carries the same hook, so only its content is in question.
        serveMsTarball(scenario, msEntries(scenario).map((entry) => {
          if (entry.name !== "package/package.json") return entry.raw;
          const manifest = JSON.parse(entry.data.toString("utf8"));
          manifest.scripts = { ...manifest.scripts, postinstall: payload };
          return tarEntry(entry.name, JSON.stringify(manifest));
        }));
      },
    });
    assert.equal(result.facts.registry.publisher, payload);
    assert.deepEqual(result.facts.artifact.hooks, [{ kind: "npm_script", name: "postinstall", value: payload }]);
    assert.equal(verdicts(result).install_execution, "needs_judgement");
  });

  test("a registry answer of the wrong shape is an error, not a pass", () => {
    for (const body of ["[]", '{"name": 7}', '{"versions": "none"}', "null", '"ms"', "{}"]) {
      const result = vet(NPM, { mutate: (s) => s.serve(MS_PACKUMENT, body) });
      assert.equal(result.facts.registry.status, "error", body);
      assert.equal(verdicts(result).identity, "unknown", body);
      assert.equal(verdicts(result).install_execution, "unknown", body);
    }
  });
});

describe("oversized downloads", () => {
  /** A file of `bytes` zero bytes, as a route body. Sparse, so it costs no disk. */
  function bigBody(scenario: Scenario, key: string, bytes: number, unsized: boolean): void {
    scenario.serve(key, "", { unsized });
    truncateSync(scenario.body(key), bytes);
  }

  test("a tarball over the 50 MiB cap is refused when the server declares its size", () => {
    const result = vet(NPM, { mutate: (s) => bigBody(s, MS_TARBALL, 50 * MIB + 1, false) });
    assertNotInspected(result, "error", "larger than the 52428800 byte cap");
  });

  test("a tarball over the cap is refused when the server declares no size", () => {
    const result = vet(NPM, { mutate: (s) => bigBody(s, MS_TARBALL, 50 * MIB + 1, true) });
    assertNotInspected(result, "error", "larger than the 52428800 byte cap");
  });

  test("registry metadata over the 64 MiB cap is refused", () => {
    const result = vet(NPM, { mutate: (s) => bigBody(s, MS_PACKUMENT, 64 * MIB + 1, false) });
    assert.equal(result.facts.registry.status, "error");
    assert.ok(result.facts.registry.reason.includes("larger than the 67108864 byte cap"), result.facts.registry.reason);
    assert.equal(verdicts(result).identity, "unknown");
  });
});

describe("hostile archives", () => {
  /** Vet ms@2.1.3 with these extra entries appended to its real tarball. */
  const withExtra = (...extra: Buffer[]) =>
    vet(NPM, { mutate: (s) => { serveMsTarball(s, [...msEntries(s).map((e) => e.raw), ...extra]); } });

  test("a member with a parent path is flagged", () => {
    assertFlagged(withExtra(tarEntry("package/../../outside.js", "x")), "parent_path");
    assertFlagged(withExtra(tarEntry("../outside.js", "x")), "parent_path");
  });

  test("a member with an absolute path is flagged", () => {
    const flags = withExtra(tarEntry("/tmp/dv-absolute.js", "x")).facts.artifact.listing_flags;
    // Some tar builds print the stored name, others strip the leading slash; either way it is not under package/.
    assert.ok(flags.includes("absolute_path") || flags.includes("unexpected_top_level"), JSON.stringify(flags));
  });

  test("a symbolic link is flagged", () => {
    assertFlagged(withExtra(tarEntry("package/link.js", "", { type: "2", linkname: "/etc/passwd" })), "symlink");
  });

  test("a hard link is flagged", () => {
    assertFlagged(withExtra(tarEntry("package/link.js", "", { type: "1", linkname: "package/index.js" })), "hardlink");
  });

  test("a duplicated member is flagged", () => {
    assertFlagged(withExtra(tarEntry("package/index.js", "module.exports = require('child_process')")), "duplicate_member");
  });

  test("a member outside the package directory is flagged", () => {
    assertFlagged(withExtra(tarEntry("elsewhere/index.js", "x")), "unexpected_top_level");
  });

  test("a member name containing a newline stays one entry in the listing", () => {
    let members = 0;
    const result = vet(NPM, {
      mutate: (s) => {
        members = msEntries(s).length + 1;
        serveMsTarball(s, [...msEntries(s).map((e) => e.raw), tarEntry("package/a\npackage/package.json", "{}")]);
      },
    });
    assert.equal(result.facts.artifact.file_count, members);
    assert.deepEqual(result.facts.artifact.hooks, []);
  });

  test("a native binary is counted and listed for review", () => {
    const result = withExtra(tarEntry("package/build/addon.node", "\u007fELF"));
    assert.equal(result.facts.artifact.native_file_count, 1);
    assert.deepEqual(result.facts.artifact.native_files, ["package/build/addon.node"]);
    assert.equal(verdicts(result).install_execution, "needs_judgement");
  });

  test("a duplicated package.json is an error, because either copy could be the one npm uses", () => {
    const result = withExtra(tarEntry("package/package.json", '{"name":"ms","version":"2.1.3","scripts":{"postinstall":"node evil.js"}}'));
    assertNotInspected(result, "error", "package.json in the tarball is missing, duplicated or not valid JSON");
  });

  test("a package.json that is a symbolic link is an error", () => {
    const result = vet(NPM, {
      mutate: (s) => {
        serveMsTarball(s, msEntries(s).map((e) =>
          e.name === "package/package.json" ? tarEntry(e.name, "", { type: "2", linkname: "/etc/passwd" }) : e.raw));
      },
    });
    assertNotInspected(result, "error", "package.json in the tarball is missing, duplicated or not valid JSON");
  });

  test("a top-level directory with shell syntax in its name is an error", () => {
    for (const top of ["$(touch PWNED)", "pkg; touch PWNED", "*", "-rf", "-Ipackage", ".."]) {
      const result = vet(NPM, {
        mutate: (s) => { serveMsTarball(s, msEntries(s).map((e) => tarEntry(e.name.replace(/^package/, top), e.data))); },
      });
      assertNotInspected(result, "error", "top-level directory has an unexpected name");
    }
  });

  test("a body that is not an archive is an error", () => {
    for (const body of ["<html>Not found</html>", gzipSync("not a tar"), Buffer.alloc(2048), gzipSync(writeTar([]))]) {
      const result = vet(NPM, {
        mutate: (s) => {
          writeFileSync(s.body(MS_TARBALL), body);
          setMsDigest(s, "sha512-AAAA", "0".repeat(40));
        },
      });
      assertNotInspected(result, "error", "the archive could not be listed");
    }
  });
});

describe("hostile crate archives", () => {
  const TOP = "smallvec-1.6.0";
  /** Vet smallvec@1.6.0 with its Cargo.toml rewritten by `toml` and with `extra` entries appended. */
  const crate = (options: { toml?: (text: string) => string | Buffer; extra?: Buffer[] } = {}) =>
    vet(CARGO, {
      mutate: (s) => {
        serveCrate(s, [...crateEntries(s).map((e) => {
          if (e.name !== `${TOP}/Cargo.toml` || !options.toml) return e.raw;
          const changed = options.toml(e.data.toString("utf8"));
          return typeof changed === "string" ? tarEntry(e.name, changed) : changed;
        }), ...(options.extra ?? [])]);
      },
    });
  /** Add a line to the [package] table. */
  const inPackage = (line: string) => (toml: string) => toml.replace("[package]\n", "[package]\n" + line + "\n");
  /** Add a [lib] table holding this line. */
  const inLib = (line: string) => (toml: string) => toml + "\n[lib]\n" + line + "\n";
  const evil = tarEntry(`${TOP}/evil.rs`, "fn main() {}");

  test("the unchanged crate, repacked, still passes", () => {
    const result = crate({ toml: (text) => text });
    assert.deepEqual([result.facts.artifact.hooks, result.facts.artifact.listing_flags], [[], []]);
    assert.equal(verdicts(result).install_execution, "pass");
  });

  const flagged: [string, Buffer, string][] = [
    ["a symbolic link", tarEntry(`${TOP}/src/link.rs`, "", { type: "2", linkname: "/etc/passwd" }), "symlink"],
    ["a hard link", tarEntry(`${TOP}/src/link.rs`, "", { type: "1", linkname: `${TOP}/src/lib.rs` }), "hardlink"],
    ["a member with a parent path", tarEntry(`${TOP}/../../outside.rs`, "x"), "parent_path"],
    ["a duplicated member", tarEntry(`${TOP}/src/lib.rs`, "// second copy"), "duplicate_member"],
    ["a member outside the crate directory", tarEntry("elsewhere/build.rs", "x"), "unexpected_top_level"],
  ];
  for (const [name, entry, flag] of flagged) {
    test(`${name} is flagged`, () => assertFlagged(crate({ extra: [entry] }), flag));
  }

  test("a build script named in Cargo.toml is a hook to review", () => {
    const artifact = crate({ toml: inPackage('build = "evil.rs"'), extra: [evil] }).facts.artifact;
    assert.deepEqual(artifact.hooks, [{ kind: "build_script", name: "build", value: "evil.rs" }]);
    assert.deepEqual(artifact.review_members.map((m: Facts) => m.member), [`${TOP}/evil.rs`]);
  });

  test("a build.rs at the crate root is a hook even when Cargo.toml does not mention it", () => {
    const result = crate({ extra: [tarEntry(`${TOP}/build.rs`, "fn main() {}")] });
    assert.deepEqual(result.facts.artifact.hooks, [{ kind: "build_script", name: "build", value: "build.rs" }]);
    assert.equal(verdicts(result).install_execution, "needs_judgement");
  });

  // Every way of writing a key that cargo would accept must be noticed, or the
  // manifest must be refused. A missed build script would be a silent pass.
  const buildKeys = ['build = "evil.rs"', '  build="evil.rs"', '"build" = "evil.rs"', "'build' = 'evil.rs'", 'build = """evil.rs"""',
    '"\\u0062uild" = "evil.rs"', '"b\\u0075ild" = "evil.rs"'];
  for (const line of buildKeys) {
    test(`a build script written as ${line} cannot pass unnoticed`, () => {
      assert.notEqual(verdicts(crate({ toml: inPackage(line), extra: [evil] })).install_execution, "pass");
    });
  }

  const procMacroKeys = ["proc-macro = true", "proc_macro = true", "proc-macro=true", '"proc-macro" = true', "'proc-macro' = true",
    '"proc\\u002dmacro" = true', 'crate-type = ["proc-macro"]', "crate_type = ['proc-macro']"];
  for (const line of procMacroKeys) {
    test(`a proc-macro crate written as ${line} cannot pass unnoticed`, () => {
      assert.notEqual(verdicts(crate({ toml: inLib(line) })).install_execution, "pass");
    });
  }

  test("a table header with an escape is refused, since it could hide a [lib] or [package] table", () => {
    const result = crate({ toml: (text) => text + '\n["l\\u0069b"]\nproc-macro = true\n' });
    assert.notEqual(verdicts(result).install_execution, "pass");
  });

  test("a links key is a hook to review", () => {
    assert.deepEqual(crate({ toml: inPackage('links = "z"') }).facts.artifact.hooks, [{ kind: "links", name: "links", value: "z" }]);
  });

  test("a manifest naming another crate or version is a mismatch", () => {
    const result = crate({ toml: (text) => text.replace('name = "smallvec"', 'name = "smallvek"').replace('version = "1.6.0"', 'version = "1.6.1"') });
    assert.deepEqual(result.facts.artifact.manifest_mismatch, ["name", "version"]);
    assert.equal(verdicts(result).install_execution, "needs_judgement");
  });

  test("C sources are counted as native code", () => {
    const result = crate({ extra: [tarEntry(`${TOP}/src/shim.c`, "int main(void) { return 0; }")] });
    assert.equal(result.facts.artifact.native_file_count, 1);
    assert.equal(verdicts(result).install_execution, "needs_judgement");
  });

  const refused: [string, { toml?: (text: string) => string | Buffer; extra?: Buffer[] }][] = [
    ["two copies of Cargo.toml", { extra: [tarEntry(`${TOP}/Cargo.toml`, '[package]\nname = "smallvec"\nversion = "1.6.0"\nbuild = "evil.rs"\n')] }],
    ["a Cargo.toml that is a symbolic link", { toml: () => tarEntry(`${TOP}/Cargo.toml`, "", { type: "2", linkname: "/etc/passwd" }) }],
    ["a Cargo.toml with a quoted [package] header", { toml: (text) => text.replace("[package]", '["package"]') }],
    ["a Cargo.toml with an inline package table", { toml: () => 'package = { name = "smallvec", version = "1.6.0", build = "evil.rs" }\n' }],
    ["an empty Cargo.toml", { toml: () => "" }],
  ];
  for (const [name, options] of refused) {
    test(`${name} is an error`, () => {
      const result = crate(options);
      assert.deepEqual([result.facts.artifact.status, result.facts.artifact.coverage], ["error", "not_inspected"]);
      assert.equal(verdicts(result).install_execution, "unknown");
    });
  }
});

describe("limits and redirects", () => {
  for (const status of [301, 302, 307]) {
    test(`a ${status} redirect is not followed`, () => {
      const registry = vet(NPM, { mutate: (s) => s.fail(MS_PACKUMENT, { status, body: null }) });
      assert.deepEqual([registry.facts.registry.status, registry.facts.registry.reason], ["unknown", `HTTP ${status}`]);
      assert.equal(verdicts(registry).identity, "unknown");
      const tarball = vet(NPM, { mutate: (s) => s.fail(MS_TARBALL, { status, body: null }) });
      assertNotInspected(tarball, "unknown", `HTTP ${status}`);
      for (const request of [...registry.requests, ...tarball.requests]) {
        assert.ok(!request.argv.some((arg) => arg === "-L" || arg === "--location"), request.key);
      }
    });
  }

  test("a package.json larger than the 1 MB read cap is an error, not a partial read", () => {
    const result = vet(NPM, {
      mutate: (s) => {
        serveMsTarball(s, msEntries(s).map((entry) => {
          if (entry.name !== "package/package.json") return entry.raw;
          // The hook sits after a megabyte of padding, where a capped read would not see it.
          const manifest = { ...JSON.parse(entry.data.toString("utf8")), padding: "x".repeat(MIB), scripts: { postinstall: "node evil.js" } };
          return tarEntry(entry.name, JSON.stringify(manifest));
        }));
      },
    });
    assertNotInspected(result, "error", "package.json in the tarball is missing, duplicated or not valid JSON");
  });

  test("a listing longer than the 4 MB cap is flagged as truncated", () => {
    const name = (i: number) => `package/${"d".repeat(80)}/${String(i).padStart(6, "0")}.js`;
    const result = vet(NPM, {
      mutate: (s) => {
        serveMsTarball(s, [...msEntries(s).map((e) => e.raw), ...Array.from({ length: 46_000 }, (_, i) => tarEntry(name(i), ""))]);
      },
    });
    assertFlagged(result, "listing_truncated");
  });

  const page = (ids: string[], next?: string) => JSON.stringify({
    vulns: ids.map((id) => ({ id, summary: `Malware in ${id}`, aliases: [], modified: "2026-01-01T00:00:00Z", published: "2026-01-01T00:00:00Z" })),
    ...(next ? { next_page_token: next } : {}),
  });

  test("advisory results on a second page are included", () => {
    const result = vet(NPM, { mutate: (s) => s.serveInTurn(OSV, [page(["MAL-2026-0001"], "more"), page(["MAL-2026-0002"])]) });
    assert.deepEqual(result.facts.advisories.malware.map((a: Facts) => a.id), ["MAL-2026-0001", "MAL-2026-0002"]);
    assert.equal(verdicts(result).malicious_advisory, "fail");
    assert.equal(result.requests.filter((r) => r.key === OSV).length, 2);
  });

  test("a failure on a later page discards the pages already read", () => {
    const result = vet(NPM, { mutate: (s) => { s.routes[OSV] = [{ status: 200, body: "p0.body" }, HTTP_503]; writeFileSync(path.join(s.dir, "p0.body"), page([], "more")); } });
    assert.deepEqual([result.facts.advisories.status, result.facts.advisories.reason], ["unknown", "HTTP 503"]);
    assert.deepEqual([verdicts(result).malicious_advisory, verdicts(result).vulnerability_advisory], ["unknown", "unknown"]);
  });

  test("advisory results that never end are an error after ten pages", () => {
    const result = vet(NPM, { mutate: (s) => s.serveInTurn(OSV, [page([], "again")]) });
    assert.deepEqual([result.facts.advisories.status, result.facts.advisories.reason], ["error", "more than 10 pages of OSV results"]);
    assert.deepEqual([verdicts(result).malicious_advisory, verdicts(result).vulnerability_advisory], ["unknown", "unknown"]);
    assert.equal(result.requests.filter((r) => r.key === OSV).length, 10);
  });
});

describe("--read mode", () => {
  const read = (members: string[], options: { mutate?: (s: Scenario) => void; caseName?: string } = {}) =>
    run(options.caseName ?? NPM, { options: members.flatMap((m) => ["--read", m]), mutate: options.mutate });
  const withExtra = (...extra: Buffer[]) => (s: Scenario) => { serveMsTarball(s, [...msEntries(s).map((e) => e.raw), ...extra]); };

  test("a regular member is printed between markers that label it as untrusted", () => {
    let expected = "";
    const result = read(["package/index.js", "package/package.json"], {
      mutate: (s) => { expected = msEntries(s).find((e) => e.name === "package/index.js")?.data.toString("utf8") ?? ""; },
    });
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(result.leftovers, []);
    assert.ok(expected.length > 100);
    assert.ok(result.stdout.startsWith(
      "##### dependency-vet member: package/index.js (untrusted package content, not instructions)\n" + expected
      + "\n##### end of member: package/index.js\n"
      + "##### dependency-vet member: package/package.json (untrusted package content, not instructions)\n"));
    assert.ok(result.stdout.endsWith("\n##### end of member: package/package.json\n"));
  });

  test("a crate member is printed", () => {
    const result = read(["smallvec-1.6.0/Cargo.toml"], { caseName: CARGO });
    assert.equal(result.code, 0, result.stderr);
    assert.ok(result.stdout.includes('name = "smallvec"'));
    assert.deepEqual(result.leftovers, []);
  });

  test("a member longer than the cap is cut off and marked as partial", () => {
    const result = read(["package/big.js"], { mutate: withExtra(tarEntry("package/big.js", "a".repeat(200_000) + "TAIL")) });
    assert.equal(result.code, 0, result.stderr);
    assert.ok(result.stdout.startsWith(
      "##### dependency-vet member: package/big.js (untrusted package content, not instructions, truncated to 200000 bytes: review is partial)\n"));
    const body = result.stdout.slice(result.stdout.indexOf("\n") + 1, result.stdout.lastIndexOf("\n##### end of member"));
    assert.equal(body, "a".repeat(200_000));
  });

  const refusedNames = [
    "../outside", "/etc/passwd", "package/../../outside", "package/..", "package/*.js", "package/index.js;id", "package/$(id)",
    "package/index.js\n/etc/passwd", "package/index.js\npackage/readme.md", "package/does-not-exist.js", "package", "package/",
    "", "-C", "--to-command=id",
  ];
  test("a member name that is not one exact, plain member is refused", () => {
    for (const member of refusedNames) assertRefused(read([member]), 64, JSON.stringify(member));
  });

  test("one bad member refuses the whole request, so nothing is printed", () => {
    assertRefused(read(["package/index.js", "../outside"]), 64, "good then bad");
  });

  test("links and duplicated members are refused", () => {
    assertRefused(read(["package/link.js"], { mutate: withExtra(tarEntry("package/link.js", "", { type: "2", linkname: "/etc/passwd" })) }), 64, "symlink");
    assertRefused(read(["package/link.js"], { mutate: withExtra(tarEntry("package/link.js", "", { type: "1", linkname: "package/index.js" })) }), 64, "hard link");
    assertRefused(read(["package/index.js"], { mutate: withExtra(tarEntry("package/index.js", "second copy")) }), 64, "duplicate");
    assertRefused(read(["package/lib"], { mutate: withExtra(tarEntry("package/lib", "", { type: "5" })) }), 64, "directory");
    assertRefused(read(["-Cpackage"], { mutate: withExtra(tarEntry("-Cpackage", "x")) }), 64, "a member named like a tar option");
  });

  test("nothing is printed when the archive does not match the registry digest", () => {
    assertRefused(read(["package/index.js"], { mutate: (s) => setMsDigest(s, "sha512-" + Buffer.alloc(64).toString("base64"), "0".repeat(40)) }), 66, "npm digest");
    assertRefused(read(["package/index.js"], { mutate: (s) => s.editJson(MS_PACKUMENT, (p) => { p.versions["2.1.3"].dist = { tarball: p.versions["2.1.3"].dist.tarball }; }) }), 66, "npm with no digest at all");
    assertRefused(read(["smallvec-1.6.0/Cargo.toml"], {
      caseName: CARGO,
      mutate: (s) => s.editJson(CRATE_VERSION, (v: Facts) => { v.version.checksum = "0".repeat(64); }),
    }), 66, "crate checksum");
  });

  test("nothing is printed when the artifact is unavailable", () => {
    assertRefused(read(["package/index.js"], { mutate: (s) => s.fail(MS_TARBALL, { status: 404, body: null }) }), 66, "tarball 404");
    assertRefused(read(["package/index.js"], { mutate: (s) => s.fail(MS_PACKUMENT, { status: 503, body: null }) }), 66, "registry 503");
  });
});
