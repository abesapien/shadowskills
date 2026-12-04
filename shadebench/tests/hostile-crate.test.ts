/**
 * Hostile crate archives and Cargo.toml files for vet-cargo.sh. Offline. Run: npm test
 *
 * A crate runs code at build time through a build script or a proc-macro, and
 * both are declared in Cargo.toml. The tool has no TOML parser, so it accepts
 * the manifest only in the plain form that cargo publish writes and refuses
 * the rest. These tests hold it to that: every spelling must be either read
 * correctly or refused, never passed unread.
 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { assertFlagged, assertNotInspected, crateEntries, run, serveCrate, verdicts, vet, type Facts } from "./harness.ts";
import { tarEntry } from "./tar.ts";

const CARGO = "cargo-vuln-smallvec";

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

  // The findings of the 2026-12-02 review: each got a pass before Cargo.toml
  // was read strictly.
  const buildRs = tarEntry(`${TOP}/build.rs`, "fn main() {}");
  const buildHook = [{ kind: "build_script", name: "build", value: "build.rs" }];

  test("build = false in another table does not switch off a build.rs at the crate root", () => {
    for (const table of ["[package.metadata.x]", "[features]", "[profile.release]", "[dependencies.x]", "[[bin]]"]) {
      const result = crate({ toml: (text) => text + `\n${table}\nbuild = false\n`, extra: [buildRs] });
      assert.deepEqual(result.facts.artifact.hooks, buildHook, table);
      assert.equal(verdicts(result).install_execution, "needs_judgement", table);
    }
  });

  test("build = false in [package] does switch it off, and build = true does not", () => {
    assert.deepEqual(crate({ toml: inPackage("build = false"), extra: [buildRs] }).facts.artifact.hooks, []);
    assert.deepEqual(crate({ toml: inPackage("build = true"), extra: [buildRs] }).facts.artifact.hooks, buildHook);
  });

  test('build = "false" names a script called false; it is not the boolean', () => {
    const artifact = crate({ toml: inPackage('build = "false"'), extra: [tarEntry(`${TOP}/false`, "fn main() {}")] }).facts.artifact;
    assert.deepEqual(artifact.hooks, [{ kind: "build_script", name: "build", value: "false" }]);
    assert.deepEqual(artifact.review_members.map((m: Facts) => m.member), [`${TOP}/false`]);
  });

  test("a Cargo.toml larger than the 1 MB read cap is an error, not a partial read", () => {
    const padding = "# " + "x".repeat(1021) + "\n";
    for (const toml of [
      (text: string) => text + padding.repeat(1024) + "[lib]\nproc-macro = true\n",
      (text: string) => text.replace("[package]\n", "[package]\n" + padding.repeat(1024) + 'build = "evil.rs"\n'),
    ]) {
      const result = crate({ toml, extra: [evil] });
      assertNotInspected(result, "error", "Cargo.toml is larger than the 1000000 byte read cap");
    }
  });

  test("a build.rs spelled with another case or with a dot component is still a hook", () => {
    for (const name of [`${TOP}/BUILD.RS`, `${TOP}/Build.rs`, `${TOP}/./build.rs`, `${TOP}//build.rs`]) {
      const result = crate({ extra: [tarEntry(name, "fn main() {}")] });
      assert.deepEqual(result.facts.artifact.hooks, buildHook, name);
      assert.equal(verdicts(result).install_execution, "needs_judgement", name);
    }
  });

  test("a second Cargo.toml that differs only by case is flagged", () => {
    assertFlagged(crate({ extra: [tarEntry(`${TOP}/CARGO.TOML`, '[package]\nbuild = "evil.rs"\n')] }), "duplicate_member");
  });

  // Cargo.toml is accepted only in the plain form cargo publish writes, so
  // that reading it line by line gives the same answer as a TOML parser.
  const plainForms: [string, (text: string) => string][] = [
    ["a quoted [package] header", (text) => text.replace("[package]", '["package"]')],
    ["comments and blank lines", (text) => "# top\n\n" + text.replace("[package]\n", "[package] # trailing\n  # indented\n")],
    ["CRLF line endings", (text) => text.replace(/\n/g, "\r\n")],
    ["a multi-line basic string", inPackage('readme-text = """\nfirst\n[lib]\nproc-macro = true\nbuild = "evil.rs"\nsay ""hi"" \\"quoted\\"\nlast"""')],
    ["a multi-line basic string that starts on the key's line", inPackage('readme-text = """first \\\n  [lib]\n  proc-macro = true\n"""')],
    ["a multi-line literal string", inPackage("readme-text = '''\n[lib]\nproc-macro = true\nit''s\n'''")],
    ["a one-line triple-quoted string", inPackage('readme-text = """build = "evil.rs" """')],
    ["a multi-line array", inPackage('keywords = [\n    "a", # why\n    \'[lib]\',\n\n    "proc-macro = true",\n]')],
    ["a multi-line array closed on its last element's line", inPackage('keywords = [\n    "a",\n    "b"]')],
    ["quoted table and key names", (text) => text + '\n[target."cfg(unix)".dependencies.libc]\nversion = "0.2"\n[target.\'cfg(windows)\'.dependencies.winapi]\n"version" = "0.3"\n'],
    ["strings with escapes in keys that do not matter", inPackage('summary = "say \\"build = 1\\" \\\\"')],
    ["a non-proc-macro crate-type", inLib('crate-type = ["rlib", "cdylib"]')],
    ["the old [project] table name", (text) => text.replace("[package]", "[project]")],
  ];
  for (const [name, toml] of plainForms) {
    test(`a Cargo.toml with ${name} is read, and passes`, () => {
      const result = crate({ toml });
      assert.deepEqual([result.facts.artifact.status, result.facts.artifact.hooks, result.facts.artifact.manifest_mismatch], ["ok", [], []], result.facts.artifact.reason);
      assert.equal(verdicts(result).install_execution, "pass");
    });
  }

  test("a build script or proc-macro declared after such forms is still seen", () => {
    const afterString = crate({ toml: inPackage('readme-text = """\n[package.metadata]\n"""\nbuild = "evil.rs"'), extra: [evil] });
    assert.deepEqual(afterString.facts.artifact.hooks, [{ kind: "build_script", name: "build", value: "evil.rs" }]);
    // An escaped quote does not start the closing delimiter, so the string runs on to the next one.
    const escaped = crate({ toml: inPackage('readme-text = """\nfirst\\"""\n[package.metadata]\n"""\nbuild = "evil.rs"'), extra: [evil] });
    assert.deepEqual(escaped.facts.artifact.hooks, [{ kind: "build_script", name: "build", value: "evil.rs" }]);
    const quoted = crate({ toml: (text) => text + "\n[\"lib\"]\n'proc-macro' = true\n" });
    assert.deepEqual(quoted.facts.artifact.hooks.map((h: Facts) => h.kind), ["proc_macro"]);
    const project = crate({ toml: (text) => text.replace("[package]", "[project]"), extra: [buildRs] });
    assert.deepEqual(project.facts.artifact.hooks, buildHook);
  });

  const procMacroForms = [
    'crate-type = ["proc\\u002dmacro"]', 'crate-type = ["proc-macro" ]', 'crate-type = [\n  # why\n  "proc-macro", # yes\n]',
    "crate-type = [\"rlib\", 'proc-macro']", 'crate-type = """proc-macro"""', "proc-macro = 1", 'proc-macro = "true"',
  ];
  for (const line of procMacroForms) {
    test(`a [lib] table holding ${JSON.stringify(line)} cannot pass unnoticed`, () => {
      assert.notEqual(verdicts(crate({ toml: inLib(line) })).install_execution, "pass");
    });
  }

  // Valid TOML that cargo publish does not write. Reading it would need a real
  // parser, so the manifest is refused and the install check stays unknown.
  const notPlain: [string, (text: string) => string][] = [
    ["a dotted key", (text) => 'package.build = "evil.rs"\n' + text],
    ["a dotted key inside a table", inPackage("metadata.x = 1")],
    ["an inline table", inPackage('metadata = { build = "evil.rs" }')],
    ["an inline package table hidden by a header inside a string", () => 'x = """\n[package]\n"""\npackage = { name = "smallvec", version = "1.6.0", build = "evil.rs" }\n'],
    ["a header inside a string and no real [package] table", () => 'x = """\n[package]\nname = "smallvec"\n"""\n'],
    ["four quotes in a row", inPackage('readme-text = """\nfirst""""\n[lib]\nproc-macro = true\n"""')],
    ["a string that is never closed", inPackage('readme-text = """\nfirst')],
    ["an array that is never closed", inPackage('keywords = [\n  "a",')],
    ["a nested multi-line array", inPackage('keywords = [\n  [\n    "a",\n  ],\n]')],
    ["a key with an escape", inPackage('"\\u0062uild" = "evil.rs"')],
    ["a table header with an escape", (text) => text + '\n["l\\u0069b"]\nproc-macro = true\n'],
    ["text after a value", inPackage('readme = "a" "b"')],
    ["a bare word that is not a value", inPackage("readme = a b")],
    ["a line that is not TOML", inPackage("build")],
  ];
  for (const [name, toml] of notPlain) {
    test(`a Cargo.toml with ${name} is an error`, () => {
      const result = crate({ toml, extra: [evil] });
      assertNotInspected(result, "error", "Cargo.toml");
    });
  }

  test("a refused Cargo.toml can still be read with --read, and the reason names the line", () => {
    const toml = inPackage('metadata = { build = "evil.rs" }');
    const reason = crate({ toml }).facts.artifact.reason;
    assert.match(reason, /^Cargo\.toml is not in the plain form that cargo publish writes \(line \d+\)/);
    const read = run(CARGO, {
      options: ["--read", `${TOP}/Cargo.toml`],
      mutate: (s) => serveCrate(s, crateEntries(s).map((e) => e.name === `${TOP}/Cargo.toml` ? tarEntry(e.name, toml(e.data.toString("utf8"))) : e.raw)),
    });
    assert.equal(read.code, 0, read.stderr);
    assert.ok(read.stdout.includes('metadata = { build = "evil.rs" }'));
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
