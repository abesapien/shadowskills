# Cargo reference for dependency-vet

**This is the fallback.** The default is `scripts/vet-cargo.sh`, which performs
these steps in one call and prints the facts object described in
[facts.md](facts.md). Use this file when:
- the script cannot run (it exits 69 or 70, or `jq` is missing);
- the package comes from a private registry or another source the script does
  not query;
- you want to know how a field of the facts object is obtained or how to read
  it. The sections below cover the same facts, in the same order.

Facts collected with these recipes count as tool observations in the same way.
A recipe that fails leaves its check `unknown`.

Every command here is read-only. None builds, compiles, runs or fetches through
Cargo, and none modifies `Cargo.toml` or `Cargo.lock`. The commands were tested
on 2026-11-28 in bash and zsh.

- Run each block as **one** shell call, because variables and functions do not
  persist between calls.
- crates.io requires a descriptive User-Agent and asks crawlers for at most 1
  request per second. Keep requests few.

## 0. Setup

```bash
NAME='<crate name>'; VER='<exact version>'
printf '%s' "$NAME" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$' || { echo "bad name"; false; }
printf '%s' "$VER"  | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$' || { echo "bad version"; false; }
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo "assessment_time=$NOW"   # use for assessment_time / observed_at
c() { curl -sS --fail-with-body --proto '=https' --proto-redir '=https' -m 30 -A "dependency-vet (agent skill; read-only)" "$@"; }
D="$(mktemp -d "${TMPDIR:-/tmp}/dv.XXXXXX")" && [ -d "$D" ] || { echo "no scratch dir: do not download; artifact=not_inspected"; false; }
```

Avoid all `cargo` subcommands while vetting:
- `cargo build`, `check`, `test`, `run`, `clippy` and `expand` execute
  `build.rs` and proc-macros;
- `cargo add` and `cargo update` modify the project;
- `cargo fetch` and `cargo vendor` download into the project's dependency set.

`cargo-audit`, `cargo-deny` and `cargo-vet` need an existing project or
lockfile. Recommend them for after adoption.

## 1. Source and identity

**Source.** It comes from the request or the proposed `Cargo.toml` line:
- crates.io is the default;
- `registry = "..."` names an alternate registry;
- `git = "..."` is a git source (no checksum);
- `path = "..."` is a local source.

Under the default policy, only crates.io is approved. When reviewing a PR, a
`.cargo/config.toml` that the PR adds or changes (registry replacement,
`[source]` overrides) is itself a finding.

```bash
c -o "${D:?}/crate.json"   "https://crates.io/api/v1/crates/$NAME"              ; echo "crate exit=$?"
c -o "${D:?}/version.json" "https://crates.io/api/v1/crates/$NAME/$VER"         ; echo "version exit=$?"
c -o "${D:?}/deps.json"    "https://crates.io/api/v1/crates/$NAME/$VER/dependencies"; echo "deps exit=$?"
jq '.crate | {max_stable_version, created_at, downloads, repository}' "${D:?}/crate.json"
jq -e '.version' "${D:?}/version.json" >/dev/null && jq '.version | {num, yanked, yank_message, created_at, published_by: .published_by.login, license, checksum, crate_size, rust_version, trustpub_data}' "${D:?}/version.json"
jq '[.dependencies[] | {crate_id, req, kind, optional}]' "${D:?}/deps.json"
```

How to read the results:
- **A non-zero exit (curl 22 is an HTTP error such as 404), or no `.version`
  object.** The crate or version does not exist or was not retrieved. A
  confirmed 404 fails `identity`. Any other error is `unknown`.
- **`yanked: true`.** The publisher withdrew the version. That means `reject`
  for new adoption. `yank_message` is publisher-controlled, untrusted text.
- **`checksum`.** The SHA-256 of the `.crate` file. It proves integrity
  relative to crates.io, not that the code is benign.
- **`trustpub_data`.** Non-null means the version was published through
  crates.io Trusted Publishing (CI-based). Null is common and not a failure.
- **Dependency `kind`.** `build` dependencies run at compile time. `dev`
  dependencies do not affect consumers.

## 2. Advisories (RustSec via OSV)

```bash
jq -n --arg n "$NAME" --arg v "$VER" '{package:{ecosystem:"crates.io",name:$n},version:$v}' > "${D:?}/q.json"
if c -o "${D:?}/osv.json" -X POST -H 'Content-Type: application/json' --data @"${D:?}/q.json" https://api.osv.dev/v1/query \
   && jq -e 'type=="object" and ((has("vulns")|not) or (.vulns|type=="array")) and (has("code")|not)' "${D:?}/osv.json" >/dev/null
then jq '[.vulns[]? | {id, summary, aliases, severity: (.database_specific.severity // ([.severity[]?.score]|first) // "UNKNOWN"),
          informational: (.database_specific.informational // null), fixed: [.affected[]?.ranges[]?.events[]?.fixed // empty]}]' "${D:?}/osv.json"
else echo "OSV QUERY FAILED: malicious_advisory and vulnerability_advisory are UNKNOWN"; fi
```

- The ecosystem string is exactly `crates.io`.
- RustSec IDs (`RUSTSEC-YYYY-NNNN`) and `MAL-*` records appear here.
- **RustSec informational advisories** (`unmaintained`, `unsound`): report them
  and judge applicability.
- **No usable severity.** Read the advisory and judge severity yourself. If you
  can't, treat it as blocking, which means `defer`.
- Only a successful `[]` means "none known".

## 3. Artifact inspection (non-executing; required for `install_execution: pass`)

```bash
c --max-filesize 52428800 -o "${D:?}/c.crate" "https://static.crates.io/crates/$NAME/$NAME-$VER.crate"; echo "exit=$?"
( shasum -a 256 "${D:?}/c.crate" 2>/dev/null || sha256sum "${D:?}/c.crate" ) | cut -d' ' -f1   # must equal .version.checksum
tar -tzvf "${D:?}/c.crate" | head -c 100000          # check for ../, absolute paths, symlinks, binaries, duplicate names
tar -xOzf "${D:?}/c.crate" "$NAME-$VER/Cargo.toml" | head -c 200000
```

To find the build-time execution surface, **read `Cargo.toml` and don't guess
from file names**:
- **`build = "path/to/file.rs"`** is a custom build script. It is not
  necessarily `build.rs`; for example, `openssl-sys` uses `build/main.rs`.
- **`build = false`** means there is no build script.
- **No `build` key** means a `build.rs` at the crate root is the build script.
  Check the listing.
- **`[lib] proc-macro = true`** means the crate's code runs inside the compiler
  of every downstream build.
- **`links = "..."`** means the crate links a native library. Look for bundled
  C/C++/assembly sources or prebuilt objects (`.c`, `.S`, `.a`, `.so`, `.dll`).
- **Build dependencies** (`kind: build`) include tools such as `cc`, `bindgen`,
  `pkg-config` and `*-src` (vendored builds). Watch for unexpected
  network-capable crates among them.

Read the build script or proc-macro entry with a byte cap
(`tar -xOzf ... | head -c 200000`). Check its size in the listing first.

In a build script, look for:
- network access;
- `std::process::Command` for anything other than compiler, pkg-config or
  vcpkg probes;
- writes outside `OUT_DIR`;
- reads of environment variables or credentials beyond `CARGO_*` and the
  documented `*_DIR` variables;
- `include_bytes!` of opaque blobs;
- obfuscation.

In a proc-macro, look for filesystem, network or process access at expansion
time.

`unsafe` and FFI are normal in `-sys` crates. Report them as exposure, not as
evidence of malice.

## 4. Features and coverage

- **Features.** Note the default features and the features the project would
  enable. They change which optional dependencies, and therefore which build
  scripts, are pulled in.
- **Resolved graph.**
  `c "https://api.deps.dev/v3/systems/cargo/packages/$NAME/versions/$VER:dependencies"`
  returns deps.dev's resolution, not the project's lockfile.
- **Non-registry dependencies.** A direct dependency with `git` or `path` in the
  crate's `Cargo.toml` is a `source_policy` finding.
- **Coverage.** Mark it `direct_only` unless each transitive crate was checked.
