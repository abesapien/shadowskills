# Assemble the facts object for one crates.io crate version.
# Arguments: $name $ver $now $minage, slurped $meta $crate $version $deps
# $owners $osv $depsdev $similar $kev $epss, raw $names $verbose $toml.
include "dv";
include "toml";

$meta[0] as $meta
| $crate[0] as $cr
| ($version[0] | obj | .version | obj) as $v
| $meta.registry as $rm
| $meta.version as $vm
| $meta.tarball as $tm
| "https://crates.io/api/v1/crates/\($name)" as $crate_url
| "\($name)-\($ver)" as $top

| ($toml | toml_strict) as $mf

  # Entries for one key of [package] (or its old name, [project]) or of [lib].
| def pkg($k): [$mf.entries[]? | select((.t == "package" or .t == "project") and .k == $k)];
  def lib($k): [$mf.entries[]? | select(.t == "lib" and .k == $k)];
  # The text of a value that is a plain one-line string with no escapes, else null.
  def plain_string:
    if . != null and .kind == "atom" and (.text | test("\\A(?:\"[^\"\\\\]*\"|'[^']*')\\z")) then .text[1:-1] else null end;
  def raw: if .kind == "array" then (.items | join(", ")) else .text end;

  def registry_section:
    { status: "ok", reason: null, locator: $crate_url, exists: null, version_exists: null, published_at: null,
      age_days: null, latest: null, created_at: null, version_count: null, publisher: null,
      publisher_changed: null, maintainers: [], deprecated: null, yanked: null, yank_message: null,
      security_placeholder: null, repository: null, license: null, similar_names: null,
      published_cross_check: published_cross_check(null; null; {}) } as $blank
    | if $rm.class == "notfound" then $blank + {exists: false, version_exists: false}
      elif $rm.class != "ok" then $blank + {status: section_status($rm), reason: ($rm.why // "registry request failed")}
      elif ($cr | obj | .crate | type) != "object" then $blank + {status: "error", reason: "unexpected registry response shape"}
      elif $vm.class != "ok" and $vm.class != "notfound" then
        $blank + {status: section_status($vm), reason: ("version lookup failed: " + ($vm.why // "unknown"))}
      elif $vm.class == "ok" and ($v.num | type) != "string" then
        $blank + {status: "error", reason: "unexpected version response shape"}
      else
        ($vm.class == "ok") as $has
        | ($v.created_at | str) as $pub
        | ([$cr.versions[]? | obj | select((.created_at | type) == "string" and $pub != null and .created_at < $pub)]
           | sort_by(.created_at) | last) as $prev
        | $blank + {
            exists: true,
            version_exists: $has,
            published_at: $pub,
            age_days: (if $pub == null then null else ($pub | age_days($now)) end),
            published_cross_check: published_cross_check($pub; $depsdev[0]; $meta.depsdev),
            latest: ($cr.crate.max_stable_version | str),
            created_at: ($cr.crate.created_at | str),
            version_count: ($cr.crate.num_versions | if type == "number" then . else ([$cr.versions[]?] | length) end),
            publisher: ($v.published_by | obj | .login | str),
            publisher_changed: (
              if ($has | not) or $prev == null then null
              else ($prev.published_by | obj | .login | str) as $a | ($v.published_by | obj | .login | str) as $b
                   | if $a == null or $b == null then null else $a != $b end
              end),
            maintainers: (if $meta.owners.class == "ok"
                          then ([$owners[0] | obj | .users[]? | obj | .login | strings] | .[0:20]) else [] end),
            yanked: (if $has then ($v.yanked == true) else null end),
            yank_message: ($v.yank_message | trunc(500)),
            repository: ($v.repository // $cr.crate.repository | str),
            license: ($v.license | str),
            similar_names: (if $meta.similar.class == "ok"
                            then ([$similar[0] | obj | .packages[]? | .packageKey.name? | strings] | .[0:20])
                            else null end) }
      end;

  def artifact_section:
    if $rm.class != "ok" or $vm.class != "ok" then
      empty_artifact("unknown"; (if $vm.class == "notfound" then "no crate file for this version" else "registry metadata unavailable" end); null)
    elif $tm.class != "ok" then
      empty_artifact((if $tm.class == "error" then "error" else "unknown" end); ($tm.why // "crate file not inspected"); $tm.url)
    elif $mf.error != null then
      empty_artifact("error"; $mf.error; $tm.url)
    else
      listing($names; $verbose) as $l
      | $l.names as $n
      # A build script: the path that `build` names in [package], or build.rs
      # at the crate root when the key is absent or true. Only the boolean
      # false switches it off; the string "false" is a path.
      | (any($n[]; norm_path == ("\($top)/build.rs" | norm_path))) as $root_build
      | pkg("build") as $builds
      | (if ($builds | length) == 0 then (if $root_build then ["build.rs"] else [] end)
         else [ $builds[]
                | if .kind == "atom" and .text == "false" then empty
                  elif .kind == "atom" and .text == "true" then (if $root_build then "build.rs" else empty end)
                  else (plain_string // ("not a plain string: " + raw)) end ]
         end) as $scripts
      # A proc-macro crate: any proc-macro value in [lib] other than the boolean
      # false, or a crate-type that is not a list of the ordinary library kinds.
      | ([("lib", "rlib", "dylib", "cdylib", "staticlib", "bin") | "\"\(.)\"", "'\(.)'"]) as $ordinary
      | (any((lib("proc-macro"), lib("proc_macro"))[]; .kind != "atom" or .text != "false")
         or any((lib("crate-type"), lib("crate_type"))[];
                .kind != "array" or any(.items[]; . as $i | ($ordinary | index($i)) == null))) as $proc
      | ((lib("path")[0] | plain_string) // "src/lib.rs") as $libpath
      | (($v.lib_links | str) // (pkg("links")[0] | if . == null then null else (plain_string // raw) end)) as $links
      | ([ $scripts[] | {kind: "build_script", name: "build", value: (. | trunc(300))} ]
         + (if $proc then [{kind: "proc_macro", name: "proc-macro", value: $libpath}] else [] end)
         + (if $links != null then [{kind: "links", name: "links", value: ($links | trunc(100))}] else [] end)) as $hooks
      # Members to read, found by normal form so that BUILD.RS or ./build.rs is listed too.
      | def members($path): ("\($top)/\($path)" | norm_path) as $want | [$n[] | select(norm_path == $want)];
      ($v.checksum | str) as $want
      | { status: "ok", reason: null, locator: $tm.url, coverage: "inspected",
          integrity: (
            if $want != null and $tm.sha256 != null
            then {algorithm: "sha256", expected: $want, actual: $tm.sha256, match: ($want == $tm.sha256)}
            else {algorithm: null, expected: $want, actual: null, match: null} end),
          size_bytes: $tm.size,
          file_count: ($n | length),
          hooks: $hooks,
          manifest_mismatch: [
            (if (pkg("name")[0] | plain_string) != $name then "name" else empty end),
            (if (pkg("version")[0] | plain_string) != $ver then "version" else empty end) ],
          listing_flags: listing_flags($n; $top; $tm.symlinks; $tm.hardlinks; $tm.truncated),
          native_files: (native_files($n; $l.sizes; "\\.(c|cc|cpp|cxx|h|hpp|S|s|asm|a|o|obj|lib|so(\\.[0-9.]+)?|dll|dylib|wasm|exe|bin)$") | .[0:20]),
          native_file_count: (native_files($n; $l.sizes; "\\.(c|cc|cpp|cxx|h|hpp|S|s|asm|a|o|obj|lib|so(\\.[0-9.]+)?|dll|dylib|wasm|exe|bin)$") | length),
          review_members: (
            ([ $scripts[] | members(.)[] | {member: ., bytes: ($l.sizes[.] // null), why: "build script: runs at compile time"} ]
             + (if $proc then [ members($libpath)[]
                                | {member: ., bytes: ($l.sizes[.] // null), why: "proc-macro entry: runs inside the compiler"} ]
                else [] end))
            | unique_by(.member)) }
    end;

  def dependencies_section:
    "\($crate_url)/\($ver)/dependencies" as $loc
    | if $meta.deps.class != "ok" or (($deps[0] | obj | .dependencies | type) != "array") then
        {status: (if $meta.deps.class == "error" then "error" else "unknown" end),
         reason: ($meta.deps.why // "dependency list unavailable"), locator: $loc, direct: []}
      else
        { status: "ok", reason: null, locator: $loc,
          direct: [ $deps[0].dependencies[] | obj
                    | { name: (.crate_id | tostring),
                        spec: (.req | tostring | .[0:200]),
                        kind: (if .kind == "build" then "build" elif .kind == "dev" then "dev"
                               elif .optional == true then "optional" else "runtime" end),
                        non_registry: ((.registry // null) != null) } ] }
      end;

  def provenance_section:
    "\($crate_url)/\($ver)" as $loc
    | if $vm.class == "ok" then
        ($v.trustpub_data) as $t
        | { status: "ok", reason: null, locator: $loc, attested: ($t != null), verified: null,
            source_repository: ($t | obj | (.repository // .repository_url // null) | str) }
      else
        { status: (if $vm.class == "error" then "error" else "unknown" end),
          reason: (if $vm.class == "notfound" then "no such version" else ($vm.why // "version lookup failed") end),
          locator: $loc, attested: null, verified: null, source_repository: null }
      end;

  registry_section as $reg
  | artifact_section as $art
  | { facts_version: "0.1",
      tool: "vet-cargo.sh",
      candidate: {ecosystem: "cargo", name: $name, version: $ver, source: "crates.io"},
      observed_at: $now,
      policy: {min_age_days: $minage},
      registry: $reg,
      advisories: advisories_section($osv[0]; $meta.osv;
                    "POST https://api.osv.dev/v1/query (crates.io, \($name), \($ver))"; $name;
                    $depsdev[0]; $meta.depsdev; $kev[0]; $meta.kev; $epss[0]; $meta.epss),
      artifact: $art,
      dependencies: dependencies_section,
      provenance: provenance_section }
  | finish({registry: "crates.io API", artifact: "crates.io crate file", provenance: "crates.io Trusted Publishing record"})
