# Assemble the facts object for one crates.io crate version.
# Arguments: $name $ver $now $minage, slurped $meta $crate $version $deps
# $owners $osv $depsdev $similar $kev $epss, raw $names $verbose $toml.
include "dv";

$meta[0] as $meta
| $crate[0] as $cr
| ($version[0] | obj | .version | obj) as $v
| $meta.registry as $rm
| $meta.version as $vm
| $meta.tarball as $tm
| "https://crates.io/api/v1/crates/\($name)" as $crate_url
| "\($name)-\($ver)" as $top

| def unquote: gsub("^\\s+|\\s+$"; "") | sub("\\s+#.*$"; "") | gsub("^[\"']|[\"']$"; "");

  # TOML lets a key be written bare, "quoted" or 'quoted'. All three are matched
  # here. Keys written with backslash escapes are refused earlier, by vet-cargo.sh.
  # Sections of the published Cargo.toml, keyed by header ("package", "lib", ...).
  def toml_sections: ("\n" + $toml) | split("\n[") | .[1:] | map({head: (split("]")[0] | gsub("\\s"; "")), body: .});
  def toml_value($section; $key):
    [toml_sections[] | select(.head == $section) | .body
     | match("(?m)^\\s*[\"']?" + $key + "[\"']?\\s*=\\s*(.+)$") | .captures[0].string | unquote] | first;

  def registry_section:
    { status: "ok", reason: null, locator: $crate_url, exists: null, version_exists: null, published_at: null,
      age_days: null, latest: null, created_at: null, version_count: null, publisher: null,
      publisher_changed: null, maintainers: [], deprecated: null, yanked: null, yank_message: null,
      security_placeholder: null, repository: null, license: null, similar_names: null } as $blank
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
    else
      listing($names; $verbose) as $l
      | $l.names as $n
      # Conservative detection: a `build =` or `proc-macro = true` anywhere counts,
      # whatever TOML form it is written in. Values come from the normal form.
      | ([$toml | match("(?m)^\\s*(?:[\"']?package[\"']?\\s*\\.\\s*)?[\"']?build[\"']?\\s*=\\s*(.+)$"; "g") | .captures[0].string | unquote]) as $builds
      | ([$builds[] | select(. != "false")]) as $build_paths
      | (($n | index("\($top)/build.rs")) != null) as $root_build
      | (if ($build_paths | length) > 0 then $build_paths
         elif ($builds | length) == 0 and $root_build then ["build.rs"]
         else [] end) as $scripts
      # A proc-macro crate is declared by `proc-macro = true` or by a crate-type list naming it.
      | ($toml | test("proc[-_]macro[\"']?\\s*=\\s*true|crate[-_]type[\"']?\\s*=\\s*\\[[^\\]]*[\"']proc-macro[\"']")) as $proc
      | (toml_value("lib"; "path") // "src/lib.rs") as $libpath
      | (($v.lib_links | str) // toml_value("package"; "links")) as $links
      | ([ $scripts[] | {kind: "build_script", name: "build", value: (. | trunc(300))} ]
         + (if $proc then [{kind: "proc_macro", name: "proc-macro", value: $libpath}] else [] end)
         + (if $links != null then [{kind: "links", name: "links", value: ($links | trunc(100))}] else [] end)) as $hooks
      | ($v.checksum | str) as $want
      | { status: "ok", reason: null, locator: $tm.url, coverage: "inspected",
          integrity: (
            if $want != null and $tm.sha256 != null
            then {algorithm: "sha256", expected: $want, actual: $tm.sha256, match: ($want == $tm.sha256)}
            else {algorithm: null, expected: $want, actual: null, match: null} end),
          size_bytes: $tm.size,
          file_count: ($n | length),
          hooks: $hooks,
          manifest_mismatch: [
            (if toml_value("package"; "name") != $name then "name" else empty end),
            (if toml_value("package"; "version") != $ver then "version" else empty end) ],
          listing_flags: listing_flags($n; $top; $tm.symlinks; $tm.hardlinks; $tm.truncated),
          native_files: (native_files($n; $l.sizes; "\\.(c|cc|cpp|cxx|h|hpp|S|s|asm|a|o|obj|lib|so(\\.[0-9.]+)?|dll|dylib|wasm|exe|bin)$") | .[0:20]),
          native_file_count: (native_files($n; $l.sizes; "\\.(c|cc|cpp|cxx|h|hpp|S|s|asm|a|o|obj|lib|so(\\.[0-9.]+)?|dll|dylib|wasm|exe|bin)$") | length),
          review_members: (
            ([ $scripts[] | ltrimstr("./") | "\($top)/\(.)" as $m
               | {member: $m, bytes: ($l.sizes[$m] // null), why: "build script: runs at compile time"} ]
             + (if $proc then [ "\($top)/\($libpath | ltrimstr("./"))" as $m
                                | {member: $m, bytes: ($l.sizes[$m] // null), why: "proc-macro entry: runs inside the compiler"} ]
                else [] end))
            | map(select(.member as $m | ($n | index($m)) != null)) | unique_by(.member)) }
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
