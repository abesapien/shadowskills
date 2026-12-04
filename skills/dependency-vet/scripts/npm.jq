# Assemble the facts object for one npm package version.
# Arguments: $name $ver $now $minage $meta, slurped $packument $manifest $osv
# $depsdev $similar $kev $epss, raw $names $verbose.
include "dv";

$meta[0] as $meta
| $packument[0] as $p
| $manifest[0] as $mf
| $meta.registry as $rm
| $meta.tarball as $tm
| ($p | obj | .versions | obj) as $versions
| ($versions[$ver] // null) as $pv
| ($p | obj | .time | obj) as $time
| "https://registry.npmjs.org/\($name | sub("/"; "%2F"))" as $reg_url

| def lifecycle: ["preinstall", "install", "postinstall"];
  def normbin($n):
    (if type == "string" then {($n | sub("^@[^/]+/"; "")): .} elif type == "object" then . else {} end)
    | with_entries(.value |= (tostring | ltrimstr("./")));
  def non_registry:
    test("^(git(\\+[a-z]+)?:|github:|gitlab:|bitbucket:|gist:|https?:|file:|link:|workspace:|[./~])")
    or test("^[^@:/ ]+/[^: ]+$");

  def registry_section:
    { status: "ok", reason: null, locator: $reg_url, exists: null, version_exists: null, published_at: null,
      age_days: null, latest: null, created_at: null, version_count: null, publisher: null,
      publisher_changed: null, maintainers: [], deprecated: null, yanked: null, yank_message: null,
      security_placeholder: null, repository: null, license: null, similar_names: null,
      published_cross_check: published_cross_check(null; null; {}) } as $blank
    | if $rm.class == "notfound" then $blank + {exists: false, version_exists: false}
      elif $rm.class != "ok" then $blank + {status: section_status($rm), reason: ($rm.why // "registry request failed")}
      elif ($p | type) != "object" or (($p.name | type) != "string") then
        $blank + {status: "error", reason: "unexpected registry response shape"}
      else
        ($time[$ver] | str) as $pub
        | ([$versions | keys[] | select($time[.] != null and $pub != null and $time[.] < $pub)]
           | sort_by($time[.]) | last) as $prev
        | $blank + {
            exists: true,
            version_exists: ($pv != null),
            published_at: $pub,
            age_days: (if $pub == null then null else ($pub | age_days($now)) end),
            published_cross_check: published_cross_check($pub; $depsdev[0]; $meta.depsdev),
            latest: ($p."dist-tags" | obj | .latest | str),
            created_at: ($time.created | str),
            version_count: ($versions | length),
            publisher: ($pv | obj | ._npmUser | obj | .name | str),
            publisher_changed: (
              if $pv == null or $prev == null then null
              else ($versions[$prev] | obj | ._npmUser | obj | .name | str) as $a
                   | ($pv | obj | ._npmUser | obj | .name | str) as $b
                   | if $a == null or $b == null then null else $a != $b end
              end),
            maintainers: ([$p.maintainers[]? | obj | .name | strings] | .[0:20]),
            deprecated: ($pv | obj | .deprecated | trunc(500)),
            security_placeholder: (
              $ver == "0.0.1-security"
              or (($p."dist-tags" | obj | .latest) == "0.0.1-security")
              or (($p.description // "") | tostring | test("security holding package"; "i"))),
            repository: ($pv | obj | .repository | if type == "object" then (.url | str) else str end),
            license: ($pv | obj | .license | if type == "object" then (.type | str) else str end),
            similar_names: (if $meta.similar.class == "ok"
                            then ([$similar[0] | obj | .packages[]? | .packageKey.name? | strings] | .[0:20])
                            else null end) }
      end;

  def artifact_section:
    if $rm.class != "ok" or $pv == null then
      empty_artifact("unknown"; (if $rm.class == "ok" then "no tarball for this version" else "registry metadata unavailable" end); null)
    elif $tm.class != "ok" then
      empty_artifact((if $tm.class == "error" then "error" else "unknown" end); ($tm.why // "tarball not inspected"); $tm.url)
    else
      listing($names; $verbose) as $l
      | $l.names as $n
      | ($n[0] | split("/")[0]) as $top
      | ($mf | obj) as $m
      | ($m.scripts | obj) as $ms
      # Matched on the normal form, so BINDING.GYP and ./binding.gyp count too.
      | ([$n[] | select(norm_path | test("^[^/]+/binding\\.gyp$"))]) as $gyp
      # Packages shipped inside this one. npm runs their install scripts as well.
      | ([$n[] | select(norm_path | test("^[^/]+/node_modules/"))]) as $bundled
      | ([lifecycle[] as $k | select(($ms[$k] | type) == "string")
          | {kind: "npm_script", name: $k, value: ($ms[$k] | trunc(500))}]
         + [$gyp[] | {kind: "binding_gyp", name: ., value: null}]) as $hooks
      | ($pv.dist | obj) as $dist
      | ([($dist.integrity // "") | tostring | splits(" +") | select(startswith("sha512-"))] | first) as $want512
      | { status: "ok", reason: null, locator: $tm.url, coverage: "inspected",
          integrity: (
            if $want512 != null and $tm.sha512 != null then
              {algorithm: "sha512", expected: $want512, actual: ("sha512-" + $tm.sha512), match: ($want512 == ("sha512-" + $tm.sha512))}
            elif ($dist.shasum | type) == "string" and $tm.sha1 != null then
              {algorithm: "sha1", expected: $dist.shasum, actual: $tm.sha1, match: ($dist.shasum == $tm.sha1)}
            else
              {algorithm: null, expected: ($want512 // ($dist.shasum | str)), actual: null, match: null}
            end),
          size_bytes: $tm.size,
          file_count: ($n | length),
          hooks: $hooks,
          manifest_mismatch: [
            (if $m.name != $pv.name then "name" else empty end),
            (if $m.version != $pv.version then "version" else empty end),
            (if any(lifecycle[]; . as $k
                    | ($ms[$k] // null) != (($pv.scripts | obj)[$k] // null)
                      # npm adds this default to registry metadata when binding.gyp exists.
                      and (($k == "install" and $ms[$k] == null and ($pv.scripts | obj)[$k] == "node-gyp rebuild"
                            and ($gyp | length) > 0) | not))
             then "scripts" else empty end),
            (if ($m.bin | normbin($m.name // "")) != ($pv.bin | normbin($pv.name // "")) then "bin" else empty end),
            (if ($m.dependencies | obj) != ($pv.dependencies | obj) then "dependencies" else empty end),
            (if ($m.optionalDependencies | obj) != ($pv.optionalDependencies | obj) then "optionalDependencies" else empty end) ],
          listing_flags: (listing_flags($n; $top; $tm.symlinks; $tm.hardlinks; $tm.truncated)
                          + (if ($bundled | length) > 0 then ["bundled_dependencies"] else [] end)),
          native_files: (native_files($n; $l.sizes; "\\.(node|so(\\.[0-9.]+)?|dll|dylib|exe|a|o|obj|lib|wasm|gyp|gypi|c|cc|cpp|cxx)$") | .[0:20]),
          native_file_count: (native_files($n; $l.sizes; "\\.(node|so(\\.[0-9.]+)?|dll|dylib|exe|a|o|obj|lib|wasm|gyp|gypi|c|cc|cpp|cxx)$") | length),
          review_members: (
            ([ $hooks[] | select(.kind == "npm_script") as $h
               | $h.value | [scan("[^\\s;&|()\"'`=]+")][] | ltrimstr("./")
               | "\($top)/\(.)" as $cand
               | select(($n | index($cand)) != null)
               | {member: $cand, bytes: ($l.sizes[$cand] // null), why: "referenced by the \($h.name) script"} ]
             + [ $gyp[] | {member: ., bytes: ($l.sizes[.] // null), why: "binding.gyp: npm runs node-gyp rebuild at install"} ]
             + ([ $bundled[] | select(norm_path | test("/node_modules/(@[^/]+/)?[^/]+/package\\.json$"))
                  | {member: ., bytes: ($l.sizes[.] // null), why: "manifest of a bundled dependency: npm runs its install scripts too"} ] | .[0:20]))
            | unique_by(.member)) }
    end;

  def dependencies_section($art):
    if $art.status != "ok" then
      {status: "unknown", reason: "artifact not inspected", locator: null, direct: []}
    else
      ($mf | obj) as $m
      | { status: "ok", reason: null, locator: "\($art.locator)#package.json",
          direct: [ (["dependencies", "runtime"], ["optionalDependencies", "optional"], ["peerDependencies", "peer"])
                    as [$field, $kind]
                    | ($m[$field] | obj | to_entries[])
                    | (.value | tostring) as $spec
                    | {name: .key, spec: ($spec | .[0:200]), kind: $kind, non_registry: ($spec | non_registry)} ] }
    end;

  def provenance_section:
    "https://registry.npmjs.org/-/npm/v1/attestations/\($name | sub("/"; "%2F"))@\($ver)" as $loc
    | $meta.attest as $am
    | ($depsdev[0] | obj | .slsaProvenances | if type == "array" then .[0] else null end | obj) as $sp
    | if $am.class == "ok" or $am.class == "notfound" then
        { status: "ok", reason: null, locator: $loc, attested: ($am.class == "ok"),
          verified: (if $am.class == "ok" then ($sp.verified | if type == "boolean" then . else null end) else null end),
          source_repository: (if $am.class == "ok" then ($sp.sourceRepository | str) else null end) }
      else
        { status: section_status($am), reason: ($am.why // "attestation lookup failed"), locator: $loc,
          attested: null, verified: null, source_repository: null }
      end;

  registry_section as $reg
  | artifact_section as $art
  | { facts_version: "0.1",
      tool: "vet-npm.sh",
      candidate: {ecosystem: "npm", name: $name, version: $ver, source: "https://registry.npmjs.org"},
      observed_at: $now,
      policy: {min_age_days: $minage},
      registry: $reg,
      advisories: advisories_section($osv[0]; $meta.osv;
                    "POST https://api.osv.dev/v1/query (npm, \($name), \($ver))"; $name;
                    $depsdev[0]; $meta.depsdev; $kev[0]; $meta.kev; $epss[0]; $meta.epss),
      artifact: $art,
      dependencies: dependencies_section($art),
      provenance: provenance_section }
  | finish({registry: "npm registry", artifact: "npm registry tarball", provenance: "npm registry attestations"})
