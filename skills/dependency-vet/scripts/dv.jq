# Shared jq functions for the dependency-vet facts object.
# Everything here is pure data shaping: no decisions, only mechanical verdicts.

def trunc($n): if type == "string" then .[0:$n] else null end;
def str: if type == "string" then . else null end;
def obj: if type == "object" then . else {} end;

# Package and registry text must not be able to pass for the tool's own words.
# A value goes into a note or an evidence summary only if all of it fits a
# narrow pattern; the full value is always in its own data field. \A and \z
# are used because ^ and $ also match around a newline inside the value.
def plain($chars; $max):
  if type == "string" and test("\\A[\($chars)]{1,\($max)}\\z") then . else "(a value with unusual characters)" end;
def plain_or($chars; $max; $missing): if . == null then $missing else plain($chars; $max) end;
# "a, b, and 2 whose name has unusual characters (see <field>)".
def plain_names($field):
  [.[] | select(type == "string" and test("\\A[@A-Za-z0-9._/~-]{1,214}\\z"))] as $ok
  | (length - ($ok | length)) as $odd
  | ($ok | .[0:20] | join(", "))
    + (if $odd == 0 then ""
       else (if ($ok | length) > 0 then ", and " else "" end) + "\($odd) whose name has unusual characters (see \($field))" end);
def plain_id: plain("A-Za-z0-9._:-"; 64);

# ISO-8601 UTC timestamp (with or without fractional seconds) to epoch seconds.
def epoch: sub("\\.[0-9]+"; "") | sub("\\+00:00$"; "Z") | fromdateiso8601;
def age_days($now): . as $p | try ((($now | epoch) - ($p | epoch)) / 86400 | floor) catch null;

# The registry's publish time for a version, compared with the one deps.dev
# holds. $dd is the deps.dev version record and $ddm its fetch record. A
# registry whose JSON is wrong or altered could otherwise make a new release
# look old. `known: false` means deps.dev answered that it has no such version.
def published_cross_check($pub; $dd; $ddm):
  {status: "unknown", reason: null, source: "deps.dev", known: null, published_at: null, difference_days: null} as $blank
  | if $pub == null then $blank + {reason: "the registry gave no publish time"}
    elif $ddm.class == "notfound" then $blank + {status: "ok", known: false}
    elif $ddm.class != "ok" then $blank + {reason: ($ddm.why // "deps.dev request failed")}
    else
      ($dd | if type == "object" then .publishedAt else null end
       | if type == "string" and test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|\\+00:00)\\z") then . else null end) as $other
      | (if $other == null then null
         else (try ((($pub | epoch) - ($other | epoch)) | fabs / 86400 | floor) catch null) end) as $diff
      | if $diff == null then $blank + {reason: "deps.dev gave no usable publish time"}
        else $blank + {status: "ok", known: true, published_at: $other, difference_days: $diff} end
    end;

def section_status($m):
  if $m.class == "ok" or $m.class == "notfound" then "ok"
  elif $m.class == "error" then "error"
  else "unknown" end;

# ---------------------------------------------------------------- advisories

def advisory($name):
  { id: (.id | tostring),
    aliases: [.aliases[]? | strings],
    summary: (.summary | trunc(300)),
    severity: ((.database_specific.severity? // ([.severity[]?.score] | first) // "UNKNOWN") | tostring),
    informational: (.database_specific.informational? | str),
    fixed: ([.affected[]? | select(.package.name == $name) | .ranges[]?.events[]?.fixed | strings] | unique),
    published: (.published | str),
    modified: (.modified | str) };

# A record is malware when the database says so, not when its prose merely
# contains the word "malicious" (many ordinary advisories do).
def is_malware:
  (.id | tostring | startswith("MAL-"))
  or any(.aliases[]? | strings; startswith("MAL-"))
  or any(.database_specific.cwe_ids[]?; . == "CWE-506")
  or ((.summary // "") | tostring
      | test("^malware in |malicious code|malicious package|embedded malicious"; "i"));

def cross_check($vulns; $dd; $ddm):
  if $ddm.class == "ok" and (($dd | obj | .advisoryKeys | type) == "array") then
    [$dd.advisoryKeys[]?.id | strings] as $other
    | [$vulns[] | {id: (.id | tostring), all: ([.id | tostring] + [.aliases[]? | strings])}] as $ours
    | { status: "ok", reason: null, source: "deps.dev",
        only_osv: [$ours[] | select(all(.all[]; . as $x | ($other | index($x)) == null)) | .id],
        only_other: [$other[] | select(. as $x | all($ours[]; (.all | index($x)) == null))] }
  else
    { status: "unknown", reason: ($ddm.why // "deps.dev returned no advisory list"), source: "deps.dev",
      only_osv: [], only_other: [] }
  end;

def exploitation($vulns; $kev; $kevm; $epss; $epssm):
  ([$vulns[] | (.id, .aliases[]?) | strings | select(test("\\ACVE-[0-9]{4}-[0-9]{4,}\\z"))] | unique | .[0:50]) as $cves
  | if ($cves | length) == 0 then {kev: "skipped", epss: "skipped", reason: null, cves: []}
    else
      ($kevm.class == "ok" and ($kev | type) == "array") as $k
      | ($epssm.class == "ok" and (($epss | obj | .data | type) == "array")) as $e
      | { kev: (if $k then "ok" else "unknown" end),
          epss: (if $e then "ok" else "unknown" end),
          reason: ([ (if $k then empty else "KEV: " + ($kevm.why // "unavailable") end),
                     (if $e then empty else "EPSS: " + ($epssm.why // "unavailable") end) ]
                   | if length == 0 then null else join("; ") end),
          cves: [ $cves[] as $c
                  | { cve: $c,
                      known_exploited: (if $k then (($kev | index($c)) != null) else null end),
                      epss: (if $e then ([$epss.data[] | select(.cve == $c) | .epss | tonumber?] | first) else null end),
                      epss_percentile: (if $e then ([$epss.data[] | select(.cve == $c) | .percentile | tonumber?] | first) else null end) } ] }
    end;

def advisories_section($vulns; $m; $locator; $name; $dd; $ddm; $kev; $kevm; $epss; $epssm):
  if $m.class != "ok" or ($vulns | type) != "array" then
    { status: (if $m.class == "error" then "error" else "unknown" end),
      reason: ($m.why // "advisory query failed"), locator: $locator,
      malware: [], vulnerabilities: [],
      cross_check: {status: "skipped", reason: "primary advisory query failed", source: "deps.dev", only_osv: [], only_other: []},
      exploitation: {kev: "skipped", epss: "skipped", reason: "primary advisory query failed", cves: []} }
  else
    { status: "ok", reason: null, locator: $locator,
      malware: [$vulns[] | select(is_malware) | advisory($name)],
      vulnerabilities: [$vulns[] | select(is_malware | not) | advisory($name)],
      cross_check: cross_check($vulns; $dd; $ddm),
      exploitation: exploitation($vulns; $kev; $kevm; $epss; $epssm) }
  end;

# ------------------------------------------------------------------- listing

def lines: split("\n") | map(select(length > 0));

# Size column of one `tar -tv` line (GNU tar and bsdtar lay it out differently).
def lsize: [splits(" +")] | (if ((.[1] // "") | test("/")) then .[2] else .[4] end) | tonumber? // null;

# {names, sizes} where sizes maps member -> bytes, when the two listings line up.
def listing($names; $verbose):
  ($names | lines) as $n | ($verbose | lines) as $v
  | { names: $n,
      sizes: (if ($n | length) == ($v | length)
              then (reduce range(0; $n | length) as $i ({}; .[$n[$i]] = ($v[$i] | lsize)))
              else {} end) };

# A member path as a case-insensitive file system would resolve it: lower
# case, with "." and empty components dropped. Two members with the same
# normal form overwrite each other on such a system, and a hook file is a hook
# under any spelling that resolves to its name.
def norm_path: ascii_downcase | [split("/")[] | select(. != "" and . != ".")] | join("/");

def listing_flags($n; $top; $symlinks; $hardlinks; $truncated):
  ($n | map(norm_path)) as $norm
  | [ (if $symlinks > 0 then "symlink" else empty end),
      (if $hardlinks > 0 then "hardlink" else empty end),
      (if any($n[]; test("(^|/)\\.\\.(/|$)")) then "parent_path" else empty end),
      (if any($n[]; startswith("/")) then "absolute_path" else empty end),
      (if ($norm | length) != ($norm | unique | length) then "duplicate_member" else empty end),
      (if any($n[]; (split("/")[0]) != $top) then "unexpected_top_level" else empty end),
      # A "." or empty component, a backslash (which is also how tar prints a
      # byte outside ASCII) or any other character outside printable ASCII:
      # readers and file systems disagree about what such a name refers to.
      (if any($n[]; test("(^|/)\\.(/|$)|//|\\\\|[^ -~]")) then "unusual_path" else empty end),
      (if $truncated then "listing_truncated" else empty end) ];

# Members that look like native code or binaries: a known extension, or a file
# of 1 MiB or more that is not an obviously textual type (prebuilt executables
# often have no extension at all).
def native_files($n; $sizes; $re):
  [ $n[] | select(test($re; "i")
                  or ((($sizes[.] // 0) >= 1048576)
                      and (test("\\.(js|mjs|cjs|jsx|ts|mts|cts|tsx|json|map|md|markdown|txt|css|scss|html|htm|svg|yml|yaml|toml|rs|flow|lock)$"; "i") | not))) ];

def empty_artifact($status; $reason; $locator):
  { status: $status, reason: $reason, locator: $locator, coverage: "not_inspected",
    integrity: {algorithm: null, expected: null, actual: null, match: null},
    size_bytes: null, file_count: null, hooks: [], manifest_mismatch: [], listing_flags: [],
    native_files: [], native_file_count: null, review_members: [] };

# -------------------------------------------------------- checks and evidence

def cite($ids; $have): [$ids[] | select(. as $i | ($have | index($i)) != null)];

def evidence($f; $src):
  $f.candidate as $c | "\($c.name)@\($c.version)" as $nv
  | [ (if $f.registry.status == "ok" then
         { id: "e1", source: $src.registry, locator: $f.registry.locator, method: "\($f.tool): registry metadata",
           summary: (
             if $f.registry.exists == false then "HTTP 404: no package named \($c.name) in this registry."
             elif $f.registry.version_exists == false then
               "Package \($c.name) exists (latest \($f.registry.latest | plain_or("0-9A-Za-z.+-"; 64; "unknown")), \($f.registry.version_count // 0) versions) but version \($c.version) is absent."
             else
               "\($nv) exists, published \($f.registry.published_at | plain_or("0-9TZ:.+-"; 40; "at an unknown time")) by \($f.registry.publisher | plain_or("A-Za-z0-9._@~-"; 64; "an unrecorded publisher")); latest is \($f.registry.latest | plain_or("0-9A-Za-z.+-"; 64; "unknown")); \($f.registry.version_count // 0) versions."
               + (if $f.registry.security_placeholder == true then " It is a security-holding placeholder." else "" end)
               + (if $f.registry.yanked == true then " The version is yanked." else "" end)
               + (if $f.registry.deprecated != null then " The version is deprecated." else "" end)
               + (if $f.registry.publisher_changed == true then " The publisher differs from the previous release." else "" end)
             end) }
       else empty end),
      (if $f.advisories.status == "ok" then
         { id: "e2", source: "OSV", locator: $f.advisories.locator, method: "\($f.tool): OSV query for the exact version",
           summary: (
             "Query succeeded: \($f.advisories.malware | length) malware records, \($f.advisories.vulnerabilities | length) vulnerability records."
             + (([$f.advisories.malware[].id, $f.advisories.vulnerabilities[].id] | .[0:20] | map(plain_id))
                | if length > 0 then " IDs: " + join(", ") + "." else "" end)
             + ([$f.advisories.exploitation.cves[] | select(.known_exploited == true) | .cve]
                | if length > 0 then " In the CISA Known Exploited Vulnerabilities list: " + join(", ") + "." else "" end)) }
       else empty end),
      (if $f.artifact.status == "ok" then
         { id: "e3", source: $src.artifact, locator: $f.artifact.locator,
           method: "\($f.tool): download to scratch, hash, archive listing, manifest read (not extracted to disk, not executed)",
           summary: (
             "\($f.artifact.size_bytes) bytes, \($f.artifact.file_count) files; "
             + (if $f.artifact.integrity.match == true then "\($f.artifact.integrity.algorithm) equals the registry digest."
                elif $f.artifact.integrity.match == false then "\($f.artifact.integrity.algorithm) DOES NOT equal the registry digest."
                else "integrity was not verified." end)
             + " Install or build-time hooks: "
             + (if ($f.artifact.hooks | length) == 0 then "none"
                else ([$f.artifact.hooks[] | "\(.kind) \(.name | plain("A-Za-z0-9._@+/-"; 200))"] | join(", ")) end)
             + "; native files: \($f.artifact.native_file_count)"
             + "; manifest mismatches: " + (if ($f.artifact.manifest_mismatch | length) == 0 then "none" else ($f.artifact.manifest_mismatch | join(", ")) end)
             + "; listing flags: " + (if ($f.artifact.listing_flags | length) == 0 then "none" else ($f.artifact.listing_flags | join(", ")) end)
             + "; direct dependencies: \($f.dependencies.direct | length).") }
       else empty end),
      (if $f.provenance.status == "ok" then
         { id: "e4", source: $src.provenance, locator: $f.provenance.locator, method: "\($f.tool): provenance lookup",
           summary: (if $f.provenance.attested == true
                     then "Provenance attestation present" + (if $f.provenance.verified == true then " and verified by deps.dev." else "; verification not confirmed." end)
                     else "No provenance attestation for this version." end) }
       else empty end) ]
  | map(. + {kind: "tool_observation", observed_at: $f.observed_at}
        | {id, kind, source, locator, method, observed_at, summary});

def checks($f; $have):
  $f.registry as $r | $f.advisories as $a | $f.artifact as $art | $f.policy.min_age_days as $min
  | ($r.status == "ok" and $r.exists == true and $r.version_exists == true) as $present
  | [ { id: "identity", evidence_ids: cite(["e1"]; $have) }
      + (if $r.status != "ok" then {verdict: "unknown", notes: "Registry metadata unavailable: \($r.reason // "no reason recorded")."}
         elif $r.exists == false then {verdict: "fail", notes: "No such package in the registry (HTTP 404)."}
         elif $r.version_exists == false then {verdict: "fail", notes: "The package exists but this version does not. Removed malicious versions look like this."}
         elif $r.security_placeholder == true then {verdict: "fail", notes: "Security-holding placeholder, not a real package."}
         else {verdict: "needs_judgement",
               notes: ("Package and version exist. Confirm it is the package the user meant. "
                       + (if $r.similar_names == null then "The similar-name lookup returned nothing usable."
                          elif ($r.similar_names | length) == 0 then "No similarly named packages were reported."
                          else "Similarly named packages: " + ($r.similar_names | plain_names("registry.similar_names")) + "." end))}
         end),
      { id: "source_policy", evidence_ids: cite(["e1", "e3"]; $have) }
      + (if $present | not then {verdict: "unknown", notes: "No published version to assess."}
         else {verdict: "needs_judgement",
               notes: ("Served by \($f.candidate.source). "
                       + ([$f.dependencies.direct[] | select(.non_registry) | .name]
                          | if length > 0 then "Non-registry direct dependencies: " + plain_names("dependencies.direct") + ". " else "" end)
                       + "Compare with the project's policy and the requested spec.")}
         end),
      { id: "malicious_advisory", evidence_ids: cite((if $r.security_placeholder == true then ["e1", "e2"] else ["e2"] end); $have) }
      + (if $r.security_placeholder == true then {verdict: "fail", notes: "The registry replaced this package with a security-holding placeholder."}
         elif $a.status != "ok" then {verdict: "unknown", notes: "Advisory query failed: \($a.reason // "no reason recorded")."}
         elif ($a.malware | length) > 0 then {verdict: "fail", notes: ("Malware records: " + ([$a.malware[].id | plain_id] | join(", ")) + ".")}
         else {verdict: "pass", notes: "OSV answered with no malware records."}
         end),
      { id: "vulnerability_advisory", evidence_ids: cite(["e2"]; $have) }
      + (if $a.status != "ok" then {verdict: "unknown", notes: "Advisory query failed: \($a.reason // "no reason recorded")."}
         elif ($a.vulnerabilities | length) > 0 then
           {verdict: "needs_judgement",
            notes: ("Vulnerability records: " + ([$a.vulnerabilities[] | "\(.id | plain_id) (\(.severity | plain("A-Za-z0-9.:/_-"; 120)))"] | join(", "))
                    + ". Judge severity and whether each applies to the intended use.")}
         else {verdict: "pass", notes: "OSV answered with no vulnerability records."}
         end),
      { id: "release_age", evidence_ids: cite(["e1"]; $have) }
      + (if ($present | not) or $r.age_days == null then {verdict: "unknown", notes: "No publish time for this version."}
         elif $r.yanked == true then {verdict: "fail", notes: "The version is yanked."}
         elif $r.age_days < $min then {verdict: "fail", notes: "Published \($r.age_days) days ago; the threshold is \($min)."}
         else
           $r.published_cross_check as $x
           | "Published \($r.age_days) days ago by the registry's record; the threshold is \($min)." as $base
           | if $x.status == "ok" and $x.known == false then
               {verdict: "needs_judgement",
                notes: ($base + " deps.dev has no record of this version, which is unusual for a release that old. Confirm the publish date before relying on it.")}
             elif $x.status == "ok" and $x.difference_days >= 1 then
               {verdict: "needs_judgement",
                notes: ($base + " deps.dev says \($x.published_at), which differs by \($x.difference_days) days. Judge the age from the later of the two dates.")}
             elif $x.status == "ok" then {verdict: "pass", notes: ($base + " deps.dev gives the same date.")}
             else {verdict: "pass", notes: ($base + " The date was not cross-checked with deps.dev.")}
             end
         end),
      { id: "install_execution", evidence_ids: cite(["e3"]; $have) }
      + (if $art.status != "ok" then {verdict: "unknown", notes: "Artifact not inspected: \($art.reason // "no reason recorded")."}
         elif $art.integrity.match == false then {verdict: "fail", notes: "The downloaded artifact does not match the registry digest."}
         elif $art.integrity.match != true then {verdict: "unknown", notes: "Integrity could not be verified (no hashing tool)."}
         elif (($art.hooks | length) + ($art.native_file_count // 0) + ($art.manifest_mismatch | length) + ($art.listing_flags | length)) > 0 then
           {verdict: "needs_judgement",
            notes: ("Integrity matches. Review needed: \($art.hooks | length) hooks, \($art.native_file_count // 0) native files, "
                    + "\($art.manifest_mismatch | length) manifest mismatches, \($art.listing_flags | length) listing flags. "
                    + "Read every entry in review_members before passing this check.")}
         else {verdict: "pass", notes: "Integrity matches. Nothing runs at install or build time: no hooks, no native files, no manifest mismatches, no listing flags."}
         end) ]
  | map({id, verdict, evidence_ids, notes});

# finish($src): add evidence and checks to an object that already has the sections.
def finish($src):
  . as $f
  | evidence($f; $src) as $ev
  | $f + {checks: checks($f; [$ev[].id]), evidence: $ev};
