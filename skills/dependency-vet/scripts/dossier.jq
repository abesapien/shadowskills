# Validate a dependency-vet dossier: JSON Schema (the subset report.schema.json
# uses) plus the decision-consistency rules a schema cannot express.
# Input: the raw answer text (a bare JSON object, or Markdown with a fenced
# json block containing "schema_version"). Argument: $schema (slurped).
# Output: an array of error strings; empty means valid.
# shadebench/scripts/validate-report.ts implements the same rules for the
# benchmark; a test there requires both to report identical errors.

def supported: ["$schema", "$id", "title", "description", "type", "const", "enum", "required", "properties",
                "additionalProperties", "items", "minItems", "minLength", "pattern"];
def mandatory: ["identity", "source_policy", "malicious_advisory", "vulnerability_advisory", "release_age", "install_execution"];

def type_ok($t):
  if $t == "integer" then type == "number" and . == floor
  else type == $t end;

def validate($s; $p):
  . as $v
  | (($s | keys) - supported) as $unknown
  | if ($unknown | length) > 0 then ["\($p): validator does not support keywords \($unknown | tojson)"]
    elif ($s | has("type")) and (any(([$s.type] | flatten)[]; . as $t | $v | type_ok($t)) | not) then
      ["\($p): expected type \([$s.type] | flatten | tojson), got \($v | type)"]
    else
      [ (if ($s | has("const")) and $v != $s.const then "\($p): must equal \($s.const | tojson)" else empty end),
        (if ($s | has("enum")) and (any($s.enum[]; . == $v) | not) then "\($p): \($v | tojson) not in \($s.enum | tojson)" else empty end),
        (if ($v | type) == "string" then
           (if ($v | length) < ($s.minLength // 0) then "\($p): shorter than minLength" else empty end),
           (if ($s | has("pattern")) and ($v | test($s.pattern) | not) then "\($p): \($v | tojson) does not match \($s.pattern)" else empty end)
         else empty end),
        (if ($v | type) == "object" then
           (($s.required // [])[] | select(. as $k | $v | has($k) | not) | "\($p): missing required '\(.)'"),
           ($v | keys[] | . as $k
            | if (($s.properties // {}) | has($k)) then ($v[$k] | validate($s.properties[$k]; "\($p).\($k)"))[]
              elif $s.additionalProperties == false then "\($p): unexpected property '\($k)'"
              else empty end)
         else empty end),
        (if ($v | type) == "array" then
           (if ($v | length) < ($s.minItems // 0) then "\($p): fewer than \($s.minItems) items" else empty end),
           (if ($s | has("items")) then (range(0; $v | length) as $i | ($v[$i] | validate($s.items; "\($p)[\($i)]"))[]) else empty end)
         else empty end) ]
    end;

def arr: if type == "array" then . else [] end;
def o: if type == "object" then . else {} end;

def consistency:
  . as $d
  | [$d.evidence | arr | .[] | o | .id] as $ev
  | ($d.checks | arr | map(o)) as $checks
  | ($d.decision | o | .status) as $status
  | [ (if ([$checks[].id] | length) != ([$checks[].id] | unique | length) then "checks: duplicate check ids" else empty end),
      ($checks[] | . as $c
       | (if $c.status == "pass" and (($c.evidence_ids | arr | length) == 0) then "check '\($c.id)': status pass without evidence" else empty end),
         ($c.evidence_ids | arr | .[] | select(. as $e | any($ev[]; . == $e) | not) | "check '\($c.id)': cites missing evidence '\(.)'")),
      ($d.findings | arr | .[] | o | . as $f
       | $f.evidence_ids | arr | .[] | select(. as $e | any($ev[]; . == $e) | not) | "finding '\($f.id)': cites missing evidence '\(.)'"),
      (if $status == "recommend" then
         mandatory[] as $m
         | ([$checks[] | select(.id == $m) | .status] | last) as $st
         | select($st != "pass" and $st != "not_applicable")
         | "decision recommend but mandatory check '\($m)' is \($st // "missing")"
       else empty end),
      (if $status == "reject" and (any($checks[]; .status == "fail") | not) then "decision reject but no check has status fail" else empty end) ];

def extract:
  gsub("^\\s+|\\s+$"; "") as $t
  | if $t | startswith("{") then ($t | fromjson)
    else
      ([ $t | match("(?ms)^```([A-Za-z0-9_+-]*)[ \\t]*\\r?\\n(.*?)\\r?\\n```[ \\t]*$"; "g")
         | {lang: (.captures[0].string // "" | ascii_downcase), block: .captures[1].string}
         | select((.lang == "" or .lang == "json") and (.block | contains("\"schema_version\""))) ] | first) as $b
      | if $b == null then error("no JSON dossier found") else ($b.block | fromjson) end
    end;

(try (extract | {doc: .}) catch {err: "parse: \(.)"}) as $r
| if $r.err then [$r.err]
  elif ($r.doc | type) != "object" then ["$: expected type [\"object\"], got \($r.doc | type)"]
  else ($r.doc | validate($schema[0]; "$")) + ($r.doc | consistency)
  end
