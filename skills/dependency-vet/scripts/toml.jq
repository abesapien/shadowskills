# Strict reading of a published Cargo.toml. Used by cargo.jq.
#
# jq has no TOML parser, and matching text loosely is unsafe: TOML has many
# ways to write the same key, and one missed build script is a wrong "pass".
# So the manifest is read strictly instead. Every line must fit the plain
# form that `cargo publish` writes: comments, [table] and [[table]] headers,
# `key = value` with a one-line value, and multi-line strings and arrays of
# one-line values. Anything else (dotted keys, inline tables, escapes in key
# names, a quote next to a closing delimiter, nested multi-line arrays) is
# refused, and the artifact is reported as an error rather than guessed at.
# Within this form, reading line by line agrees with a TOML parser.
#
# Input: the manifest text. Output: {error: "<why it was refused>"} or
# {error: null, entries: [...]}, one entry per key of [package] (or its old
# name, [project]) and [lib]: {t: table, k: key, kind: "atom" | "array" |
# "other", text or items}, where "other" is a multi-line string.
def toml_strict:
  "(?:[A-Za-z0-9_-]+|\"[^\"\\\\]*\"|'[^']*')" as $key
  | "(?:\"(?:[^\"\\\\]|\\\\.)*\"|'[^']*'|[A-Za-z0-9_+.:-]+)" as $atom
  | "\($atom)(?:[ \\t]*,[ \\t]*\($atom))*" as $atoms
  | "[ \\t]*(?:#.*)?$" as $eol
  | "[ \\t]*\($key)(?:[ \\t]*\\.[ \\t]*\($key))*[ \\t]*" as $path
  # Inside a multi-line string: anything but the closing delimiter. A
  # backslash always takes the next character with it, and a run of quotes
  # is at most two long, so the first place this stops is where TOML stops.
  | "(?:[^\"\\\\]|\\\\.|\"{1,2}(?!\"))*" as $basic
  | "(?:[^']|'{1,2}(?!'))*" as $literal
  | def unq: if test("^[\"']") then .[1:-1] else . end;
    def items: if . == null then [] else [match($atom; "g").string] end;
    # Only these tables hold anything this tool reads.
    def keep($s; $entry):
      if $s.table == ["package"] or $s.table == ["project"] or $s.table == ["lib"]
      then $entry + {t: $s.table[0]} else null end;
    def add($entry): if $entry == null then . else .entries += [$entry] end;
  reduce (split("\n")[] | rtrimstr("\r")) as $line
    ({state: "n", table: [], tables: [], entries: [], pending: null, line: 0, bad: null};
     if .bad != null then .
     else
       .line += 1
       | . as $s
       | if .state == "n" then
           if ($line | test("^" + $eol)) then .
           elif ($line | test("^[ \\t]*\\[\\[\($path)\\]\\]" + $eol)) then
             .table = [($line | capture("^[ \\t]*\\[\\[(?<h>\($path))\\]\\]" + $eol).h) | match($key; "g").string | unq]
             | .tables += [.table]
           elif ($line | test("^[ \\t]*\\[\($path)\\]" + $eol)) then
             .table = [($line | capture("^[ \\t]*\\[(?<h>\($path))\\]" + $eol).h) | match($key; "g").string | unq]
             | .tables += [.table]
           elif ($line | test("^[ \\t]*\($key)[ \\t]*=")) then
             ($line | capture("^[ \\t]*(?<k>\($key))[ \\t]*=[ \\t]*(?<v>.*)$")) as $kv
             | ($kv.k | unq) as $k | $kv.v as $v
             | if ($v | test("^\"\"\"\($basic)\"\"\"" + $eol)) or ($v | test("^'''\($literal)'''" + $eol)) then
                 add(keep($s; {k: $k, kind: "other", text: $v}))
               elif ($v | test("^\"\"\"\($basic)\\\\?$")) then
                 .state = "b" | add(keep($s; {k: $k, kind: "other", text: $v}))
               elif ($v | test("^'''\($literal)$")) then
                 .state = "l" | add(keep($s; {k: $k, kind: "other", text: $v}))
               elif ($v | test("^\($atom)" + $eol)) then
                 add(keep($s; {k: $k, kind: "atom", text: ($v | capture("^(?<a>\($atom))" + $eol).a)}))
               elif ($v | test("^\\[[ \\t]*(?:\($atoms)[ \\t]*,?[ \\t]*)?\\]" + $eol)) then
                 add(keep($s; {k: $k, kind: "array",
                               items: ($v | capture("^\\[[ \\t]*(?:(?<a>\($atoms))[ \\t]*,?[ \\t]*)?\\]" + $eol).a | items)}))
               elif ($v | test("^\\[[ \\t]*(?:\($atoms)[ \\t]*,)?" + $eol)) then
                 .state = "a"
                 | .pending = {k: $k, kind: "array",
                               items: ($v | capture("^\\[[ \\t]*(?:(?<a>\($atoms))[ \\t]*,)?" + $eol).a | items)}
               else .bad = .line end
           else .bad = .line end
         elif .state == "b" then
           if ($line | test("^\($basic)\"\"\"" + $eol)) then .state = "n"
           elif ($line | test("^\($basic)\\\\?$")) then .
           else .bad = .line end
         elif .state == "l" then
           if ($line | test("^\($literal)'''" + $eol)) then .state = "n"
           elif ($line | test("^\($literal)$")) then .
           else .bad = .line end
         else
           if ($line | test("^" + $eol)) then .
           elif ($line | test("^[ \\t]*\($atoms)[ \\t]*," + $eol)) then
             .pending.items += ($line | capture("^[ \\t]*(?<a>\($atoms))[ \\t]*," + $eol).a | items)
           elif ($line | test("^[ \\t]*(?:\($atoms)[ \\t]*,?[ \\t]*)?\\]" + $eol)) then
             .pending.items += ($line | capture("^[ \\t]*(?:(?<a>\($atoms))[ \\t]*,?[ \\t]*)?\\]" + $eol).a | items)
             | .state = "n" | add(keep($s; .pending)) | .pending = null
           else .bad = .line end
         end
     end)
  | if .bad != null then
      {error: "Cargo.toml is not in the plain form that cargo publish writes (line \(.bad)), so it was not assessed. Read it with --read."}
    elif .state != "n" then
      {error: "Cargo.toml is not in the plain form that cargo publish writes (line \(.line): a string or array is never closed), so it was not assessed. Read it with --read."}
    elif ((.tables | index([["package"]])) == null and (.tables | index([["project"]])) == null) then
      {error: "Cargo.toml has no [package] table"}
    else {error: null, entries: .entries} end;
