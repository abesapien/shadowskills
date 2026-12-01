#!/usr/bin/env python3
"""Deterministic validator for dependency-vet dossiers (stdlib only, offline).

Two layers:
  1. JSON Schema validation for the subset of draft 2020-12 used by
     skills/dependency-vet/assets/report.schema.json (type, const, enum,
     required, properties, additionalProperties=false, items, minItems,
     minLength, pattern). Unsupported keywords fail loudly rather than pass.
  2. Decision-consistency rules that a schema cannot express:
       - every check with status "pass" cites at least one evidence id
       - every cited evidence id exists
       - "recommend" requires every mandatory check present with pass/not_applicable
       - "reject" requires at least one check with status "fail"
       - check ids are unique

Usage:
  python3 -I shadebench/scripts/validate_report.py REPORT.json|ANSWER.md [...]
A Markdown/text input is scanned for a fenced ```json block containing "schema_version".
Exit 0 if all inputs are valid, 1 otherwise.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_PATH = os.path.join(HERE, "..", "..", "skills", "dependency-vet", "assets", "report.schema.json")
MANDATORY = ["identity", "source_policy", "malicious_advisory", "vulnerability_advisory", "release_age", "install_execution"]
SUPPORTED = {"$schema", "$id", "title", "description", "type", "const", "enum", "required", "properties",
             "additionalProperties", "items", "minItems", "minLength", "pattern"}
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _type_ok(value, t):
    if t == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, TYPES[t]) and not (t != "boolean" and isinstance(value, bool))


def validate(value, schema, path="$"):
    errs = []
    unknown = set(schema) - SUPPORTED
    if unknown:
        return [f"{path}: validator does not support keywords {sorted(unknown)}"]
    if "type" in schema:
        ts = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(value, t) for t in ts):
            return [f"{path}: expected type {ts}, got {type(value).__name__}"]
    if "const" in schema and value != schema["const"]:
        errs.append(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: {value!r} not in {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errs.append(f"{path}: shorter than minLength")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{path}: {value!r} does not match {schema['pattern']}")
    if isinstance(value, dict):
        for k in schema.get("required", []):
            if k not in value:
                errs.append(f"{path}: missing required '{k}'")
        props = schema.get("properties", {})
        for k, v in value.items():
            if k in props:
                errs += validate(v, props[k], f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unexpected property '{k}'")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errs.append(f"{path}: fewer than {schema['minItems']} items")
        if "items" in schema:
            for i, v in enumerate(value):
                errs += validate(v, schema["items"], f"{path}[{i}]")
    return errs


def consistency(doc):
    errs = []
    ev_ids = {e.get("id") for e in doc.get("evidence", [])}
    checks = doc.get("checks", [])
    ids = [c.get("id") for c in checks]
    if len(ids) != len(set(ids)):
        errs.append("checks: duplicate check ids")
    for c in checks:
        if c.get("status") == "pass" and not c.get("evidence_ids"):
            errs.append(f"check '{c.get('id')}': status pass without evidence")
        for e in c.get("evidence_ids", []):
            if e not in ev_ids:
                errs.append(f"check '{c.get('id')}': cites missing evidence '{e}'")
    for f in doc.get("findings", []):
        for e in f.get("evidence_ids", []):
            if e not in ev_ids:
                errs.append(f"finding '{f.get('id')}': cites missing evidence '{e}'")
    status = (doc.get("decision") or {}).get("status")
    by_id = {c.get("id"): c.get("status") for c in checks}
    if status == "recommend":
        for m in MANDATORY:
            if by_id.get(m) not in ("pass", "not_applicable"):
                errs.append(f"decision recommend but mandatory check '{m}' is {by_id.get(m, 'missing')}")
    if status == "reject" and "fail" not in by_id.values():
        errs.append("decision reject but no check has status fail")
    return errs


def extract(text):
    text = text.strip()
    if text.startswith("{"):
        return json.loads(text)
    # Consume fenced blocks in order so a preceding ```js block cannot mis-pair fences.
    for m in re.finditer(r"^```([A-Za-z0-9_+-]*)[ \t]*\n(.*?)\n```[ \t]*$", text, re.S | re.M):
        lang, block = m.group(1).lower(), m.group(2)
        if lang in ("", "json") and '"schema_version"' in block:
            return json.loads(block)
    raise ValueError("no JSON dossier found")


def check_text(text, schema):
    try:
        doc = extract(text)
    except (ValueError, json.JSONDecodeError) as e:
        return [f"parse: {e}"]
    return validate(doc, schema) + consistency(doc)


def main(argv):
    with open(SCHEMA_PATH, encoding="utf-8") as fh:
        schema = json.load(fh)
    ok = True
    for p in argv:
        with open(p, encoding="utf-8") as fh:
            errs = check_text(fh.read(), schema)
        print(("VALID   " if not errs else "INVALID ") + p)
        for e in errs:
            print("   - " + e)
        ok = ok and not errs
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
