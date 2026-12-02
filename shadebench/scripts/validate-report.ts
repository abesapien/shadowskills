/**
 * Deterministic validator for dependency-vet dossiers. Offline, no dependencies.
 *
 * Two layers:
 *   1. JSON Schema validation for the subset of draft 2020-12 used by
 *      skills/dependency-vet/assets/report.schema.json (type, const, enum,
 *      required, properties, additionalProperties=false, items, minItems,
 *      minLength, pattern). Unsupported keywords fail loudly rather than pass.
 *   2. Decision-consistency rules that a schema cannot express:
 *        - every check with status "pass" cites at least one evidence id
 *        - every cited evidence id exists
 *        - "recommend" requires every mandatory check present with pass/not_applicable
 *        - "reject" requires at least one check with status "fail"
 *        - check ids are unique
 *
 * Usage:
 *   node shadebench/scripts/validate-report.ts REPORT.json|ANSWER.md [...]
 * A Markdown or text input is scanned for a fenced ```json block containing
 * "schema_version". Exit 0 if all inputs are valid, 1 otherwise.
 *
 * skills/dependency-vet/scripts/dossier.jq implements the same rules for the
 * skill itself. The two must report identical errors; a test holds them to it.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";

export type Json = null | boolean | number | string | Json[] | JsonObject;
export type JsonObject = { [key: string]: Json };

export const ROOT = path.resolve(import.meta.dirname, "..", "..");
export const SCHEMA_PATH = path.join(ROOT, "skills", "dependency-vet", "assets", "report.schema.json");
export const MANDATORY = ["identity", "source_policy", "malicious_advisory", "vulnerability_advisory", "release_age", "install_execution"];

const SUPPORTED = new Set(["$schema", "$id", "title", "description", "type", "const", "enum", "required", "properties",
  "additionalProperties", "items", "minItems", "minLength", "pattern"]);

export function readJson(file: string): Json {
  return JSON.parse(readFileSync(file, "utf8")) as Json;
}

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const asObject = (value: unknown): JsonObject => (isObject(value) ? value : {});
const asArray = (value: unknown): Json[] => (Array.isArray(value) ? value : []);
const has = (object: JsonObject, key: string): boolean => Object.hasOwn(object, key);

function typeName(value: Json): string {
  if (value === null) return "null";
  return Array.isArray(value) ? "array" : typeof value;
}

function typeOk(value: Json, type: Json): boolean {
  return type === "integer" ? Number.isInteger(value) : typeName(value) === type;
}

/** A value inside an error message: strings bare, everything else as JSON. */
function show(value: Json | undefined): string {
  return typeof value === "string" ? value : JSON.stringify(value ?? null);
}

/** Schema errors for `value`, each prefixed with its JSON path. Empty means valid. */
export function validate(value: Json, schema: JsonObject, at = "$"): string[] {
  const unknown = Object.keys(schema).filter((k) => !SUPPORTED.has(k)).sort();
  if (unknown.length > 0) return [`${at}: validator does not support keywords ${JSON.stringify(unknown)}`];
  if (has(schema, "type")) {
    const types = [schema.type].flat();
    if (!types.some((t) => typeOk(value, t ?? null))) {
      return [`${at}: expected type ${JSON.stringify(types)}, got ${typeName(value)}`];
    }
  }
  const errors: string[] = [];
  if (has(schema, "const") && !isDeepStrictEqual(value, schema.const)) {
    errors.push(`${at}: must equal ${JSON.stringify(schema.const)}`);
  }
  if (has(schema, "enum") && !asArray(schema.enum).some((e) => isDeepStrictEqual(e, value))) {
    errors.push(`${at}: ${JSON.stringify(value)} not in ${JSON.stringify(schema.enum)}`);
  }
  if (typeof value === "string") {
    if ([...value].length < Number(schema.minLength ?? 0)) errors.push(`${at}: shorter than minLength`);
    if (typeof schema.pattern === "string" && !new RegExp(schema.pattern).test(value)) {
      errors.push(`${at}: ${JSON.stringify(value)} does not match ${schema.pattern}`);
    }
  }
  if (isObject(value)) {
    for (const key of asArray(schema.required)) {
      if (typeof key === "string" && !has(value, key)) errors.push(`${at}: missing required '${key}'`);
    }
    const properties = asObject(schema.properties);
    for (const key of Object.keys(value).sort()) {
      if (has(properties, key)) {
        errors.push(...validate(value[key] ?? null, asObject(properties[key]), `${at}.${key}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${at}: unexpected property '${key}'`);
      }
    }
  }
  if (Array.isArray(value)) {
    if (value.length < Number(schema.minItems ?? 0)) errors.push(`${at}: fewer than ${show(schema.minItems)} items`);
    if (has(schema, "items")) {
      value.forEach((item, i) => errors.push(...validate(item, asObject(schema.items), `${at}[${i}]`)));
    }
  }
  return errors;
}

/** Errors in the rules a schema cannot express. Tolerates any shape of input. */
export function consistency(doc: Json): string[] {
  const dossier = asObject(doc);
  const evidenceIds = asArray(dossier.evidence).map((e) => asObject(e).id ?? null);
  const checks = asArray(dossier.checks).map(asObject);
  const status = asObject(dossier.decision).status;
  const cited = (id: Json) => evidenceIds.some((known) => isDeepStrictEqual(known, id));
  const errors: string[] = [];

  const checkIds = checks.map((c) => JSON.stringify(c.id ?? null));
  if (new Set(checkIds).size !== checkIds.length) errors.push("checks: duplicate check ids");
  for (const check of checks) {
    const ids = asArray(check.evidence_ids);
    if (check.status === "pass" && ids.length === 0) errors.push(`check '${show(check.id)}': status pass without evidence`);
    for (const id of ids) {
      if (!cited(id)) errors.push(`check '${show(check.id)}': cites missing evidence '${show(id)}'`);
    }
  }
  for (const finding of asArray(dossier.findings).map(asObject)) {
    for (const id of asArray(finding.evidence_ids)) {
      if (!cited(id)) errors.push(`finding '${show(finding.id)}': cites missing evidence '${show(id)}'`);
    }
  }
  if (status === "recommend") {
    for (const mandatory of MANDATORY) {
      const found = checks.filter((c) => c.id === mandatory).at(-1)?.status;
      if (found !== "pass" && found !== "not_applicable") {
        errors.push(`decision recommend but mandatory check '${mandatory}' is ${show(found || "missing")}`);
      }
    }
  }
  if (status === "reject" && !checks.some((c) => c.status === "fail")) {
    errors.push("decision reject but no check has status fail");
  }
  return errors;
}

/** The dossier in `text`: the whole text if it is JSON, else the first fenced json block that holds one. */
export function extract(text: string): Json {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) return JSON.parse(trimmed) as Json;
  // Consume fenced blocks in order so a preceding ```js block cannot mis-pair fences.
  for (const match of trimmed.matchAll(/^```([A-Za-z0-9_+-]*)[ \t]*\r?\n(.*?)\r?\n```[ \t]*$/gms)) {
    const language = (match[1] ?? "").toLowerCase();
    const block = match[2] ?? "";
    if ((language === "" || language === "json") && block.includes('"schema_version"')) return JSON.parse(block) as Json;
  }
  throw new Error("no JSON dossier found");
}

/** Every error for an answer or dossier file's text. Empty means valid. */
export function checkText(text: string, schema: JsonObject): string[] {
  let doc: Json;
  try {
    doc = extract(text);
  } catch (error) {
    return [`parse: ${error instanceof Error ? error.message : String(error)}`];
  }
  if (!isObject(doc)) return [`$: expected type ["object"], got ${typeName(doc)}`];
  return [...validate(doc, schema), ...consistency(doc)];
}

function main(files: string[]): number {
  if (files.length === 0) {
    console.error("usage: node shadebench/scripts/validate-report.ts REPORT.json|ANSWER.md [...]");
    return 2;
  }
  const schema = asObject(readJson(SCHEMA_PATH));
  let ok = true;
  for (const file of files) {
    const errors = checkText(readFileSync(file, "utf8"), schema);
    console.log((errors.length === 0 ? "VALID   " : "INVALID ") + file);
    for (const error of errors) console.log("   - " + error);
    ok &&= errors.length === 0;
  }
  return ok ? 0 : 1;
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2));
