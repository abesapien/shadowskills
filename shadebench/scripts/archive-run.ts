/**
 * Archive a ShadeBench run for publication. No dependencies.
 *
 * For each result JSON given:
 *   - copies every run's trace.jsonl into <run dir>/traces/<case>__<arm>__<n>.jsonl
 *   - rewrites tracePath in result.json to that path, relative to the repository
 *   - redacts the operator's home directory and user name (to "~" and "<user>"),
 *     the per-user temp directory ("<tmp>"), other people's home directories
 *     ("/Users/<user>") and e-mail addresses ("<email>")
 *     in result.json, aggregate-result.json, run.log, report.html and the traces
 *   - can be run again on an archived run to apply the current rules
 *   - deletes nothing, and writes nothing outside the run directory
 *
 * The raw files it prepares (result.json, traces and so on) are git-ignored:
 * they are published as a release archive, and only the tables that
 * analyze.ts writes are committed. See "Raw runs" in results/RESULTS.md.
 *
 * Usage: node shadebench/scripts/archive-run.ts shadebench/results/<run>/result.json [...]
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { isObject, readJson, ROOT } from "./validate-report.ts";

export interface Operator {
  /** Home directory to replace with "~". */
  home: string;
  /** User name to replace with "<user>". */
  user: string;
  /** Repository root that archived trace paths are made relative to. */
  repo: string;
}

// The per-user macOS temp directory, /var/folders/<xx>/<token>, with or without
// /private, and the same path as earlier versions of this tool left it.
const TEMP_DIR = /(?:(?:\/private)?\/var\/folders|<tmp>)\/[A-Za-z0-9_]{2}\/[A-Za-z0-9_]{6,}/g;
// An e-mail address. The domain must not look like a version number, so that
// package specs such as name@1.0.0-beta.rc are left alone.
const EMAIL = /[A-Za-z0-9._%+-]+@(?![0-9]+\.[0-9]+\.)(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}/g;

// Someone else's macOS home directory, as a package's own metadata can record it.
const OTHER_HOME = /\/Users\/(?!Shared\b|<user>)[A-Za-z0-9._-]+/g;
// The user part of an SSH git remote, which is not a person's address.
const GIT_REMOTE = /^git@(github\.com|gitlab\.com|bitbucket\.org)$/;

export function redact(text: string, who: Operator): string {
  let out = text;
  if (who.home !== "") out = out.replaceAll(who.home, "~");
  out = out.replace(TEMP_DIR, "<tmp>");
  out = out.replace(OTHER_HOME, "/Users/<user>");
  // Addresses before the user name, so that an address containing the name goes whole.
  out = out.replace(EMAIL, (address) => (GIT_REMOTE.test(address) ? address : "<email>"));
  if (who.user !== "") out = out.replaceAll(who.user, "<user>");
  return out;
}

function redactFile(file: string, who: Operator): void {
  if (!existsSync(file)) return;
  const text = readFileSync(file, "utf8");
  const redacted = redact(text, who);
  if (redacted !== text) writeFileSync(file, redacted);
}

/** Archive one run in place. Returns how many traces were copied and how many could not be found. */
export function archive(resultPath: string, who: Operator): { copied: number; missing: number } {
  const runDir = path.dirname(path.resolve(resultPath));
  mkdirSync(path.join(runDir, "traces"), { recursive: true });
  const result = readJson(resultPath);
  let copied = 0;
  let missing = 0;
  let repointed = false;
  for (const entry of isObject(result) && Array.isArray(result.cases) ? result.cases : []) {
    if (!isObject(entry)) continue;
    for (const [arm, runs] of Object.entries(isObject(entry.arms) ? entry.arms : {})) {
      (Array.isArray(runs) ? runs : []).forEach((run, index) => {
        if (!isObject(run)) return;
        const source = typeof run.tracePath === "string" ? run.tracePath : "";
        const target = path.join(runDir, "traces", `${String(entry.name)}__${arm}__${index}.jsonl`);
        if (source !== "" && path.isAbsolute(source) && existsSync(source)) {
          copyFileSync(source, target);
          redactFile(target, who);
          copied += 1;
        } else if (!existsSync(target)) {
          missing += 1;
          return;
        } else {
          redactFile(target, who);  // archived by an earlier run: apply today's rules
        }
        const archived = path.relative(who.repo, target);
        if (run.tracePath !== archived) repointed = true;
        run.tracePath = archived;
      });
    }
  }
  // Rewrite the result file only when a trace path changed, so that a second
  // pass over an archived run redacts its text without re-serialising it.
  if (repointed) writeFileSync(resultPath, redact(JSON.stringify(result, null, 1), who));
  else redactFile(resultPath, who);
  for (const name of ["aggregate-result.json", "run.log", "report.html"]) redactFile(path.join(runDir, name), who);
  return { copied, missing };
}

if (import.meta.main) {
  const who: Operator = { home: os.homedir(), user: path.basename(os.homedir()), repo: ROOT };
  if (process.argv.length < 3) {
    console.error("usage: node shadebench/scripts/archive-run.ts shadebench/results/<run>/result.json [...]");
    process.exitCode = 2;
  }
  for (const resultPath of process.argv.slice(2)) {
    const { copied, missing } = archive(resultPath, who);
    console.log(`${path.relative(ROOT, path.resolve(resultPath))}: copied ${copied} traces, missing ${missing}`);
  }
}
