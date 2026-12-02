/**
 * Archive a ShadeBench run for publication. No dependencies.
 *
 * For each result JSON given:
 *   - copies every run's trace.jsonl into <run dir>/traces/<case>__<arm>__<n>.jsonl
 *   - rewrites tracePath in result.json to that path, relative to the repository
 *   - redacts the operator's home directory and user name (to "~" and "<user>")
 *     in result.json, aggregate-result.json, run.log, report.html and the traces
 *   - deletes nothing, and writes nothing outside the run directory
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

export function redact(text: string, who: Operator): string {
  let out = text;
  if (who.home !== "") out = out.replaceAll(who.home, "~");
  out = out.replaceAll("/private/var/folders", "<tmp>");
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
        }
        run.tracePath = path.relative(who.repo, target);
      });
    }
  }
  writeFileSync(resultPath, redact(JSON.stringify(result, null, 1), who));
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
