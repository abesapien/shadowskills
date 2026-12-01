#!/usr/bin/env python3
"""Archive a ShadeBench run for publication (stdlib only).

For each result JSON given:
  * copies every run's trace.jsonl into <run dir>/traces/<case>__<arm>__<n>.jsonl
  * rewrites tracePath in result.json to that relative path
  * redacts the operator's home directory and user name (-> "~" / "<user>") in
    result.json, aggregate-result.json, run.log, report.html and the traces
  * deletes nothing outside the run directory

Usage: python3 -I shadebench/scripts/archive_run.py shadebench/results/<run>/result.json [...]
"""
import json
import os
import shutil
import sys

HOME = os.path.expanduser("~")
USER = os.path.basename(HOME)
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def redact(text):
    return text.replace(HOME, "~").replace("/private/var/folders", "<tmp>").replace(USER, "<user>")


def redact_file(path):
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    new = redact(text)
    if new != text:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(new)


def archive(result_path):
    run_dir = os.path.dirname(os.path.abspath(result_path))
    tdir = os.path.join(run_dir, "traces")
    os.makedirs(tdir, exist_ok=True)
    with open(result_path, encoding="utf-8") as fh:
        res = json.load(fh)
    copied = missing = 0
    for case in res.get("cases", []):
        for arm, runs in (case.get("arms") or {}).items():
            for i, run in enumerate(runs):
                tp = run.get("tracePath") or ""
                rel = os.path.join("traces", f"{case['name']}__{arm}__{i}.jsonl")
                dst = os.path.join(run_dir, rel)
                if tp and os.path.isabs(tp) and os.path.exists(tp):
                    shutil.copyfile(tp, dst)
                    redact_file(dst)
                    copied += 1
                elif not os.path.exists(dst):
                    missing += 1
                    continue
                run["tracePath"] = os.path.relpath(dst, REPO)
    with open(result_path, "w", encoding="utf-8") as fh:
        fh.write(redact(json.dumps(res, indent=1)))
    for name in ("aggregate-result.json", "run.log", "report.html"):
        redact_file(os.path.join(run_dir, name))
    print(f"{os.path.relpath(result_path, REPO)}: copied {copied} traces, missing {missing}")


if __name__ == "__main__":
    for p in sys.argv[1:]:
        archive(p)
