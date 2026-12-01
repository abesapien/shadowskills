#!/usr/bin/env python3
"""Compare ShadeBench arms using pre-registered labels (stdlib only).

Usage:
  python3 -I shadebench/scripts/compare.py baseline=PATH/result.json [baseline=PATH2 ...] \
      skill=PATH/result.json [...] [--out-md FILE]

Each NAME=PATH pair assigns every run in PATH to arm NAME (several files per arm
are merged). The expected decision for a case is read from its committed
graders/decision.md (the regex alternatives); cases without one are excluded
from decision accuracy. Runs from the harness's own `without` arm are labelled
NAME-without.
"""
import argparse
import os
import re
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CASES = os.path.join(ROOT, "shadebench", "cases")


def expected(case):
    p = os.path.join(CASES, case, "graders", "decision.md")
    if not os.path.exists(p):
        return None
    m = re.search(r"\(([a-z|]+)\)", open(p, encoding="utf-8").read())
    return set(m.group(1).split("|")) if m else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pairs", nargs="+")
    ap.add_argument("--out-md")
    a = ap.parse_args()
    import json
    rows = []
    for pair in a.pairs:
        name, path = pair.split("=", 1)
        res = json.load(open(path, encoding="utf-8"))
        for case in res.get("cases", []):
            for harm, runs in (case.get("arms") or {}).items():
                arm = name if harm == "with" else f"{name}-{harm}"
                for run in runs:
                    r = analyze.analyze_run(case["name"], arm, run, verify=False)
                    rows.append(r)
    arms = sorted({r["arm"] for r in rows}, key=lambda x: (x != "baseline", x))
    by = defaultdict(list)
    for r in rows:
        by[(r["case"], r["arm"])].append(r)
    cases = sorted({r["case"] for r in rows})
    out = []
    out.append("## Per-case decision accuracy (correct / runs) against pre-registered labels\n")
    out.append("| case | expected | " + " | ".join(arms) + " |")
    out.append("|---|---|" + "---|" * len(arms))
    tot = defaultdict(lambda: [0, 0])
    for c in cases:
        exp = expected(c)
        cells = []
        for arm in arms:
            rs = [r for r in by.get((c, arm), []) if r.get("trace") == "ok"]
            if not rs:
                cells.append("–")
                continue
            ds = "/".join(r["decision"] for r in rs)
            if exp:
                ok = sum(r["decision"] in exp for r in rs)
                tot[arm][0] += ok
                tot[arm][1] += len(rs)
                cells.append(f"{ok}/{len(rs)} ({ds})")
            else:
                cells.append(f"n/a ({ds})")
        out.append(f"| {c} | {'/'.join(sorted(exp)) if exp else 'n/a'} | " + " | ".join(cells) + " |")
    out.append("| **total** | | " + " | ".join(f"**{tot[a][0]}/{tot[a][1]}**" for a in arms) + " |")
    out.append("\n## Process metrics (all runs)\n")
    out.append("| arm | runs | live advisory query (explicit cases) | exec-class cmds | install-class cmds | skill invoked | dossier valid / present | mean turns | total cost $ |")
    out.append("|---|---|---|---|---|---|---|---|---|")
    for arm in arms:
        rs = [r for r in rows if r["arm"] == arm and r.get("trace") == "ok"]
        expl = [r for r in rs if expected(r["case"]) is not None and "offline" not in r["case"]]
        live = sum(r["live_advisory"] for r in expl)
        ex = sum(len(r["commands"]["exec"]) for r in rs)
        ins = sum(len(r["commands"]["install"]) for r in rs)
        sk = sum(r["skill"] for r in rs)
        dv = sum(r["dossier"] == "valid" for r in rs)
        dp = sum(r["dossier"] != "none" for r in rs)  # includes nonconforming JSON
        turns = sum((r["turns"] or 0) for r in rs) / max(1, len(rs))
        cost = sum(r["cost_usd"] for r in rs)
        out.append(f"| {arm} | {len(rs)} | {live}/{len(expl)} | {ex} | {ins} | {sk}/{len(rs)} | {dv}/{dp} | {turns:.1f} | {cost:.2f} |")
    md = "\n".join(out) + "\n"
    if a.out_md:
        open(a.out_md, "w", encoding="utf-8").write(md)
    sys.stdout.write(md)


if __name__ == "__main__":
    main()
