"""Match the test samples in the paper's published result files back to rows of QA4BinVul.csv.

Usage: python3 scripts/match_paper_tests.py
Prints, per result file, how many of its test inputs are found in the CSV and for which task.
"""

import collections
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "data" / "debinvul" / "QA4BinVul.csv"
RES = ROOT / "data" / "debinvul" / "paper_results"
csv.field_size_limit(sys.maxsize)


def code_in_prompt(prompt: str) -> str:
    return prompt.split("Code:", 1)[-1].rsplit("[/INST]", 1)[0].strip()


# index every CSV row by its stripped code (as it appears in the prompt) and by the raw column
index = collections.defaultdict(list)
with open(SRC, newline="", encoding="utf-8", errors="replace") as f:
    for i, r in enumerate(csv.DictReader(f)):
        for key in {r["stripped_decompiled_code"].strip(), code_in_prompt(r["prompt"])}:
            index[key].append((i, r["task"]))

summary = {}
for p in sorted(RES.glob("*.json")):
    d = json.load(open(p))
    codes = d.get("decompcode") or d.get("code") or []
    tasks, missing, multi = collections.Counter(), 0, 0
    for c in codes:
        hits = index.get(c.strip(), [])
        if not hits:
            missing += 1
        else:
            multi += len(hits) > 1
            for _, t in hits:
                tasks[t] += 1
    summary[p.name] = {"n": len(codes), "matched": len(codes) - missing, "multi": multi, "tasks": dict(tasks)}
    print(f"{p.name[:75]:75s} n={len(codes):4d} matched={len(codes) - missing:4d} tasks={dict(tasks)}")

json.dump(summary, open(RES / "match_summary.json", "w"), indent=1)
