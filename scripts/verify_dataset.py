"""Check data/processed against the original CSV, and measure (not fix) known caveats.

Checks: every Identification row is used exactly once; state/instruction/answer are byte-identical
to the original prompt; known paper-test rows are all in our test split; the paper's test inputs
never appear in train/val.
Caveat stats (for the write-up): leaked Juliet names, inputs seen with both answers, and test
inputs that also occur in train once only the hashed function names are ignored.
Run: python3 scripts/verify_dataset.py
"""

import collections
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "data" / "debinvul" / "QA4BinVul.csv"
OUT = ROOT / "data" / "processed"
csv.field_size_limit(sys.maxsize)

COMMENT = re.compile(r"/\*.*?\*/", re.S)
LEAK = re.compile(r"\b(?:\w*CWE\d+\w*|good\w*|bad[A-Z_]\w*|bad\b|\w*_good\w*|\w*_bad\w*|\w*G2B\w*|\w*B2G\w*)")
FUNC_HASH = re.compile(r"func_[0-9a-f]{16}")


def norm(code: str) -> str:
    return re.sub(r"\s+", " ", FUNC_HASH.sub("func_X", code)).strip()


def load(name):
    items = [json.loads(l) for l in open(OUT / f"{name}.jsonl", encoding="utf-8")]
    meta = list(csv.DictReader(open(OUT / f"{name}_meta.csv", encoding="utf-8")))
    assert len(items) == len(meta), name
    return items, meta


orig = {}
with open(SRC, newline="", encoding="utf-8", errors="replace") as f:
    for i, r in enumerate(csv.DictReader(f)):
        if r["task"] == "Identification":
            p = r["prompt"]
            orig[i] = (p.split("Code:", 1)[-1].rsplit("[/INST]", 1)[0].strip(), r["instruction"],
                       p.rsplit("[/INST]", 1)[-1].replace("</s>", "").strip() == "YES")

# 1. Faithfulness + coverage
used = collections.Counter()
splits = {}
for name in ("train", "val", "test"):
    items, meta = load(name)
    splits[name] = (items, meta)
    for it, m in zip(items, meta):
        code, instr, gold = orig[int(m["csv_row"])]
        assert it["state"] == code and it["questions"]["vulnerable"]["instructions"] == instr \
            and it["gold"]["vulnerable"] == gold, m["csv_row"]
        used[int(m["csv_row"])] += 1
assert set(used) == set(orig) and max(used.values()) == 1
print(f"OK: all {len(orig)} Identification rows used exactly once; code, instruction and answer identical to the CSV")

paper_rows = {int(m["csv_row"]) for _, m in zip(*splits["test"]) if m["in_paper_test"] == "True"}
other = {int(m["csv_row"]) for s in ("train", "val") for m in splits[s][1] if m["in_paper_test"] == "True"}
assert not other
print(f"OK: all {len(paper_rows)} Identification rows from the paper's test files are in our test split")

trainval_codes = {it["state"] for s in ("train", "val") for it in splits[s][0]}
for key in ("all", "arm", "mips", "x64", "x86"):
    items, _ = load(f"paper_test_{key}")
    assert not any(it["state"] in trainval_codes for it in items)
print("OK: none of the paper's test inputs appear in train or val (exact match)")

# 2. Caveat stats
print("\n--- caveats (measured, not changed) ---")
labels_by_norm = collections.defaultdict(set)
for s in ("train", "val", "test"):
    for it in splits[s][0]:
        labels_by_norm[norm(it["state"])].add(it["gold"]["vulnerable"])
train_norm = {norm(it["state"]) for it in splits["train"][0]}
for s in ("train", "val", "test"):
    items, meta = splits[s]
    leak_rows = sum(bool(LEAK.search(COMMENT.sub("", it["state"]))) for it in items)
    leak_yes = sum(bool(LEAK.search(COMMENT.sub("", it["state"]))) and it["gold"]["vulnerable"] for it in items)
    conflict = sum(len(labels_by_norm[norm(it["state"])]) > 1 for it in items)
    print(f"[{s}] rows={len(items)}  leaked Juliet names: {leak_rows} ({leak_rows / len(items):.1%}, {leak_yes} YES)"
          f"  same input with both answers: {conflict}")
    if s != "train":
        dup = sum(norm(it["state"]) in train_norm for it in items)
        grp = lambda m: re.sub(r"_\d+[a-z]?\.(c|cpp)$", "", m["file"].rsplit("/", 1)[-1])
        tg = {grp(m) for m in splits["train"][1]}
        fn = {(m["file"], m["function"]) for m in splits["train"][1]}
        same_fn = sum((m["file"], m["function"]) in fn for m in meta)
        same_grp = sum(grp(m) in tg for m in meta)
        print(f"      identical to a train input apart from hashed names: {dup} ({dup / len(items):.1%})"
              f";  same source function in train (other compiler): {same_fn} ({same_fn / len(items):.1%})"
              f";  same Juliet test-case group in train: {same_grp} ({same_grp / len(items):.1%})")
