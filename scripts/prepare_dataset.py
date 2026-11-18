"""Convert the DeBinVul yes/no (Identification) task to Unsloth decision-model format, 1:1.

Content is NOT changed: every Identification row is kept, the input is exactly the code the
paper's own prompt contains (stripped decompiled code), the question is the row's own
instruction text, and the answer is the row's YES/NO. No deduplication, no leak scrubbing,
no dropping of conflicting rows. Known caveats are recorded in notes/writeup_notes.md.

Split: the paper reports an 80/10/10 split of all DeBinVul rows but never released it. Their
published result files reveal which rows were in their test set, and show the split was random
at row level. So:
  * every Identification row the paper tested on goes to our test split,
  * the rest are split at random, row level (seed 3407), up to 80/10/10 of the 45,119 rows.
Also written: the paper's exact identification test sets (allArchs CodeLlama result files,
200 samples each), for a like-for-like comparison with the paper's reported numbers.

Input : data/debinvul/QA4BinVul.csv, data/debinvul/paper_results/*.json
Output: data/processed/{train,val,test}.jsonl + *_meta.csv
        data/processed/paper_test_{all,arm,mips,x64,x86}.jsonl + *_meta.csv
        data/processed/summary.json
Run:    python3 scripts/prepare_dataset.py
"""

import collections
import csv
import json
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "data" / "debinvul" / "QA4BinVul.csv"
PAPER = ROOT / "data" / "debinvul" / "paper_results"
OUT = ROOT / "data" / "processed"
SEED = 3407
VAL_FRAC = TEST_FRAC = 0.10
QUESTION = "vulnerable"
PAPER_SETS = {  # the paper's all-architecture CodeLlama identification evaluations
    "all": "result_allArchs_codellama_200_samples_all_identification.json",
    "arm": "result_allArchs_codellama_200_samples_ARM_identification.json",
    "mips": "result_allArchs_codellama_200_samples_mips_identification.json",
    "x64": "result_allArchs_codellama_200_samples_x64_identification.json",
    "x86": "result_allArchs_codellama_200_samples_x86_identification.json",
}
# Paper result files only hold code + answer, not the instruction; use the dataset's most common one.
PAPER_INSTRUCTION = ("As a code analysis expert, inspect the code for any vulnerabilities. "
                     "Reply exclusively with 'YES' if any are found, otherwise, 'NO'.")
META_COLS = ["csv_row", "task", "gold", "label", "function", "compiler_options", "file", "in_paper_test",
             "ambiguous"]
# An input is "ambiguous" if the same code (ignoring the random func_ hash names and whitespace)
# occurs anywhere in the CSV, any task, both as vulnerable and as non-vulnerable. Used only to
# report a second test score; nothing is removed.
FUNC_HASH = re.compile(r"func_[0-9a-f]{16}")


def norm(code: str) -> str:
    return re.sub(r"\s+", " ", FUNC_HASH.sub("func_X", code)).strip()

csv.field_size_limit(sys.maxsize)


def prompt_code(prompt: str) -> str:
    """The code exactly as it appears in the paper's prompt (between 'Code:' and '[/INST]')."""
    return prompt.split("Code:", 1)[-1].rsplit("[/INST]", 1)[0].strip()


def prompt_answer(prompt: str) -> str:
    return prompt.rsplit("[/INST]", 1)[-1].replace("</s>", "").strip()


def decision(code: str, instruction: str, gold: bool) -> dict:
    return {"state": code,
            "questions": {QUESTION: {"type": "noul", "instructions": instruction}},
            "gold": {QUESTION: gold}}


def write(name: str, items: list[tuple[dict, dict]]) -> dict:
    with open(OUT / f"{name}.jsonl", "w", encoding="utf-8") as fj, \
         open(OUT / f"{name}_meta.csv", "w", newline="", encoding="utf-8") as fm:
        w = csv.DictWriter(fm, fieldnames=META_COLS)
        w.writeheader()
        for item, meta in items:
            fj.write(json.dumps(item) + "\n")
            w.writerow(meta)
    yes = sum(item["gold"][QUESTION] for item, _ in items)
    amb = sum(meta["ambiguous"] for _, meta in items)
    return {"rows": len(items), "yes": yes, "no": len(items) - yes, "yes_ratio": round(yes / len(items), 3),
            "ambiguous": amb, "unambiguous": len(items) - amb}


def main() -> None:
    # 1. Load every row; keep Identification rows, index all rows by their prompt code.
    ident, row_by_code = [], {}
    labels_by_norm = collections.defaultdict(set)
    with open(SRC, newline="", encoding="utf-8", errors="replace") as f:
        for i, r in enumerate(csv.DictReader(f)):
            code = prompt_code(r["prompt"])
            meta = {"csv_row": i, "task": r["task"], "label": r["label"], "function": r["function"],
                    "compiler_options": r["compiler_options"], "file": r["file"], "in_paper_test": False}
            row_by_code[code] = meta
            labels_by_norm[norm(code)].add(r["label"] not in ("", "[]"))
            if r["task"] == "Identification":
                answer = prompt_answer(r["prompt"])
                assert answer in ("YES", "NO"), (i, answer)
                gold = answer == "YES"
                ident.append((decision(code, r["instruction"], gold), {**meta, "gold": gold}))

    # 2. Rows the paper tested on (any of its result files that match this dataset).
    paper_test_rows = set()
    for p in sorted(PAPER.glob("result_*Archs_*.json")):
        for c in json.load(open(p))["decompcode"]:
            m = row_by_code.get(c.strip())
            if m is not None:
                paper_test_rows.add(m["csv_row"])
    is_ambiguous = lambda code: len(labels_by_norm[norm(code)]) > 1
    for item, meta in ident:
        meta["in_paper_test"] = meta["csv_row"] in paper_test_rows
        meta["ambiguous"] = is_ambiguous(item["state"])

    # 3. Split: paper-test rows -> test; the rest random, row level.
    forced = [x for x in ident if x[1]["in_paper_test"]]
    rest = [x for x in ident if not x[1]["in_paper_test"]]
    random.Random(SEED).shuffle(rest)
    n_test = round(TEST_FRAC * len(ident))
    n_val = round(VAL_FRAC * len(ident))
    n_fill = max(0, n_test - len(forced))
    test = forced + rest[:n_fill]
    val = rest[n_fill:n_fill + n_val]
    train = rest[n_fill + n_val:]
    random.Random(SEED).shuffle(test)

    OUT.mkdir(parents=True, exist_ok=True)
    for stale in OUT.glob("*"):
        stale.unlink()
    stats = collections.OrderedDict()
    stats["identification_rows"] = len(ident)
    stats["paper_test_rows_any_task"] = len(paper_test_rows)
    stats["paper_test_rows_identification"] = len(forced)
    for name, items in (("train", train), ("val", val), ("test", test)):
        stats[name] = write(name, items)

    # 4. The paper's exact identification test sets, with the paper's ground truth.
    for key, fname in PAPER_SETS.items():
        d = json.load(open(PAPER / fname))
        items = []
        for c, gt in zip(d["decompcode"], d["gt"]):
            meta = dict(row_by_code[c.strip()])
            meta["gold"] = gt == "YES"
            meta["in_paper_test"] = True
            meta["ambiguous"] = is_ambiguous(c)
            items.append((decision(c.strip(), PAPER_INSTRUCTION, gt == "YES"), meta))
        stats[f"paper_test_{key}"] = write(f"paper_test_{key}", items)

    (OUT / "summary.json").write_text(json.dumps(stats, indent=2))
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
