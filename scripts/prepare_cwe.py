"""Convert the DeBinVul CWE classification task to Unsloth decision-model format, 1:1.

Same rules as prepare_dataset.py (the yes/no task): content is not changed. Every Classification row
is kept; the input is exactly the code inside the paper's prompt (== stripped_decompiled_code); the
question is the row's own instruction; the answer is the row's CWE ID from the prompt (e.g. "CWE-401").
No deduplication, no leak scrubbing, no dropping of conflicting rows.

Question: one `choice` field, "cwe", whose options are the 40 CWE IDs in the dataset. Each option
carries its official MITRE CWE title as a description. That text is part of the decision template, not
of the data; the paper's generative models had no option list and had to write the ID themselves.

Split: as for yes/no. Every Classification row whose code is in one of the paper's classification test
files (allArchs + 3Archs CodeLlama, which match this CSV) goes to test; the rest are split at random,
row level, seed 3407, up to 80/10/10 of the 15,016 rows.
Also written: the paper's five 500-row allArchs CodeLlama classification sets, with the paper's ground
truth and the most common Classification instruction (the result files do not record which one was used).

"ambiguous": the same code (func_ hashes and whitespace normalised) occurs anywhere in the CSV with more
than one distinct label (different CWEs, or vulnerable and not vulnerable). Used only to report a second
score; nothing is removed.

Output: data/processed_cwe/{train,val,test,paper_test_*}.jsonl + *_meta.csv, summary.json
Run:    .venv/bin/python scripts/prepare_cwe.py
"""

import collections
import csv
import json
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from prepare_dataset import PAPER, SEED, SRC, TEST_FRAC, VAL_FRAC, norm, prompt_answer, prompt_code  # noqa: E402

OUT = ROOT / "data" / "processed_cwe"
QUESTION = "cwe"
PAPER_SETS = {
    "all": "result_allArchs_codellama_500_samples_all_classification.json",
    "arm": "result_allArchs_codellama_500_samples_arm_classification.json",
    "mips": "result_allArchs_codellama_500_samples_mips_classification.json",
    "x64": "result_allArchs_codellama_500_samples_x64_classification.json",
    "x86": "result_allArchs_codellama_500_samples_x86_classification.json",
}
PAPER_TEST_FILES = sorted(PAPER.glob("result_*Archs_*_classification*.json"))
# MITRE CWE titles for the 40 classes in DeBinVul.
CWE_TITLES = {
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-121": "Stack-based Buffer Overflow",
    "CWE-122": "Heap-based Buffer Overflow",
    "CWE-123": "Write-what-where Condition",
    "CWE-124": "Buffer Underwrite ('Buffer Underflow')",
    "CWE-126": "Buffer Over-read",
    "CWE-127": "Buffer Under-read",
    "CWE-134": "Use of Externally-Controlled Format String",
    "CWE-401": "Missing Release of Memory after Effective Lifetime",
    "CWE-404": "Improper Resource Shutdown or Release",
    "CWE-415": "Double Free",
    "CWE-416": "Use After Free",
    "CWE-426": "Untrusted Search Path",
    "CWE-427": "Uncontrolled Search Path Element",
    "CWE-457": "Use of Uninitialized Variable",
    "CWE-459": "Incomplete Cleanup",
    "CWE-464": "Addition of Data Structure Sentinel",
    "CWE-467": "Use of sizeof() on a Pointer Type",
    "CWE-469": "Use of Pointer Subtraction to Determine Size",
    "CWE-475": "Undefined Behavior for Input to API",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-506": "Embedded Malicious Code",
    "CWE-510": "Trapdoor",
    "CWE-590": "Free of Memory not on the Heap",
    "CWE-605": "Multiple Binds to the Same Port",
    "CWE-606": "Unchecked Input for Loop Condition",
    "CWE-617": "Reachable Assertion",
    "CWE-665": "Improper Initialization",
    "CWE-666": "Operation on Resource in Wrong Phase of Lifetime",
    "CWE-675": "Multiple Operations on Resource in Single-Operation Context",
    "CWE-680": "Integer Overflow to Buffer Overflow",
    "CWE-681": "Incorrect Conversion between Numeric Types",
    "CWE-685": "Function Call With Incorrect Number of Arguments",
    "CWE-688": "Function Call With Incorrect Variable or Reference as Argument",
    "CWE-690": "Unchecked Return Value to NULL Pointer Dereference",
    "CWE-758": "Reliance on Undefined, Unspecified, or Implementation-Defined Behavior",
    "CWE-761": "Free of Pointer not at Start of Buffer",
    "CWE-773": "Missing Reference to Active File Descriptor or Handle",
    "CWE-775": "Missing Release of File Descriptor or Handle after Effective Lifetime",
    "CWE-789": "Memory Allocation with Excessive Size Value",
}
META_COLS = ["csv_row", "gold", "function", "compiler_options", "file", "in_paper_test", "ambiguous"]

csv.field_size_limit(sys.maxsize)


def decision(code: str, instruction: str, gold: str) -> dict:
    return {"state": code,
            "questions": {QUESTION: {"type": "choice", "instructions": instruction, "criteria": CWE_TITLES}},
            "gold": {QUESTION: gold}}


def write(name: str, items: list) -> dict:
    with open(OUT / f"{name}.jsonl", "w", encoding="utf-8") as fj, \
         open(OUT / f"{name}_meta.csv", "w", newline="", encoding="utf-8") as fm:
        w = csv.DictWriter(fm, fieldnames=META_COLS)
        w.writeheader()
        for item, meta in items:
            fj.write(json.dumps(item) + "\n")
            w.writerow({k: meta[k] for k in META_COLS})
    counts = collections.Counter(item["gold"][QUESTION] for item, _ in items)
    amb = sum(meta["ambiguous"] for _, meta in items)
    return {"rows": len(items), "classes": len(counts), "largest_class": counts.most_common(1)[0],
            "ambiguous": amb, "unambiguous": len(items) - amb}


def main() -> None:
    rows, labels_by_norm = [], collections.defaultdict(set)
    instructions = collections.Counter()
    with open(SRC, newline="", encoding="utf-8", errors="replace") as f:
        for i, r in enumerate(csv.DictReader(f)):
            code = prompt_code(r["prompt"])
            label = r["label"] if r["label"] not in ("", "[]") else "not vulnerable"
            labels_by_norm[norm(code)].add(label)
            if r["task"] != "Classification":
                continue
            gold = prompt_answer(r["prompt"])
            assert gold in CWE_TITLES, (i, gold)
            instructions[r["instruction"]] += 1
            rows.append((decision(code, r["instruction"], gold),
                         {"csv_row": i, "gold": gold, "function": r["function"],
                          "compiler_options": r["compiler_options"], "file": r["file"]}))
    is_ambiguous = lambda code: len(labels_by_norm[norm(code)]) > 1

    paper_codes = set()
    for p in PAPER_TEST_FILES:
        paper_codes.update(c.strip() for c in json.load(open(p))["decompcode"])
    for item, meta in rows:
        meta["in_paper_test"] = item["state"] in paper_codes
        meta["ambiguous"] = is_ambiguous(item["state"])

    forced = [x for x in rows if x[1]["in_paper_test"]]
    rest = [x for x in rows if not x[1]["in_paper_test"]]
    random.Random(SEED).shuffle(rest)
    n_test, n_val = round(TEST_FRAC * len(rows)), round(VAL_FRAC * len(rows))
    n_fill = max(0, n_test - len(forced))
    test, val, train = forced + rest[:n_fill], rest[n_fill:n_fill + n_val], rest[n_fill + n_val:]
    random.Random(SEED).shuffle(test)

    OUT.mkdir(parents=True, exist_ok=True)
    for stale in OUT.glob("*"):
        stale.unlink()
    stats = collections.OrderedDict(classification_rows=len(rows), paper_test_rows_forced=len(forced))
    for name, items in (("train", train), ("val", val), ("test", test)):
        stats[name] = write(name, items)

    paper_instruction = instructions.most_common(1)[0][0]
    stats["paper_instruction"] = paper_instruction
    by_code = {item["state"]: meta for item, meta in rows}
    for key, fname in PAPER_SETS.items():
        d = json.load(open(PAPER / fname))
        items = []
        for c, gt in zip(d["decompcode"], d["gt"]):
            c, gt = c.strip(), gt.strip()
            assert gt in CWE_TITLES, (fname, gt)
            src = by_code.get(c, {"csv_row": "", "function": "", "compiler_options": "", "file": ""})
            meta = {**src, "gold": gt, "in_paper_test": True, "ambiguous": is_ambiguous(c)}
            items.append((decision(c, paper_instruction, gt), meta))
        stats[f"paper_test_{key}"] = write(f"paper_test_{key}", items)

    # Checks: no paper test input in train/val; every row used once.
    train_val_codes = {item["state"] for item, _ in train + val}
    assert not (paper_codes & train_val_codes), "paper test input in train/val"
    assert len({m["csv_row"] for _, m in train + val + test}) == len(rows)
    norm_train = {norm(item["state"]) for item, _ in train}
    stats["test_inputs_near_identical_to_train"] = round(
        sum(norm(item["state"]) in norm_train for item, _ in test) / len(test), 3)

    (OUT / "summary.json").write_text(json.dumps(stats, indent=2))
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
