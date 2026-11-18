"""Score the trained model on the paper's Table 2 test inputs (result_X86_50k_* files).

All four Table 2 models with result files were tested on the same 200 x86 inputs (CodeGen2 on 174 of
them). These come from a different build of DeBinVul (different random func_ hashes), so none matches
the released CSV exactly. After normalising hashes and whitespace, many match inputs in our splits,
most of them in our training split. We report three groups:
  all     - all 200 inputs
  unseen  - inputs whose normalised code is in none of our splits (never seen by our model)
  seen    - inputs that are in our training split
and score the paper's models on the same groups from their released predictions.

The instruction is PAPER_INSTRUCTION (the result files do not record the one they used).

Control: also re-scores paper_test_x86, whose result from the full run is known (acc 0.895), to
check that loading the saved model reproduces it.

Run: .venv/bin/python scripts/score_table2.py [--model runs/modal/qwen0.8b_full/merged]
"""

import argparse
import csv
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from experiment import QUESTION, binary_metrics, read_split  # noqa: E402
from prepare_dataset import PAPER_INSTRUCTION, decision, norm  # noqa: E402

PAPER = ROOT / "data" / "debinvul" / "paper_results"
MODELS = {
    "Llama 3": "result_X86_50k_LLAMA3_200_samples_x86_identification.json",
    "Mistral": "result_X86_50k_MISTRAL_200_samples_x86_identification.json",
    "CodeGen2": "result_X86_50k_codegen2_200_samples_x86_identification_modified.json",
    "StarCoder2": "result_X86_50k_starcoder2_v3_200_samples_x86_identification.json",
}


def load_inputs():
    seen = {}
    for s in ("train", "val", "test"):
        for line in open(ROOT / "data" / "processed" / f"{s}.jsonl", encoding="utf-8"):
            r = json.loads(line)
            seen.setdefault(norm(r["state"]), set()).add(s)
    d = json.load(open(PAPER / MODELS["Llama 3"]))
    rows = []
    for i, (code, gt) in enumerate(zip(d["decompcode"], d["gt"])):
        splits = seen.get(norm(code.strip()), set())
        group = "seen" if "train" in splits else ("unseen" if not splits else "other")
        rows.append({"i": i, "code": code.strip(), "gold": gt == "YES", "group": group,
                     "splits": "|".join(sorted(splits))})
    return rows


def metrics(gold, pred_prob):
    m = binary_metrics(gold, pred_prob)
    return {k: m.get(k) for k in ("n", "accuracy", "precision", "recall", "f1", "acc_yes", "acc_no", "auc")}


def paper_scores(rows):
    by_norm = {norm(r["code"]): r for r in rows}
    out = {}
    for name, fname in MODELS.items():
        d = json.load(open(PAPER / fname))
        res = {}
        pairs = []
        for code, p, g in zip(d["decompcode"], d["pred"], d["gt"]):
            r = by_norm[norm(code.strip())]
            pairs.append((r["group"], "yes" in p.lower(), g == "YES"))
        for grp in ("all", "unseen", "seen"):
            sel = [(p, g) for gr, p, g in pairs if grp == "all" or gr == grp]
            # hard predictions: AUC is not meaningful, binary_metrics still gives the rest
            res[grp] = metrics([g for _, g in sel], [1.0 if p else 0.0 for p, _ in sel])
            res[grp]["auc"] = None
        out[name] = res
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=str(ROOT / "runs" / "modal" / "qwen0.8b_full" / "merged"))
    ap.add_argument("--out", default=str(ROOT / "runs" / "table2"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    rows = load_inputs()
    groups = {g: sum(r["group"] == g for r in rows) for g in ("unseen", "seen", "other")}
    print("[groups]", groups, flush=True)

    from unsloth import FastDecisionModel

    model, tokenizer = FastDecisionModel.from_pretrained(args.model, max_seq_length=2048)
    FastDecisionModel.for_inference(model)

    def predict(state, questions):
        return float(FastDecisionModel.predict(model, tokenizer, state, questions)[QUESTION]
                     ["probabilities"]["true"])

    # Control: reproduce the full run's paper_test_x86 score.
    ctrl_rows, _ = read_split(ROOT / "data" / "processed", "paper_test_x86")
    t0 = time.time()
    ctrl = metrics([r["gold"][QUESTION] for r in ctrl_rows], [predict(r["state"], r["questions"]) for r in ctrl_rows])
    print(f"[control] paper_test_x86 acc={ctrl['accuracy']:.3f} f1={ctrl['f1']:.3f} "
          f"(full run: 0.895 / 0.917)  {time.time() - t0:.0f}s", flush=True)

    t0 = time.time()
    for r in rows:
        dec = decision(r["code"], PAPER_INSTRUCTION, r["gold"])
        r["prob_yes"] = predict(dec["state"], dec["questions"])
    secs = time.time() - t0
    print(f"[table2] scored {len(rows)} in {secs:.0f}s", flush=True)

    with open(out / "predictions_table2_x86.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["i", "gold", "prob_yes", "pred", "group", "our_splits"])
        for r in rows:
            w.writerow([r["i"], r["gold"], round(r["prob_yes"], 6), r["prob_yes"] >= 0.5, r["group"], r["splits"]])

    ours = {}
    for grp in ("all", "unseen", "seen"):
        sel = [r for r in rows if grp == "all" or r["group"] == grp]
        ours[grp] = metrics([r["gold"] for r in sel], [r["prob_yes"] for r in sel])
    results = {"groups": groups, "control_paper_test_x86": ctrl, "ours": ours,
               "paper": paper_scores(rows), "seconds": secs, "model": args.model}
    (out / "results.json").write_text(json.dumps(results, indent=2))

    print(f"\n{'model':12s} {'group':7s} {'n':>4s} {'acc':>6s} {'f1':>6s} {'acc_yes':>7s} {'acc_no':>6s}")
    table = [("Ours (0.8B)", ours)] + list(results["paper"].items())
    for grp in ("all", "unseen", "seen"):
        for name, res in table:
            m = res[grp]
            print(f"{name:12s} {grp:7s} {m['n']:4d} {m['accuracy']:6.3f} {m['f1']:6.3f} "
                  f"{m['acc_yes']:7.3f} {m['acc_no']:6.3f}")


if __name__ == "__main__":
    main()
