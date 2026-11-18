"""Before/after experiment: Qwen3.5-0.8B decision model on the DeBinVul yes/no task
(default) or the 40-class CWE classification task (--task cwe --data data/processed_cwe).

Steps (same as the Unsloth guide, plus the paper's metrics):
  1. load the base model + LoRA (fresh decision head)
  2. BEFORE: score every test set
  3. train on train.jsonl (val.jsonl as eval set)
  4. calibrate on val.jsonl
  5. AFTER: score every test set again
  6. save adapters, merged model, metrics and per-row predictions

Test sets: our test split (4,512) and the paper's five 200-sample sets. Every metric is
reported on the full set and on the unambiguous subset (meta column `ambiguous` == False).

Runs on CUDA (Modal) or MLX (this Mac, for quick checks with --limit).
  .venv/bin/python scripts/experiment.py --out runs/local_check --limit 40 --max-steps 3
"""

import argparse
import csv
import json
import math
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUESTION = "vulnerable"  # set from --task in main(): "vulnerable" (yes/no) or "cwe" (40-way choice)
TASK = "yesno"
TEST_SETS = ["test", "paper_test_all", "paper_test_arm", "paper_test_mips", "paper_test_x64", "paper_test_x86"]


# ---------- data ----------

def read_split(data_dir: Path, name: str, limit: int | None = None):
    rows = [json.loads(l) for l in open(data_dir / f"{name}.jsonl", encoding="utf-8")]
    meta = list(csv.DictReader(open(data_dir / f"{name}_meta.csv", encoding="utf-8")))
    assert len(rows) == len(meta), name
    if limit:
        rows, meta = rows[:limit], meta[:limit]
    return rows, meta


def length_grouped(items: list, batch: int, epochs: int, seed: int = 3407) -> list:
    """Order items so each batch holds rows of similar length (the collator pads to the longest).

    Per epoch: shuffle, drop the < batch leftover rows (like drop_last, so batches stay aligned),
    sort by length inside chunks of 64 batches, cut into batches, shuffle the batch order.
    Epochs are concatenated with different seeds; train with a sequential sampler.
    """
    import random

    out = []
    for e in range(epochs):
        rng = random.Random(seed + e)
        order = items[:]
        rng.shuffle(order)
        order = order[: len(order) - len(order) % batch]
        chunk = batch * 64
        batches = []
        for i in range(0, len(order), chunk):
            part = sorted(order[i:i + chunk], key=lambda it: len(it["input_ids"]))
            batches += [part[j:j + batch] for j in range(0, len(part), batch)]
        rng.shuffle(batches)
        out += [it for b in batches for it in b]
    return out


# ---------- metrics (paper: src/eval_identification.py, pos_label = YES) ----------

def binary_metrics(gold: list[bool], prob_yes: list[float]) -> dict:
    n = len(gold)
    if n == 0:
        return {"n": 0}
    pred = [p >= 0.5 for p in prob_yes]
    tp = sum(g and p for g, p in zip(gold, pred))
    tn = sum((not g) and (not p) for g, p in zip(gold, pred))
    fp = sum((not g) and p for g, p in zip(gold, pred))
    fn = sum(g and (not p) for g, p in zip(gold, pred))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    n_yes, n_no = tp + fn, tn + fp
    # ROC-AUC via rank statistic (ties count half)
    pos = [p for g, p in zip(gold, prob_yes) if g]
    neg = [p for g, p in zip(gold, prob_yes) if not g]
    auc = None
    if pos and neg:
        order = sorted((p, g) for p, g in zip(prob_yes, gold))
        ranks, i = {}, 0
        rank_sum = 0.0
        while i < len(order):
            j = i
            while j < len(order) and order[j][0] == order[i][0]:
                j += 1
            avg = (i + 1 + j) / 2
            rank_sum += avg * sum(1 for k in range(i, j) if order[k][1])
            i = j
        auc = (rank_sum - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))
    # ECE over the predicted class's confidence, 10 equal-width bins
    conf = [max(p, 1 - p) for p in prob_yes]
    correct = [g == p for g, p in zip(gold, pred)]
    ece = 0.0
    for b in range(10):
        lo, hi = 0.5 + b * 0.05, 0.5 + (b + 1) * 0.05
        idx = [k for k, c in enumerate(conf) if lo <= c < hi or (b == 9 and c == 1.0)]
        if idx:
            ece += len(idx) / n * abs(sum(correct[k] for k in idx) / len(idx) - sum(conf[k] for k in idx) / len(idx))
    logloss = -sum(math.log(max(1e-12, p if g else 1 - p)) for g, p in zip(gold, prob_yes)) / n
    return {
        "n": n, "n_yes": n_yes, "n_no": n_no,
        "accuracy": (tp + tn) / n, "precision": precision, "recall": recall, "f1": f1,
        "acc_yes": tp / n_yes if n_yes else None,   # paper's Acc.V
        "acc_no": tn / n_no if n_no else None,      # paper's Acc.B
        "auc": auc, "ece": ece, "log_loss": logloss,
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
    }


def multiclass_metrics(gold: list[str], probs: list[dict]) -> dict:
    """CWE task. Paper (Table 3) reports F1 without saying how it averages; its numbers match the
    class-size-weighted F1 of its result files, so we report weighted and macro F1 plus accuracy."""
    n = len(gold)
    if n == 0:
        return {"n": 0}
    pred = [max(p, key=p.get) for p in probs]
    labels = sorted(set(gold))
    per_class = {}
    for c in labels:
        tp = sum(g == c and q == c for g, q in zip(gold, pred))
        fp = sum(g != c and q == c for g, q in zip(gold, pred))
        fn = sum(g == c and q != c for g, q in zip(gold, pred))
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        per_class[c] = {"n": tp + fn, "precision": prec, "recall": rec,
                        "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0}
    weights = [per_class[c]["n"] / n for c in labels]
    conf = [p[q] for p, q in zip(probs, pred)]
    correct = [g == q for g, q in zip(gold, pred)]
    bins = [[] for _ in range(10)]
    for c_, ok in zip(conf, correct):
        bins[min(9, int(c_ * 10))].append((c_, ok))
    ece = sum(len(b) / n * abs(sum(x for x, _ in b) / len(b) - sum(o for _, o in b) / len(b)) for b in bins if b)
    top3 = sum(g in sorted(p, key=p.get, reverse=True)[:3] for g, p in zip(gold, probs)) / n
    logloss = -sum(math.log(max(p.get(g, 0.0), 1e-12)) for g, p in zip(gold, probs)) / n
    return {
        "n": n, "classes": len(labels), "accuracy": sum(correct) / n, "top3_accuracy": top3,
        "macro_f1": sum(per_class[c]["f1"] for c in labels) / len(labels),
        "weighted_f1": sum(w * per_class[c]["f1"] for w, c in zip(weights, labels)),
        "macro_precision": sum(per_class[c]["precision"] for c in labels) / len(labels),
        "macro_recall": sum(per_class[c]["recall"] for c in labels) / len(labels),
        "ece": ece, "log_loss": logloss, "per_class": per_class,
    }


def score_cwe(FastDecisionModel, model, tokenizer, rows, meta, tag, out_dir, set_name) -> dict:
    t0 = time.time()
    probs = []
    for r in rows:
        ans = FastDecisionModel.predict(model, tokenizer, r["state"], r["questions"])[QUESTION]
        probs.append({k: float(v) for k, v in ans["probabilities"].items()})
    gold = [r["gold"][QUESTION] for r in rows]
    amb = [m["ambiguous"] == "True" for m in meta]
    with open(out_dir / f"predictions_{tag}_{set_name}.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["csv_row", "gold", "pred", "prob_pred", "prob_gold", "top3", "ambiguous", "compiler_options"])
        for m, g, p, a in zip(meta, gold, probs, amb):
            top = sorted(p, key=p.get, reverse=True)
            w.writerow([m["csv_row"], g, top[0], round(p[top[0]], 6), round(p.get(g, 0.0), 6),
                        "|".join(top[:3]), a, m["compiler_options"]])
    full = multiclass_metrics(gold, probs)
    clean = multiclass_metrics([g for g, a in zip(gold, amb) if not a], [p for p, a in zip(probs, amb) if not a])
    print(f"  [{tag}] {set_name:16s} full acc={full['accuracy']:.3f} wF1={full['weighted_f1']:.3f} "
          f"mF1={full['macro_f1']:.3f} | unambiguous acc={clean.get('accuracy', 0):.3f} "
          f"wF1={clean.get('weighted_f1', 0):.3f}  ({time.time() - t0:.0f}s)", flush=True)
    return {"full": full, "unambiguous": clean}


def score(FastDecisionModel, model, tokenizer, rows, meta, tag: str, out_dir: Path, set_name: str) -> dict:
    if TASK == "cwe":
        return score_cwe(FastDecisionModel, model, tokenizer, rows, meta, tag, out_dir, set_name)
    t0 = time.time()
    prob_yes = []
    for r in rows:
        ans = FastDecisionModel.predict(model, tokenizer, r["state"], r["questions"])[QUESTION]
        prob_yes.append(float(ans["probabilities"]["true"]))
    gold = [r["gold"][QUESTION] for r in rows]
    amb = [m["ambiguous"] == "True" for m in meta]
    with open(out_dir / f"predictions_{tag}_{set_name}.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["csv_row", "gold", "prob_yes", "pred", "ambiguous", "compiler_options"])
        for m, g, p, a in zip(meta, gold, prob_yes, amb):
            w.writerow([m["csv_row"], g, round(p, 6), p >= 0.5, a, m["compiler_options"]])
    full = binary_metrics(gold, prob_yes)
    clean = binary_metrics([g for g, a in zip(gold, amb) if not a], [p for p, a in zip(prob_yes, amb) if not a])
    print(f"  [{tag}] {set_name:16s} full acc={full['accuracy']:.3f} f1={full['f1']:.3f} auc={full['auc']}"
          f" | unambiguous acc={clean.get('accuracy', 0):.3f} f1={clean.get('f1', 0):.3f}"
          f"  ({time.time() - t0:.0f}s)", flush=True)
    return {"full": full, "unambiguous": clean}


def score_all(FastDecisionModel, model, tokenizer, sets, tag, out_dir) -> dict:
    FastDecisionModel.for_inference(model)
    results = {}
    for name, (rows, meta, items) in sets.items():
        res = score(FastDecisionModel, model, tokenizer, rows, meta, tag, out_dir, name)
        # The guide's own evaluation (accuracy, ece, loss) on the full set, for comparability.
        res["unsloth_evaluate"] = FastDecisionModel.evaluate(model, tokenizer, items)
        results[name] = res
    return results


# ---------- main ----------

def main(argv=None) -> dict:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="unsloth/Qwen3.5-0.8B")
    ap.add_argument("--data", default=str(ROOT / "data" / "processed"))
    ap.add_argument("--out", default=str(ROOT / "runs" / "qwen0.8b"))
    ap.add_argument("--epochs", type=float, default=2)
    ap.add_argument("--max-steps", type=int, default=-1)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--batch", type=int, default=8)
    ap.add_argument("--grad-accum", type=int, default=1)
    ap.add_argument("--rank", type=int, default=16)
    ap.add_argument("--max-seq-length", type=int, default=2048)
    ap.add_argument("--limit", type=int, default=None, help="use only N rows per split (quick checks)")
    ap.add_argument("--no-group-by-length", action="store_true",
                    help="batch rows in random order (default groups similar lengths to cut padding)")
    ap.add_argument("--skip-before", action="store_true")
    ap.add_argument("--train-only", action="store_true", help="skip all test-set scoring (speed checks)")
    ap.add_argument("--no-merged", action="store_true", help="skip saving the merged 16-bit model")
    ap.add_argument("--task", choices=["yesno", "cwe"], default="yesno",
                    help="yesno: data/processed, field 'vulnerable'; cwe: data/processed_cwe, field 'cwe'")
    args = ap.parse_args(argv)
    global QUESTION, TASK
    TASK, QUESTION = args.task, {"yesno": "vulnerable", "cwe": "cwe"}[args.task]

    data, out = Path(args.data), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "config.json").write_text(json.dumps(vars(args), indent=2))

    from unsloth import DecisionTrainer, FastDecisionModel  # must come before transformers
    from transformers import TrainingArguments

    t_start = time.time()
    model, tokenizer = FastDecisionModel.from_pretrained(args.model, max_seq_length=args.max_seq_length)
    model = FastDecisionModel.get_peft_model(model, r=args.rank, lora_alpha=args.rank, lora_dropout=0)

    def build(name):
        rows, meta = read_split(data, name, args.limit)
        items, report = FastDecisionModel.build_dataset(rows, tokenizer, model)
        print(f"[build] {name}: {report}", flush=True)
        return rows, meta, items

    train_rows, _, train_items = build("train")
    _, _, val_items = build("val")
    test_sets = {} if args.train_only else {name: build(name) for name in TEST_SETS}

    results = {"config": vars(args)}
    if not (args.skip_before or args.train_only):
        print("[before]", flush=True)
        results["before"] = score_all(FastDecisionModel, model, tokenizer, test_sets, "before", out)
        (out / "results.json").write_text(json.dumps(results, indent=2))

    FastDecisionModel.for_training(model)
    rows_per_step = args.batch * args.grad_accum
    steps_per_epoch = max(1, len(train_items) // rows_per_step)
    if args.no_group_by_length:
        train_data, epochs, sampling, eval_kw = train_items, args.epochs, "random", {"eval_strategy": "epoch"}
    else:
        # Epochs are pre-ordered into one pass, so evaluate every `steps_per_epoch` steps instead.
        n_epochs = max(1, round(args.epochs))
        train_data = length_grouped(train_items, rows_per_step, n_epochs)
        epochs, sampling = 1, "sequential"
        eval_kw = {"eval_strategy": "steps", "eval_steps": steps_per_epoch}
    targs = TrainingArguments(
        output_dir=str(out / "checkpoints"),
        per_device_train_batch_size=args.batch,
        gradient_accumulation_steps=args.grad_accum,
        warmup_steps=10,
        num_train_epochs=epochs,
        max_steps=args.max_steps,
        learning_rate=args.lr,
        lr_scheduler_type="cosine",
        weight_decay=0.01,
        logging_steps=10,
        train_sampling_strategy=sampling,
        **eval_kw,
        save_strategy="no",
        seed=3407,
        report_to="none",
    )
    from transformers import TrainerCallback

    class StepTimer(TrainerCallback):
        """Adds seconds per step since the previous log line, to see speed once compiling settles."""

        def __init__(self):
            self.t, self.step = None, 0

        def on_train_begin(self, args, state, control, **kw):
            self.t, self.step = time.time(), 0

        def on_log(self, args, state, control, logs=None, **kw):
            if logs is not None and "loss" in logs and state.global_step > self.step:
                logs["sec_per_step"] = round((time.time() - self.t) / (state.global_step - self.step), 2)
                self.t, self.step = time.time(), state.global_step

    trainer = DecisionTrainer(model=model, args=targs, train_dataset=train_data,
                              eval_dataset=val_items, tokenizer=tokenizer, callbacks=[StepTimer()])
    t0 = time.time()
    train_out = trainer.train()
    results["train_seconds"] = time.time() - t0
    results["train_output"] = str(train_out)
    log_history = getattr(getattr(trainer, "state", None), "log_history", None)
    if log_history:
        (out / "log_history.json").write_text(json.dumps(log_history, indent=2, default=str))
    print(f"[train] done in {results['train_seconds'] / 60:.1f} min", flush=True)

    results["calibration_val"] = FastDecisionModel.calibrate(model, tokenizer, val_items)
    print(f"[calibrate] {results['calibration_val']}", flush=True)
    if args.train_only:
        (out / "results.json").write_text(json.dumps(results, indent=2))
        print("[done] train-only check", flush=True)
        return results

    print("[after]", flush=True)
    results["after"] = score_all(FastDecisionModel, model, tokenizer, test_sets, "after", out)
    results["total_seconds"] = time.time() - t_start
    (out / "results.json").write_text(json.dumps(results, indent=2))

    model.save_pretrained(str(out / "adapters"))
    tokenizer.save_pretrained(str(out / "adapters"))
    if not args.no_merged:
        model.save_pretrained_merged(str(out / "merged"), tokenizer)
    print(f"[done] {results['total_seconds'] / 60:.1f} min total -> {out}", flush=True)
    return results


if __name__ == "__main__":
    main()
