"""Smoke test: does Unsloth decision training run on this Mac, and how fast?

Loads Qwen3.5-0.8B, builds a small slice of our data, evaluates, trains a few steps, evaluates
again, and estimates the time for a full run. Uses the Unsloth guide's settings (LoRA r=16,
batch 2 x grad-accum 4).

Run: .venv/bin/python scripts/smoke_test.py [--steps 20] [--train-rows 400] [--eval-rows 200]
"""

import argparse
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "processed"


def read_jsonl(path: Path, n: int) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            rows.append(json.loads(line))
            if len(rows) >= n:
                break
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="unsloth/Qwen3.5-0.8B")
    ap.add_argument("--steps", type=int, default=20)
    ap.add_argument("--train-rows", type=int, default=400)
    ap.add_argument("--eval-rows", type=int, default=200)
    ap.add_argument("--max-seq-length", type=int, default=2048)
    ap.add_argument("--lr", type=float, default=2e-4)
    args = ap.parse_args()

    from transformers import TrainingArguments
    from unsloth import DecisionTrainer, FastDecisionModel

    t0 = time.time()
    model, tokenizer = FastDecisionModel.from_pretrained(args.model, max_seq_length=args.max_seq_length)
    model = FastDecisionModel.get_peft_model(model, r=16, lora_alpha=16, lora_dropout=0)
    print(f"[load] {time.time() - t0:.0f}s")

    train_rows = read_jsonl(DATA / "train.jsonl", args.train_rows)
    eval_rows = read_jsonl(DATA / "val.jsonl", args.eval_rows)
    train_items, train_report = FastDecisionModel.build_dataset(train_rows, tokenizer, model)
    eval_items, eval_report = FastDecisionModel.build_dataset(eval_rows, tokenizer, model)
    print("[build] train", train_report, " eval", eval_report)
    lengths = sorted(len(it["input_ids"]) for it in train_items)
    print(f"[build] tokens per item: median {lengths[len(lengths) // 2]}, max {lengths[-1]}, "
          f"mean {sum(lengths) / len(lengths):.0f}")

    t0 = time.time()
    before = FastDecisionModel.evaluate(model, tokenizer, eval_items)
    t_eval = time.time() - t0
    print(f"[before] {before}  ({t_eval:.0f}s for {len(eval_items)} items)")

    targs = TrainingArguments(
        output_dir=str(ROOT / "runs" / "smoke"),
        per_device_train_batch_size=2,
        gradient_accumulation_steps=4,
        warmup_steps=2,
        max_steps=args.steps,
        learning_rate=args.lr,
        lr_scheduler_type="cosine",
        weight_decay=0.01,
        logging_steps=5,
        save_strategy="no",
        seed=3407,
        report_to="none",
    )
    trainer = DecisionTrainer(model=model, args=targs, train_dataset=train_items, tokenizer=tokenizer)
    t0 = time.time()
    trainer.train()
    t_train = time.time() - t0
    per_step = t_train / args.steps
    print(f"[train] {args.steps} steps in {t_train:.0f}s = {per_step:.1f}s/step "
          f"({8 / per_step:.1f} rows/s)")

    after = FastDecisionModel.evaluate(model, tokenizer, eval_items)
    print(f"[after] {after}")

    n_train = sum(1 for _ in open(DATA / "train.jsonl"))
    full_steps = n_train * 2 // 8
    print(f"[estimate] full run: {n_train} rows x 2 epochs = {full_steps} steps "
          f"~ {full_steps * per_step / 3600:.1f} h; 1 epoch ~ {full_steps * per_step / 7200:.1f} h; "
          f"evaluating 4,512 test rows ~ {t_eval / len(eval_items) * 4512 / 60:.0f} min")


if __name__ == "__main__":
    main()
