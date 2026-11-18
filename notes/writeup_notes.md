# Write-up notes: DeBinVul yes/no dataset

Notes for the methods and limitations sections. Numbers come from `scripts/prepare_dataset.py`,
`scripts/verify_dataset.py` and `data/processed/summary.json`.

## Source

- Paper: Manuel et al., *Enhancing Reverse Engineering: Investigating and Benchmarking Large Language
  Models for Vulnerability Analysis in Decompiled Binaries*, arXiv:2411.04981 (Nov 2024).
- Data: `DeBinVul.zip` → `QA4BinVul.csv` from
  https://github.com/SecureAIAutonomyLab/vuln-decompiled-summarization (last pushed 2024-08-20).
  The anonymous artifact link in the paper (anonymous.4open.science/r/vuln-decompiled-summarization-8017)
  has expired. **The repository has no license.**
- 150,872 rows, 4 tasks. We use only the 45,119 `Identification` (yes/no) rows:
  14,981 YES / 30,138 NO.

## What we did (and did not) change

- **Content is unchanged.** For each Identification row:
  - input (`state`) = the code exactly as it appears in the paper's own prompt, i.e. the
    `stripped_decompiled_code` column, whitespace-trimmed (verified identical for all 45,119 rows);
  - question (`instructions`) = the row's own `instruction` (20 phrasings, ~2.3K rows each);
  - answer (`gold`) = the row's YES/NO answer.
- No deduplication, no removal of leaked identifiers, no removal of contradictory rows.
- Only the format changed: Unsloth decision format `{"state", "questions", "gold"}` with one
  `noul` (yes/no) question named `vulnerable`.

## Split

- The paper says 80/10/10 train/val/test over all of DeBinVul, but does not say how, and the split
  itself was never released (`src/train.py` loads a pre-built `DatasetDict` with `optimized` and
  `validation` splits that is not in the repo).
- The paper's result files (`Experiments_results/`) contain the decompiled input of every sample
  they evaluated. Matching these back to the CSV:
  - all `allArchs_*` and `3Archs_*` files match exactly (2,485 distinct rows);
  - `X86_50k_*` and `singlearchx86_*` files match nothing: they come from a different, x86-only
    build of the dataset that is not released.
  - Matched test rows come from all four tasks in roughly equal shares, so the paper's split was
    a **random, row-level split over all 150,872 rows**, and the identification test sets were
    drawn from test rows of any task.
  - The paper's ground truth agrees with the CSV labels on 1,600/1,600 identification answers.
- Our split (seed 3407):
  - the 615 Identification rows known to be in the paper's test set → our test split;
  - the rest split at random, row level, to 80/10/10 of 45,119:
    **train 36,095 (32.7% YES), val 4,512 (31.2% YES), test 4,512 (39.2% YES)**.
  - Test YES share is higher because the forced paper-test rows are ~64% YES.
- We **cannot** reproduce the paper's exact train set; we only know part of its test set.
- Additionally saved: the paper's exact identification test sets (CodeLlama, all-architectures
  model) as `paper_test_{all,arm,mips,x64,x86}.jsonl`, 200 samples each, 62–66% YES, with the
  paper's ground truth. Their instruction is not in the result files, so we use the dataset's most
  common identification instruction. Use these for a like-for-like comparison with the paper's
  reported identification scores.

## Known issues to report (kept as in the paper)

1. **Label leakage through un-stripped names.** The paper's stripping (`scripts/strip_dataset.py`)
   only renames function definitions and direct calls. Globals and some static helpers keep
   their Juliet names, e.g. `goodG2BData`, `badStatic`, `CWE122_…_goodG2B1Source`, which reveal
   the answer. Affected rows (names outside Ghidra comments): train 4,779 (13.2%), val 613 (13.6%),
   test 551 (12.2%). They lean heavily NO (train: 542 YES of 4,779, 11% vs 33% overall), since
   most leaked names are `good*` helpers, so a model can shortcut on them.
2. **Contradictory rows.** Some inputs are identical (ignoring hashed names) but appear with both
   answers, mostly empty `return;` bodies and good/bad pairs that compile to the same code at -O3:
   471 distinct inputs, 4,303 rows within the yes/no task alone. No model can get all of these right,
   which caps attainable accuracy.
   - Why: different source functions (a "bad" and a "good" one) become identical after compilation
     and decompilation: (a) 994 rows decompile to an empty `return;` body (941 NO, 53 YES) although
     their source has code, e.g. a memory-leak sink whose "flaw" is a missing `free()`; (b) Ghidra
     truncates control flow ("Bad instruction - Truncating control flow here"), cutting off the
     part that differed (largest such group: 138 rows, 60 YES / 78 NO); (c) the difference is
     folded away by the compiler.
   - The paper does not address this. Its cleaning (Appendix E) removes empty methods and
     near-duplicates at the **source** level, before compilation, and labels functions by name
     ("good"/"bad"), never checking that the flaw survives in the decompiled output. The paper
     has no limitations / threats-to-validity section.
   - **What we do:** keep them in training (as the paper did) and flag them with an `ambiguous`
     column in every `*_meta.csv`. An input is ambiguous if the same code (ignoring the random
     `func_` hash names and whitespace) appears anywhere in the 150,872-row CSV, any task, both as
     vulnerable and as non-vulnerable. Counts: train 4,046, val 510, **test 485** (of 4,512);
     paper test sets: all 20, arm 21, mips 8, x64 26, x86 27 (of 200 each).
   - **Reporting:** every metric is given twice: on the full test set (comparable with the paper)
     and on the unambiguous subset (`ambiguous == False`; test 4,027 rows), where the answer is
     actually determinable from the input.
3. **Train/test overlap from the row-level split.** The same source function compiled with another
   compiler or optimization level, and the good/bad twin from the same Juliet test case, often sit
   in train while a variant is in test. Several compiler settings also produce identical code
   (e.g. `gcc` and `gcc -m64` both target x86-64). Of our test rows:
   - 48.1% (2,172) are identical to a train input apart from the random hashed names;
   - 86.5% (3,904) have the same source function in train under another compiler setting;
   - 100% share a Juliet test-case group with train.
   (val: 49.4% / 86.9% / 100%.) Test scores therefore largely measure recall of seen functions.
   This matches the paper's setup; a group-level split would be the stricter alternative
   (we tried one earlier: 470 test-case groups, 21.4K/2.2K/2.4K rows after dedup).
4. **Synthetic data only.** Every row comes from the muVulDeePecker copy of the Juliet/SARD test
   suite. The NVD and real-world-repository data described in the paper are not in this release.
   Results measure learning of Juliet patterns, not real-world vulnerability detection.
5. **Class balance.** The Identification rows are about 1:2 YES:NO; "always NO" gets 67% accuracy on
   train/val and 60.8% on our test split. The paper's 200-sample test sets are the other way round
   (62–66% YES), so "always YES" gets 62–66% there. Report precision/recall/F1 on YES and accuracy
   per class (the paper's Acc.V / Acc.B), not accuracy alone.
6. **Paper metrics** (`src/eval_identification.py`): accuracy, precision, recall, F1 with
   `pos_label="YES"`, plus accuracy on YES-only and NO-only ground truth.

## Results: Qwen3.5-0.8B decision model (run `qwen0.8b_full`, 2026-11-18)

Files: `runs/modal/qwen0.8b_full/` (`results.json`, `predictions_{before,after}_*.csv`, `adapters/`, `merged/`).

**Setup.** `unsloth/Qwen3.5-0.8B` via `FastDecisionModel`, one yes/no (`noul`) field `vulnerable`; state = the
paper's stripped decompiled code, instruction = the row's own DeBinVul instruction (paper sets: the most
common instruction). LoRA r=16, lr 2e-4 cosine, 10 warmup steps, weight decay 0.01, batch 8, 2 epochs
(9,022 steps, length-grouped batches, leftovers dropped per epoch), max length 2,048 tokens (922 of 36,095
training rows truncated), seed 3407. One L40S on Modal: 61 min training, 86 min total. Final train loss
0.288. Calibrated on val after training (val acc 0.928, ECE 0.014). Threshold P(YES) ≥ 0.5.

**Input format differs from the paper.** The paper fine-tuned generative models on
`<s>[INST] {instruction} Code: {code} [/INST]` → `YES`/`NO`. We use the same instruction and code inside
Unsloth's fixed decision template (system message + `STATE:` / `SCHEMA FIELDS:` block, ending in
`JOINT SCHEMA DECISIONS:`), and a decision head scores the options `true`/`false`; no text is generated.

### Our test split

| Model | Rows | n | Acc | Prec | Rec | F1 | Acc.V (YES) | Acc.B (NO) | AUC | ECE |
|---|---|---|---|---|---|---|---|---|---|---|
| Before | full | 4512 | 0.608 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 0.497 | 0.100 |
| Before | unambiguous | 4027 | 0.610 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 0.494 | 0.102 |
| After | full | 4512 | 0.928 | 0.931 | 0.880 | 0.905 | 0.880 | 0.958 | 0.983 | 0.016 |
| After | unambiguous | 4027 | 0.961 | 0.961 | 0.938 | 0.949 | 0.938 | 0.976 | 0.993 | 0.009 |

### The paper's 200-row identification sets (CodeLlama, allArchs)

CodeLlama scores are computed by us from the paper's released `pred`/`gt` files with the paper's metric
definitions (YES = positive class).

| Set | Model | n | Acc | Prec | Rec | F1 | Acc.V (YES) | Acc.B (NO) |
|---|---|---|---|---|---|---|---|---|
| all | Ours, before (full) | 200 | 0.370 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 |
| all | Ours, after (full) | 200 | 0.895 | 0.957 | 0.873 | 0.913 | 0.873 | 0.932 |
| all | Ours, after (unambiguous) | 180 | 0.939 | 0.981 | 0.920 | 0.950 | 0.920 | 0.970 |
| all | Paper CodeLlama | 200 | 0.915 | 0.922 | 0.944 | 0.933 | 0.944 | 0.865 |
| ARM | Ours, before (full) | 200 | 0.380 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 |
| ARM | Ours, after (full) | 200 | 0.910 | 0.965 | 0.887 | 0.924 | 0.887 | 0.947 |
| ARM | Ours, after (unambiguous) | 179 | 0.944 | 0.971 | 0.936 | 0.953 | 0.936 | 0.957 |
| ARM | Paper CodeLlama | 200 | 0.915 | 0.921 | 0.944 | 0.932 | 0.944 | 0.868 |
| mips | Ours, before (full) | 200 | 0.345 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 |
| mips | Ours, after (full) | 200 | 0.880 | 0.973 | 0.840 | 0.902 | 0.840 | 0.957 |
| mips | Ours, after (unambiguous) | 192 | 0.896 | 0.982 | 0.857 | 0.915 | 0.857 | 0.970 |
| mips | Paper CodeLlama | 200 | 0.920 | 0.946 | 0.931 | 0.938 | 0.931 | 0.899 |
| x64 | Ours, before (full) | 200 | 0.345 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 |
| x64 | Ours, after (full) | 200 | 0.905 | 0.975 | 0.878 | 0.924 | 0.878 | 0.957 |
| x64 | Ours, after (unambiguous) | 174 | 0.960 | 0.991 | 0.946 | 0.968 | 0.946 | 0.984 |
| x64 | Paper CodeLlama | 200 | 0.860 | 0.881 | 0.908 | 0.895 | 0.908 | 0.768 |
| x86 | Ours, before (full) | 200 | 0.340 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 |
| x86 | Ours, after (full) | 200 | 0.895 | 0.959 | 0.879 | 0.917 | 0.879 | 0.926 |
| x86 | Ours, after (unambiguous) | 173 | 0.960 | 0.991 | 0.947 | 0.969 | 0.947 | 0.983 |
| x86 | Paper CodeLlama | 200 | 0.910 | 0.932 | 0.932 | 0.932 | 0.932 | 0.868 |

**Reading the results.**
- The untrained model answers NO for every row, so its accuracy equals the NO share (0.608 on our test
  split; 0.34–0.38 on the paper sets, which are mostly YES) and its AUC is about chance (0.34–0.53).
- After training, the 0.8B decision model is roughly level with the paper's fine-tuned CodeLlama on the
  full paper sets: lower on all/ARM/MIPS by 0.5–4 points of accuracy, higher on x64 by 4.5. With 200 rows
  per set, differences of a few points are within noise (one row = 0.5 points).
- Ambiguous inputs (same code appears with both labels; see Known issues) account for much of the
  remaining error: excluding them adds 3.3 points on our test split and 1.6–6.5 points on the paper sets.
  The paper did not exclude them, so the full-set numbers are the like-for-like comparison.
- The two models make opposite trade-offs. Ours misses more vulnerable functions (Acc.V 0.84–0.89,
  Acc.B 0.93–0.96 on the full paper sets), while CodeLlama flags more (Acc.V 0.91–0.94, Acc.B 0.77–0.90).
  Ours has higher precision on every set (0.96–0.98 vs 0.88–0.95). A likely factor: our model is
  calibrated on val (~31% YES) and thresholded at 0.5, while the paper sets are 62–66% YES.
- Probabilities are well calibrated on our test split (ECE 0.016 full, 0.009 unambiguous).
- All caveats above apply: high train/test overlap and Juliet-only data mean these numbers measure fit
  to this benchmark, not real-world detection.

### Comparison with the paper

Like-for-like means the paper's five 200-row CodeLlama sets (allArchs). CodeLlama scores are computed
from the paper's released `pred`/`gt` files, not copied from the paper's printed tables. CodeLlama on the
unambiguous rows is scored on exactly the same rows as ours (the paper sets map 1:1 to our
`paper_test_*_meta.csv`, and the ground truth agrees on every row).

| Set | Ours, all rows (acc / F1) | CodeLlama, all rows | Ours, unambiguous | CodeLlama, unambiguous | n unamb. |
|---|---|---|---|---|---|
| all | 0.895 / 0.913 | 0.915 / 0.933 | 0.939 / 0.950 | 0.933 / 0.947 | 180 |
| ARM | 0.910 / 0.924 | 0.915 / 0.932 | 0.944 / 0.953 | 0.939 / 0.950 | 179 |
| MIPS | 0.880 / 0.902 | 0.920 / 0.938 | 0.896 / 0.915 | 0.922 / 0.940 | 192 |
| x64 | 0.905 / 0.924 | 0.860 / 0.895 | 0.960 / 0.968 | 0.885 / 0.912 | 174 |
| x86 | 0.895 / 0.917 | 0.910 / 0.932 | 0.960 / 0.969 | 0.948 / 0.960 | 173 |
| **Mean** | **0.897 / 0.916** | **0.904 / 0.926** | **0.940 / 0.951** | **0.925 / 0.942** | |

Accuracy on the ambiguous rows only (all five sets together): ours 54/102 = 0.53, CodeLlama
73/102 = 0.72. On our own test split, ours gets 315/485 = 0.65 of ambiguous rows right.

- **All rows:** CodeLlama (smallest release 7B, ~9× our size) is ahead by 0.7 points of accuracy and
  1.0 of F1 on average, i.e. about 7 of 1,000 answers. This is within noise (±~4 points per 200-row set).
- **Unambiguous rows:** the order flips; ours is ahead by 1.5 points of accuracy and 0.9 of F1 on
  average, ahead on four of five sets and behind only on MIPS. Also within noise.
- **Why it flips:** CodeLlama does better on the ambiguous rows (0.72 vs 0.53). These rows are 62–73%
  YES on the paper sets, and CodeLlama leans towards YES while ours leans towards NO (its training and
  calibration data are ~1:2 YES:NO). For an ambiguous input the label is not decidable from the code, so
  doing well there reflects a prior that matches the set's class balance, not better detection.
- **Error profile:** CodeLlama has higher recall (0.91–0.94) and more false alarms (Acc.B 0.77–0.90);
  ours has higher precision (0.96–0.98) and misses more (Acc.V 0.84–0.89). Ours outputs a calibrated
  probability, so its threshold can be moved to trade precision for recall; the paper's generative
  models output only YES/NO.
- **Other models in the paper** (Llama 3, Mistral, CodeGen2, StarCoder2; X86_50k files) score
  0.885–0.914 accuracy and 0.914–0.935 F1, but on x86 sets that do not match rows in the released CSV,
  so they are context only.
- Our own 4,512-row test split has no paper counterpart (the paper's full split was never released).
- **Scope of the unambiguous numbers:** ambiguous rows were removed from evaluation only. The model was
  still trained on the 4,046 ambiguous training rows, as in the paper.

### Model size, compute and the paper's Table 2

Paper setup (arXiv 2411.04981): CodeLlama 7B, CodeGen2 7B, Mistral 7B and Llama 3 8B (Table 9), plus
StarCoder (size not stated). The text is inconsistent in places (it calls Llama 3 "7B" and Mistral "2B").
They trained 4 epochs, lr 2e-5, batch 4, max length 512 tokens for training (32,000 is also mentioned), on
a DGX server with 8× A100, and generated with beam size 1 and temperature 1.0. The paper does not say
whether it fine-tuned fully or with LoRA/QLoRA, and it reports no training or inference time.

| | Paper | Ours |
|---|---|---|
| Parameters | 7–8B | 0.8B (about 9–10× smaller) |
| Weights (16-bit) | about 14–16 GB | 1.7 GB merged |
| Max training length | 512 tokens (as stated) | 2,048 tokens (2.6% of training rows truncated) |
| Hardware | 8× A100 | 1× L40S (Modal) |
| Training time | not reported | 61 min (86 min including all evaluation), about $3 |
| Inference | not reported; generates text | about 0.1 s per function on L40S, one at a time, no batching |

If the 512-token limit is accurate, the paper's models trained on truncated code: our median input is
about 1,000 tokens with the template.

**Table 2 (yes/no task, after fine-tuning on DeBinVul):**

| Model | Size | Acc | Prec | Rec | F1 |
|---|---|---|---|---|---|
| CodeLlama | 7B | 0.85 | 0.89 | 0.86 | 0.87 |
| CodeGen2 | 7B | 0.91 | 0.93 | 0.94 | 0.94 |
| Mistral | 7B | 0.89 | 0.95 | 0.88 | 0.91 |
| StarCoder | ? | 0.89 | 0.91 | 0.93 | 0.92 |
| Llama 3 | 8B | 0.91 | 0.94 | 0.93 | 0.93 |
| Base (untrained) models | | 0.48–0.59 | | | 0.53–0.74 |

Where the Table 2 numbers come from: they match the paper's single-architecture result files
(`result_X86_50k_*`). Recomputed from those files: Llama 3 0.910 / 0.935, Mistral 0.885 / 0.914,
CodeGen2 0.914 / 0.935 (174 rows), StarCoder2 0.890 / 0.919. There is no X86_50k file for CodeLlama.
All four models were tested on the same 200 x86 inputs (69.5% YES; CodeGen2's 174 are a subset).

**These inputs are not a clean test set for our model.** None matches the released CSV exactly, because
the random `func_` hashes differ: they come from a different build of the data. After normalising the
hashes and whitespace:
- 134 of the 200 match an input in our data;
- 122 of those 134 are in our **training** split;
- 133 of the 134 have the same label in our data.

So 61% of Table 2's test inputs were seen by our model during training, and scoring it on them would
overstate our result. Only 66 inputs are unseen by us, which is too few for a precise number (about ±11
points at 95%).

**Comparison as it stands (different test sets, so indicative only):**
- Ours on the paper's allArchs sets (like-for-like with CodeLlama): 0.897 acc / 0.916 F1.
- Ours on our own test split: 0.928 / 0.905 (0.961 / 0.949 unambiguous).
- Table 2 models: 0.85–0.91 acc / 0.87–0.94 F1.
Our 0.8B model is in the same range as the paper's 7–8B models, at about a tenth of the size.

### Our model on the Table 2 test inputs

Script: `scripts/score_table2.py`; outputs in `runs/table2/` (`results.json`, `predictions_table2_x86.csv`).
We scored the saved, calibrated model (`runs/modal/qwen0.8b_full/merged`) locally with MLX on the 200
x86 inputs that Table 2's models were tested on. The instruction is the paper's most common one, since the
result files do not record which one they used. As a check, re-scoring `paper_test_x86` the same way gave
0.900 / 0.921, against 0.895 / 0.917 in the full CUDA run: one answer out of 200 differs, from numerical
differences between the two backends. Scoring took 193 s for 200 inputs (about 1 s per function on an M-series Mac).

Groups, after normalising `func_` hashes and whitespace against our splits:
- **unseen** (66): in none of our splits, so our model never saw them;
- **seen** (122): in our training split;
- 12 more are only in our val/test splits; they count in "all" only.

The paper's models are scored from their released predictions on the same groups.

| Group | Ours 0.8B | Llama 3 8B | Mistral 7B | CodeGen2 7B | StarCoder2 |
|---|---|---|---|---|---|
| all (200; CodeGen2 174) | 0.900 / 0.925 | 0.910 / 0.935 | 0.885 / 0.914 | 0.914 / 0.935 | 0.890 / 0.919 |
| unseen (66; CodeGen2 58) | 0.894 / 0.918 | 0.955 / 0.966 | 0.924 / 0.941 | 0.948 / 0.959 | 0.955 / 0.966 |
| seen (122; CodeGen2 105) | 0.893 / 0.921 | 0.877 / 0.912 | 0.869 / 0.905 | 0.905 / 0.930 | 0.869 / 0.905 |

(accuracy / F1; YES = positive class)

Per class on all 200: ours Acc.V 0.885 / Acc.B 0.934; Llama 3 0.928 / 0.869; Mistral 0.878 / 0.902;
CodeGen2 0.939 / 0.864; StarCoder2 0.892 / 0.885. The same pattern as before: ours makes fewer false
alarms and misses more vulnerable functions.

How to read this:
- **All 200:** ours is mid-table (0.900): above Mistral and StarCoder2, 1 point below Llama 3 and
  1.4 below CodeGen2. That's within noise, but the score is inflated for us, since 61% of the inputs
  were in our training data.
- **Unseen 66 (fair for us, harder to call):** ours is last, 3–6 points behind (7 errors, against 3–5 for the paper's models).
  At n = 66, one answer is 1.5 points and the 95% interval is about ±7–11 points, so the gap is not
  significant. These inputs are probably also not unseen for the paper's models: the paper used a random
  row-level split, so near-copies (same function, other compiler settings) were likely in their training
  data. We can't check this, because their training set is not released.
- **Seen 122:** training on them helped less than expected (0.893). 17 of the 122 have conflicting
  labels in our data (the same code labelled both ways); ours gets 7 of those 17 right and 102 of the
  other 105 right (97%).
- Overall: on Table 2's own test inputs, the 0.8B decision model is roughly level with the paper's
  7–8B generative models, and none of the differences is significant at these sample sizes.

## CWE classification task (multi-class)

Data: `scripts/prepare_cwe.py` → `data/processed_cwe/`. Same rules as the yes/no task: content
unchanged, the input is the code inside the paper's prompt (identical to `stripped_decompiled_code` for
all 15,016 rows), the instruction is the row's own (20 phrasings), and the answer is the CWE ID from the
prompt (matches the `label` column on every row).
- 15,016 rows, all vulnerable, 40 CWE classes, very uneven (CWE-126: 880 rows … CWE-685: 5 rows).
- Split as for yes/no: the 506 Classification rows whose code is in one of the paper's classification
  test files go to test; the rest are split at random by row (seed 3407). Train 12,012 / val 1,502 / test 1,502.
  No paper-test input is in train or val (checked). 51.2% of test inputs are near-identical to a
  training input (normalised `func_` hashes), similar to the yes/no task.
- Paper sets: the five 500-row allArchs CodeLlama classification files (28–29 classes each), with
  the paper's ground truth and the most common Classification instruction.
- Ambiguous: the same normalised code appears in the CSV with more than one label (different CWEs, or
  also labelled not vulnerable). Train 1,870 (16%), test 243, paper sets 38–93 per set.
- Decision field: one `choice` question `cwe` with 40 options, each described by its MITRE CWE title.
  This is part of the template, not the data. The paper's generative models had no option list and
  wrote the ID themselves, so ours is a closed-set classifier and can never output an invalid ID.
- The option list adds about 1,020 tokens to every input (template overhead 1,188 tokens against 164 for
  yes/no). At 2,048 tokens, 19% of inputs would be cut short; at 3,072 only about 1%, so the CWE runs use
  `--max-seq-length 3072`.
- Metrics (`experiment.py --task cwe`): accuracy, top-3 accuracy, macro and weighted F1, macro
  precision/recall, ECE on the top prediction, log loss, per-class P/R/F1. The paper's Table 3 F1
  matches the weighted F1 of its result files.

Paper's results recomputed from the released files (acc / macro-F1 / weighted F1): Llama 3
0.898 / 0.843 / 0.889; CodeGen2 0.882 / 0.858 / 0.877; StarCoder2 0.830 / 0.768 / 0.818; Mistral
0.824 / 0.753 / 0.811 (all X86_50k, 500 rows); CodeLlama allArchs 0.818–0.858 acc, 0.736–0.775
macro-F1, 0.799–0.852 weighted F1 across the five sets. Table 3 (F1): CodeLlama 0.81, Mistral 0.83,
StarCoder 0.84, CodeGen2 0.85, Llama 3 0.90.

### Test run (`cwe_gpu_check`, 2026-11-18; not a result to report)

Modal L40S, `--limit 800` (800 training rows, the first 800 test rows, 500 rows per paper set), 2 epochs =
200 steps, max length 3,072. Training took 5.1 min at about 0.8 s/step (twice the yes/no speed per step,
because inputs are longer); 18.4 min in total.
- Loss 3.66 → about 2.3; val loss 3.13 after epoch 1 → 2.32 after epoch 2 (uniform guessing = ln 40 = 3.69).
- Val accuracy after calibration 0.345, ECE 0.045.
- Before → after accuracy: test 0.015 → 0.381 (weighted F1 0.349, macro-F1 0.190, top-3 0.623,
  ECE 0.035); paper sets 0.002–0.012 → 0.332–0.404 (weighted F1 0.272–0.369).
- 18 of the 34 test classes still have F1 0, and predictions lean towards the large classes (CWE-121, 401,
  126, 427): expected with about 20 examples per class.
- Pipeline confirmed on CUDA: choice field, multi-class metrics, calibration, per-row predictions,
  adapter saving. Merged-model saving was skipped (`--no-merged`) and works as in the yes/no run.

Full run estimate: 12,012 rows × 2 epochs = 3,003 steps ≈ 40 min training, about 1 h in total with
scoring (about $2 on L40S).

### Full CWE run (`cwe_full`, 2026-11-18)

Files: `runs/modal/cwe_full/` (`results.json`, `predictions_{before,after}_*.csv`, `adapters/`, `merged/`).
Same settings as the yes/no run, except `--task cwe --max-seq-length 3072`: LoRA r=16, lr 2e-4 cosine,
batch 8, 2 epochs = 3,003 steps, length-grouped batches, seed 3407. 139 of 12,012 training rows (1.2%)
truncated. Modal L40S: 44.3 min training, 64.7 min in total, about $2.
Validation loss 0.41 after epoch 1 → 0.16 after epoch 2; validation accuracy after calibration 0.946,
ECE 0.015.

**Our test split (1,502 rows, 37 classes):** accuracy 0.011 → **0.941**, weighted F1 0.941,
macro-F1 0.900, top-3 0.990, ECE 0.013. Unambiguous rows (1,259): 0.967 / 0.967 / 0.928.
Weakest classes are the rare ones: CWE-775 (1 test row, F1 0), CWE-467 (8 rows, 0.53), CWE-773
(3 rows, 0.57), CWE-134 (16 rows, 0.73).

**The paper's five 500-row allArchs sets: ours compared with CodeLlama** (CodeLlama recomputed from
the released files, on exactly the same rows; acc / weighted F1 / macro-F1):

| Set | Ours before (acc) | Ours after | CodeLlama | Ours, unambiguous | CodeLlama, unambiguous | n unamb. |
|---|---|---|---|---|---|---|
| all | 0.012 | 0.910 / 0.907 / 0.867 | 0.826 / 0.813 / 0.744 | 0.966 / 0.966 / 0.946 | 0.857 / 0.844 / 0.786 | 414 |
| ARM | 0.004 | 0.920 / 0.921 / 0.904 | 0.818 / 0.799 / 0.736 | 0.961 / 0.962 / 0.939 | 0.845 / 0.826 / 0.763 | 414 |
| MIPS | 0.010 | 0.946 / 0.946 / 0.894 | 0.858 / 0.852 / 0.738 | 0.965 / 0.965 / 0.952 | 0.866 / 0.861 / 0.767 | 462 |
| x64 | 0.002 | 0.940 / 0.942 / 0.895 | 0.846 / 0.835 / 0.741 | 0.978 / 0.979 / 0.950 | 0.866 / 0.855 / 0.762 | 410 |
| x86 | 0.006 | 0.924 / 0.923 / 0.916 | 0.826 / 0.813 / 0.775 | 0.973 / 0.973 / 0.966 | 0.853 / 0.837 / 0.803 | 407 |
| **Mean** | 0.007 | **0.928 / 0.928 / 0.895** | 0.835 / 0.822 / 0.747 | **0.969 / 0.969 / 0.951** | 0.857 / 0.845 / 0.776 | |

Ambiguous rows only (all five sets, 393 rows): ours 279 correct (0.710), CodeLlama 280 (0.712).
Top-3 accuracy on the paper sets: 0.986–0.998. ECE: 0.014–0.036.

How to read this:
- Unlike the yes/no task, this gap is large and consistent: ours is ahead on every set, by 9.3
  points of accuracy, 10.6 of weighted F1 and 14.8 of macro-F1 on average, over 2,500 rows. That is well
  beyond noise (on a 500-row set, the 95% interval is about ±3 points).
- The gain is all on the decidable rows: on ambiguous rows both models get about 71% right, while on
  unambiguous rows ours gets 0.969 against 0.857.
- It isn't from CodeLlama producing malformed answers: only 2 of its 2,500 outputs are not one of the 40
  IDs. Possible reasons, not tested:
  - the closed option list with CWE titles;
  - our longer input limit (3,072 tokens against the paper's stated 512);
  - classification training against generating the ID;
  - the larger macro-F1 gap suggests ours handles the smaller classes better.
- Against Table 3's other models (different, x86-only test sets, so indicative only): Llama 3 0.898 acc /
  0.889 weighted F1, CodeGen2 0.882 / 0.877. Our paper-set means (0.928 / 0.928) are above every Table 3
  F1 (0.81–0.90).
- The yes/no caveats apply here too: about half of our test inputs are near-identical to a training
  input, the data is Juliet-only, and the paper's random split probably had the same overlap.
