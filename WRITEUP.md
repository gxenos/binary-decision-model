# Small Decision Models for Vulnerability Analysis of Decompiled Binaries

**A 0.8B-parameter Unsloth decision model on the DeBinVul benchmark, compared with the paper's 7–8B generative models**

*November 2026*

---

## Abstract

DeBinVul (Manuel et al., arXiv:2411.04981) is a benchmark of decompiled, stripped C functions for
vulnerability analysis. Its authors fine-tuned 7–8B generative LLMs (CodeLlama, CodeGen2, Mistral,
Llama 3, StarCoder) to answer in text. We fine-tune **Qwen3.5-0.8B** as an Unsloth *decision model*
instead: a language-model backbone with a small head that scores a fixed set of answer options, so no
text is generated. We used the paper's two classification tasks without changing their content, and
matched the paper's train/test split as closely as its released files allow.

- **Vulnerability detection (yes/no).** Test accuracy rises from 0.608 (the untrained model answers NO
  to everything) to **0.928**, and F1 from 0 to **0.905**. On the paper's own five test sets, our
  model averages 0.897 accuracy / 0.916 F1, against 0.904 / 0.926 for the paper's fine-tuned
  CodeLlama 7B. That is level within noise, with a model about nine times smaller.
- **CWE classification (40 classes).** Test accuracy rises from 0.011 to **0.941**. On the paper's
  own five test sets, our model averages **0.928 accuracy / 0.928 weighted F1 / 0.895 macro-F1**,
  against 0.835 / 0.822 / 0.747 for CodeLlama on the same rows. That gap of 9–15 points is consistent
  across all five sets and well beyond noise.

We also document problems with the benchmark that affect every result on it, ours and the paper's:
- inputs that appear with both labels (about 10% of the yes/no rows);
- heavy overlap between train and test from a row-level random split;
- leaked identifiers;
- data that is entirely synthetic (Juliet test suite).

We report every metric twice: on the full test set, and on the subset whose label can be decided
from the code.

---

## 1. Introduction

Recovering vulnerability information from stripped binaries is a core reverse-engineering task.
DeBinVul supplies decompiled functions (Ghidra output with function names replaced by random hashes)
for four tasks:
- vulnerability identification (yes/no);
- CWE classification;
- function-name recovery;
- description generation.

The paper fine-tunes 7–8B code LLMs on these tasks, using a generative instruction format.

For the two classification tasks, generation isn't needed: the answer comes from a small, fixed set.
Unsloth's decision models (`FastDecisionModel`) handle exactly this. A language-model backbone reads
a structured prompt, and a small transformer head scores each allowed option, producing a calibrated
probability over valid answers.

We ask three questions:

1. How does a decision model about ten times smaller than the paper's models compare with them on the
   paper's own test sets?
2. How much does the benchmark's own structure (ambiguous inputs, train/test overlap) shape these
   numbers?
3. Does the decision-model approach carry over from yes/no to 40-way CWE classification?

---

## 2. Data

### 2.1 Source

- **Dataset:** `QA4BinVul.csv` from the authors' repository
  (github.com/SecureAIAutonomyLab/vuln-decompiled-summarization). The anonymous artifact link in the
  paper has expired, and the repository has **no license**.
- **Size:** 150,872 rows across four tasks:

| Task | Rows | Used here |
|---|---|---|
| Identification (yes/no) | 45,119 (14,981 YES / 30,138 NO) | yes |
| Classification (CWE) | 15,016 (40 classes) | yes |
| Function name | 45,727 | no (text generation) |
| Description | 45,010 | no (text generation) |

All rows come from the muVulDeePecker copy of the Juliet/SARD C test suite. They were compiled for
x86, x64, ARM and MIPS at several optimisation levels and decompiled with Ghidra. The NVD and
real-world data described in the paper are not in the release.

### 2.2 Conversion: format changes only, content unchanged

We changed the **format** of each row and nothing else:

- **Input (`state`):** the decompiled code exactly as it appears in the paper's own prompt. This is
  identical to the `stripped_decompiled_code` column for every row of both tasks.
- **Question:** the row's own instruction. The dataset has 20 phrasings per task, for example
  *"Evaluate the provided code for vulnerabilities. If you identify any, respond with a single 'YES'…"*.
- **Answer:** the row's own answer, YES/NO or a CWE ID, taken from the prompt. For CWE rows it agrees
  with the `label` column on every row.

We did no deduplication, removed no leaked identifiers, and dropped no contradictory rows. The
issues these cause are kept, as in the paper, and analysed in §2.4.

| Task | Decision field | Options |
|---|---|---|
| Yes/no | `vulnerable`, type `noul` | `true` / `false` |
| CWE | `cwe`, type `choice` | the 40 CWE IDs, each described by its MITRE title |

The CWE titles are part of our template, not of the data. The paper's models were given no option
list and had to write the ID themselves.

### 2.3 Split: matching the paper

The paper states an 80/10/10 split but never released it. Its released result files contain the
decompiled input of every test sample it evaluated, so we matched those back to the CSV:

- **Files that match:** all `allArchs_*` and `3Archs_*` files match exactly (2,485 distinct rows).
  `X86_50k_*` and `singlearchx86_*` match nothing: they come from an x86-only build of the data that
  was not released.
- **How the paper split:** matched test rows come from all four tasks in roughly equal shares. So
  the paper's split was a **random, row-level split over all 150,872 rows**.
- **Ground truth:** the paper's ground truth agrees with the CSV on every matched answer
  (1,600 / 1,600 yes/no answers).

Our split (seed 3407):
- every row the paper is known to have tested on goes to our test split;
- the remaining rows are split at random by row to 80/10/10.

| Task | Train | Val | Test | Forced into test | Paper test sets |
|---|---|---|---|---|---|
| Yes/no | 36,095 (32.7% YES) | 4,512 (31.2%) | 4,512 (39.2%) | 615 | 5 × 200 rows (62–66% YES) |
| CWE | 12,012 | 1,502 | 1,502 | 506 | 5 × 500 rows (28–29 classes each) |

- **The paper's test sets:** the five all-architecture CodeLlama sets (`all`, `ARM`, `MIPS`, `x64`,
  `x86`) are kept as separate test sets, with the paper's own ground truth. They allow a direct
  comparison with the paper's CodeLlama on exactly the same inputs.
- **Instruction on those sets:** the result files don't record which instruction was used, so we use
  the most common one.
- **Leakage check:** no paper test input appears in our train or val split.

### 2.4 Known issues with the benchmark

These issues are part of the benchmark as released and as the paper used it. We keep them, measure
them and report around them.

1. **Ambiguous inputs.** Identical code (once the random `func_` hashes and whitespace are
   normalised) appears with different labels.
   - **Size:** in the yes/no task, 471 distinct inputs cover 4,303 rows.
   - **Causes:**
     - 994 rows decompile to an empty `return;` body even though their source has code, for example
       a memory-leak sink whose flaw is a *missing* `free()`;
     - Ghidra cuts off control flow ("Bad instruction – Truncating control flow here"), removing the
       part that differed;
     - the compiler folds the good and bad versions into the same code.
   - **The paper doesn't address this.** Its cleaning works at the source level, before compilation.
     It labels functions by name (good/bad) and never checks that the flaw survives decompilation.
   - **What we do:** we flag an input as *ambiguous* if its normalised code appears anywhere in the
     CSV with more than one label. For CWE, a different CWE or "not vulnerable" both count.

   | | Train | Test | Paper test sets |
   |---|---|---|---|
   | Yes/no | 4,046 | 485 of 4,512 | 8–27 of 200 |
   | CWE | 1,870 | 243 of 1,502 | 38–93 of 500 |

2. **Train/test overlap.** A random split by row puts the same source function, compiled with
   another compiler setting, on both sides. In the yes/no task:
   - 48% of test inputs are identical to a training input apart from the hashed names;
   - 86.5% have the same source function in train;
   - 100% share a Juliet test case with train.

   For CWE, 51% of test inputs are near-identical to a training input. The paper's split has the same
   property. Scores on this benchmark therefore largely measure recall of functions seen in training.

3. **Leaked identifiers.** The paper's stripping only renames function definitions and direct calls.
   Global variables and some static helpers keep Juliet names such as `goodG2BData` or `badStatic`,
   which give away the answer. About 13% of yes/no rows are affected, mostly NO.

4. **Synthetic data only.** Every function comes from Juliet. Results measure how well a model learns
   Juliet patterns, not real-world vulnerability detection.

5. **Class balance.** The yes/no data is about 1:2 YES:NO, so always answering NO gives 60.8% on our
   test split. The paper's yes/no test sets lean the other way (62–66% YES). We therefore report
   per-class accuracy, in the paper's terms:
   - **Acc.V:** accuracy on vulnerable functions (YES);
   - **Acc.B:** accuracy on benign functions (NO).

   The CWE classes are very uneven, from 880 rows down to 5.

---

## 3. Method

### 3.1 Model

| | Paper | Ours |
|---|---|---|
| Backbone | CodeLlama 7B, CodeGen2 7B, Mistral 7B, Llama 3 8B, StarCoder (size not stated) | Qwen3.5-0.8B |
| Architecture | Standard text-generating transformers | Hybrid: 24 layers, 18 linear-attention (Gated DeltaNet) + 6 full-attention, hidden size 1,024 |
| Output | Generated text, checked for "YES" / a CWE ID | Decision head (~27M params, 4-layer transformer) scores each option → probability |
| Training objective | Next-token prediction on the answer | Cross-entropy over the options |
| Fine-tuning | Method not stated; 4 epochs, lr 2e-5, batch 4 | LoRA r=16 on attention + MLP, head trained with it; 2 epochs, lr 2e-4 cosine, batch 8 |
| Max input | 512 tokens for training, as stated (the paper also mentions 32,000) | 2,048 (yes/no), 3,072 (CWE) |
| Hardware | 8× A100 | 1× L40S (Modal) |
| Weights | about 14–16 GB (16-bit) | 1.7 GB (16-bit, merged) |

### 3.2 Prompt

The paper's models saw `<s>[INST] {instruction} Code: {code} [/INST]` and generated the answer.
Ours see the same instruction and code inside Unsloth's fixed decision template:

```text
<|im_start|>system
Read the complete state and schema. Decide every field jointly. Each answer must be exactly
one of that field's allowed options.<|im_end|>
<|im_start|>user
STATE:
<stripped decompiled code>

SCHEMA FIELDS:

FIELD 1
ID: vulnerable
TYPE: noul
INSTRUCTION: <the row's DeBinVul instruction>
ALLOWED OPTIONS:
OPTION 1: {"description":"The proposition is true or the answer is yes.","option_id":"true"}
OPTION 2: {"description":"The proposition is false or the answer is no.","option_id":"false"}
END FIELD
<|im_end|>
<|im_start|>assistant
<think>

</think>

JOINT SCHEMA DECISIONS:
```

The decision head reads the model's hidden state at the end of the template and scores the options.

For CWE, the field is a 40-option `choice`, with each option described by its CWE title. The option
list adds about 1,020 tokens to every input (template overhead 1,188 tokens, against 164 for yes/no).
This is why we raised the maximum length to 3,072: at 2,048, 19% of CWE inputs would have been cut
short, against 1.2% at 3,072.

### 3.3 Training and evaluation

**Training**
- **Batching:** batches are grouped by length (shuffled, sorted within chunks of 64 batches, leftover
  rows dropped each epoch) to cut padding.
- **Schedule:** 10 warmup steps, weight decay 0.01, seed 3407. Validation loss after each epoch.
- **Calibration:** after training, `FastDecisionModel.calibrate` fits a temperature on the validation
  set. Yes/no predictions use the threshold P(YES) ≥ 0.5; CWE predictions are the top-scoring option.

**Evaluation protocol** (Unsloth guide style)
- Score every test set with the untrained model (fresh head), train, calibrate, then score again.
- Every metric is reported on the full set and on the unambiguous subset. Ambiguous rows are removed
  from evaluation only; they stay in training, as in the paper.

**Metrics**
- **Yes/no:** the paper's metrics (accuracy, precision, recall, F1 with YES as the positive class,
  Acc.V, Acc.B), plus AUC and expected calibration error (ECE).
- **CWE:** accuracy, top-3 accuracy, macro-F1 (every class weighted equally), weighted F1 (classes
  weighted by size), ECE and per-class precision/recall/F1. The paper's Table 3 F1 matches the
  weighted F1 of its own result files.

**Paper baselines**
- Every paper score below is recomputed from the paper's released predictions (`pred` / `gt`), so it
  can be measured on exactly the same rows as ours. The recomputed numbers agree with the paper's
  printed tables where those tables cover the same files.

**Compute**

| Run | Training | Total | Approx. cost |
|---|---|---|---|
| Yes/no | 61 min, 9,022 steps | 86 min | $3 |
| CWE | 44 min, 3,003 steps | 65 min | $2 |

Steady speed was 0.36 s per step (yes/no) and about 0.8 s per step (CWE, longer inputs). Inference
took about 0.1 s per function on the L40S and about 1 s per function on an M-series Mac (MLX).

---

## 4. Results

### 4.1 Yes/no: our test split (4,512 rows)

| Model | Rows | Acc | Prec | Rec | F1 | Acc.V | Acc.B | AUC | ECE |
|---|---|---|---|---|---|---|---|---|---|
| Before | all 4,512 | 0.608 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 0.497 | 0.100 |
| **After** | all 4,512 | **0.928** | 0.931 | 0.880 | **0.905** | 0.880 | 0.958 | 0.983 | 0.016 |
| **After** | unambiguous 4,027 | **0.961** | 0.961 | 0.938 | **0.949** | 0.938 | 0.976 | 0.993 | 0.009 |

The untrained model answers NO to everything, so its accuracy equals the share of NO rows.

### 4.2 Yes/no: the paper's five test sets, compared with CodeLlama 7B

Scores are accuracy / F1. CodeLlama is scored on exactly the same rows.

| Set | Ours before | Ours after | CodeLlama 7B | Ours, unambiguous | CodeLlama, unambiguous | Unambiguous rows |
|---|---|---|---|---|---|---|
| all | 0.370 / 0 | 0.895 / 0.913 | 0.915 / 0.933 | 0.939 / 0.950 | 0.933 / 0.947 | 180 |
| ARM | 0.380 / 0 | 0.910 / 0.924 | 0.915 / 0.932 | 0.944 / 0.953 | 0.939 / 0.950 | 179 |
| MIPS | 0.345 / 0 | 0.880 / 0.902 | 0.920 / 0.938 | 0.896 / 0.915 | 0.922 / 0.940 | 192 |
| x64 | 0.345 / 0 | 0.905 / 0.924 | 0.860 / 0.895 | 0.960 / 0.968 | 0.885 / 0.912 | 174 |
| x86 | 0.340 / 0 | 0.895 / 0.917 | 0.910 / 0.932 | 0.960 / 0.969 | 0.948 / 0.960 | 173 |
| **Mean** | 0.356 / 0 | **0.897 / 0.916** | **0.904 / 0.926** | **0.940 / 0.951** | **0.925 / 0.942** | |

- **All rows:** CodeLlama leads by 0.7 points of accuracy, about 7 answers out of 1,000. That is within
  noise: one 200-row set has a 95% interval of about ±4 points.
- **Unambiguous rows:** the order flips, and ours leads by 1.5 points, also within noise.
- **Ambiguous rows:** CodeLlama gets 73 of 102 right (0.72), ours 54 (0.53). These rows can't be
  decided from the code, and on the paper sets they are 62–73% YES. CodeLlama leans towards YES;
  ours leans towards NO, the majority class in its training data. So CodeLlama's edge here reflects a
  prior that matches these sets, not better detection.
- **Error profile:**

  | Full paper sets | Ours | CodeLlama |
  |---|---|---|
  | Precision | 0.96–0.98 | 0.88–0.95 |
  | Acc.V (vulnerable caught) | 0.84–0.89 | 0.91–0.94 |
  | Acc.B (benign cleared) | 0.93–0.96 | 0.77–0.90 |

  Ours raises fewer false alarms but misses more vulnerable functions. Because ours outputs a
  calibrated probability, its threshold can be moved to trade precision for recall. The paper's
  models output only YES or NO.

### 4.3 Yes/no: the paper's Table 2 models on their own test inputs

The paper's Table 2 reports five models on a single-architecture setup. Those numbers match its
`X86_50k` result files, where four of the models were tested on the same 200 x86 inputs. These inputs
come from a different build of the data: none matches the CSV exactly, because the random hashes
differ. After normalising the hashes:
- 134 of the 200 match inputs in our data, and **122 of those are in our training split**;
- 66 inputs were never seen by our model.

We scored our saved model on all 200 inputs and report the groups separately (accuracy / F1):

| Group | Ours 0.8B | Llama 3 8B | Mistral 7B | CodeGen2 7B | StarCoder2 |
|---|---|---|---|---|---|
| All 200 | 0.900 / 0.925 | 0.910 / 0.935 | 0.885 / 0.914 | 0.914 / 0.935 | 0.890 / 0.919 |
| Never seen by our model (66) | 0.894 / 0.918 | 0.955 / 0.966 | 0.924 / 0.941 | 0.948 / 0.959 | 0.955 / 0.966 |
| In our training split (122) | 0.893 / 0.921 | 0.877 / 0.912 | 0.869 / 0.905 | 0.905 / 0.930 | 0.869 / 0.905 |

CodeGen2 has predictions for only 174 of the 200 inputs (58 unseen, 105 seen). The paper's Table 2 has
no result file for CodeLlama (it reports 0.85 / 0.87).

- **All 200:** ours is mid-table, but this score flatters us, because we trained on 61% of these inputs.
- **The 66 unseen:** ours is last, by 3–6 points (7 errors, against 3–5 for the paper's models). At
  n = 66 the 95% interval is about ±7–11 points, so the gap isn't significant. These inputs were
  probably not unseen for the paper's models either: their random split would have put near-copies
  in training. Their training set wasn't released, so we can't check.
- **The 122 we trained on:** most of our errors are on the 17 inputs that appear with both labels in
  our data (7 of 17 right). We get 102 of the other 105 right.

### 4.4 CWE classification: our test split (1,502 rows, 37 classes present)

| Model | Rows | Acc | Top-3 | Weighted F1 | Macro-F1 | ECE |
|---|---|---|---|---|---|---|
| Before | all 1,502 | 0.011 | — | 0.005 | 0.003 | — |
| **After** | all 1,502 | **0.941** | 0.990 | **0.941** | **0.900** | 0.013 |
| **After** | unambiguous 1,259 | **0.967** | — | 0.967 | 0.928 | — |

The weakest classes are the rarest ones:

| Class | Test rows | F1 |
|---|---|---|
| CWE-775 | 1 | 0 |
| CWE-467 | 8 | 0.53 |
| CWE-773 | 3 | 0.57 |
| CWE-134 | 16 | 0.73 |

### 4.5 CWE classification: the paper's five test sets, compared with CodeLlama 7B

Scores are accuracy / weighted F1 / macro-F1, on exactly the same rows for both models.

| Set | Ours before (acc) | Ours after | CodeLlama 7B | Ours, unambiguous | CodeLlama, unambiguous | Unambiguous rows |
|---|---|---|---|---|---|---|
| all | 0.012 | 0.910 / 0.907 / 0.867 | 0.826 / 0.813 / 0.744 | 0.966 / 0.966 / 0.946 | 0.857 / 0.844 / 0.786 | 414 |
| ARM | 0.004 | 0.920 / 0.921 / 0.904 | 0.818 / 0.799 / 0.736 | 0.961 / 0.962 / 0.939 | 0.845 / 0.826 / 0.763 | 414 |
| MIPS | 0.010 | 0.946 / 0.946 / 0.894 | 0.858 / 0.852 / 0.738 | 0.965 / 0.965 / 0.952 | 0.866 / 0.861 / 0.767 | 462 |
| x64 | 0.002 | 0.940 / 0.942 / 0.895 | 0.846 / 0.835 / 0.741 | 0.978 / 0.979 / 0.950 | 0.866 / 0.855 / 0.762 | 410 |
| x86 | 0.006 | 0.924 / 0.923 / 0.916 | 0.826 / 0.813 / 0.775 | 0.973 / 0.973 / 0.966 | 0.853 / 0.837 / 0.803 | 407 |
| **Mean** | 0.007 | **0.928 / 0.928 / 0.895** | 0.835 / 0.822 / 0.747 | **0.969 / 0.969 / 0.951** | 0.857 / 0.845 / 0.776 | |

- **The gap is large and consistent.** Ours leads on every set: on average by 9.3 points of accuracy,
  10.6 of weighted F1 and 14.8 of macro-F1, over 2,500 rows. On a 500-row set the 95% interval is about
  ±3 points, so this is well beyond noise.
- **Rare classes:** the macro-F1 gap is the largest, so the advantage holds on the smaller classes, not
  just the big ones.
- **The gain is all on decidable rows.** On the 393 ambiguous rows the two models are equal (279 vs 280
  correct, about 71%). On unambiguous rows, ours gets 0.969 against CodeLlama's 0.857.
- **It isn't from malformed outputs.** Only 2 of CodeLlama's 2,500 answers are not one of the 40 IDs.
- **Other numbers:** top-3 accuracy on the paper sets is 0.986–0.998, and ECE is 0.014–0.036.
- **Table 3's other models** were tested on different, x86-only sets:

  | Model | F1 (Table 3) |
  |---|---|
  | CodeLlama | 0.81 |
  | Mistral | 0.83 |
  | StarCoder | 0.84 |
  | CodeGen2 | 0.85 |
  | Llama 3 | 0.90 |

  Recomputed from their result files, Llama 3 is the strongest at 0.898 accuracy / 0.889 weighted F1.
  Our mean of 0.928 / 0.928 on the paper's sets is above all of them. Because their test sets differ
  from ours, this comparison is indicative only.

### 4.6 Summary

| Task | Test set | Ours, 0.8B decision model | Paper |
|---|---|---|---|
| Yes/no | Paper's 5 allArchs sets (1,000 rows) | 0.897 acc / 0.916 F1 | CodeLlama 7B: 0.904 / 0.926 |
| Yes/no | Table 2 inputs (200 x86) | 0.900 / 0.925 (61% seen in training) | 0.885–0.914 / 0.914–0.935 |
| Yes/no | Our test split (4,512) | 0.928 / 0.905 | — |
| CWE | Paper's 5 allArchs sets (2,500 rows) | **0.928 acc / 0.928 wF1 / 0.895 mF1** | CodeLlama 7B: 0.835 / 0.822 / 0.747 |
| CWE | Our test split (1,502) | 0.941 / 0.941 / 0.900 | — |
| CWE | Table 3 (different sets) | — | F1 0.81–0.90 |

---

## 5. Discussion

**Size.** On yes/no detection, a 0.8B decision model matches 7–8B generative models within the
precision these test sets allow. On CWE classification, it clearly beats the paper's CodeLlama on
identical inputs. It needs about a tenth of the parameters, a single mid-range GPU for about an hour of
training, and no text generation at inference.

**Why the CWE gap might exist.** We did not run ablations, so each of these is only a candidate:
- **Closed option set with descriptions:** the head chooses among 40 IDs, each with its CWE title,
  instead of recalling the ID from memory.
- **Longer inputs:** if the paper's stated 512-token training limit is accurate, its models saw
  truncated code. Our median input is about 1,000 tokens.
- **Training objective:** cross-entropy over the classes, against generating the ID token by token.

The yes/no task, with only two options, gives the decision model little of the first advantage, which
fits the smaller gap there.

**Ambiguity sets a ceiling.** On both tasks, removing ambiguous rows raises our accuracy by 3–6 points.
On those rows, any model's score mostly reflects which way it leans. This changes how the yes/no
comparison reads: on the full sets CodeLlama is slightly ahead, and on unambiguous rows ours is,
because the two models lean different ways on rows that can't be decided. Results on DeBinVul should
report both numbers.

**Calibrated probabilities are a practical benefit.** Our ECE is 0.01–0.04, so the scores can be used
for ranking or for setting a threshold. The yes/no threshold could be lowered to catch more
vulnerable functions. A generative YES/NO answer allows neither.

**Results reflect this benchmark, not real binaries.** About half of all test inputs are near-copies of
training inputs (for the paper as for us), and all data is Juliet. These numbers measure fit to
DeBinVul. A split by source function or Juliet test case, and real-world binaries, are needed before
drawing conclusions about vulnerability detection in practice.

---

## 6. Limitations

- **Size and approach are confounded.** We change model size and output format at once, so these
  results can't separate their effects. A generative Qwen3.5-0.8B trained the paper's way, or a
  decision head on a 7B model, would separate them.
- **No ablations** (option descriptions, input length, LoRA rank, epochs) and a **single seed**.
- **Paper baselines are recomputed** from released predictions. Where only Table 2 / Table 3 numbers
  exist, they are on different test sets from ours.
- **We can't reproduce the paper's training split.** We know only part of its test set.
- **Paper test-set instruction:** the paper's test sets don't record which instruction was used; we
  used the most common one.
- **The Table 2 comparison has a small unseen subset** (66 inputs).
- **Our CWE model was not scored on the `X86_50k` classification inputs**, which have the same overlap
  problem as §4.3.
- **Benchmark issues are kept, not fixed:** ambiguity, train/test overlap, leaked identifiers,
  synthetic-only data (§2.4).

---

## 7. Reproducing

| Step | Command |
|---|---|
| Convert yes/no data | `python scripts/prepare_dataset.py` → `data/processed/` |
| Check it | `python scripts/verify_dataset.py` |
| Convert CWE data | `python scripts/prepare_cwe.py` → `data/processed_cwe/` |
| Yes/no run (Modal) | `modal run --detach scripts/modal_app.py --run-name qwen0.8b_full` |
| CWE run (Modal) | `modal run --detach scripts/modal_app.py --run-name cwe_full --extra "--task cwe --data /data_cwe --max-seq-length 3072"` |
| Quick local check (Mac, MLX) | `python scripts/experiment.py --out runs/local_check --limit 40 --max-steps 3` |
| Score the Table 2 inputs | `python scripts/score_table2.py` |

- **Raw data:** download `DeBinVul.zip` from the authors' repository into `data/debinvul/` and unzip.
  The paper's released result files are already in `data/debinvul/paper_results/`.
- **Environment:** Python 3.12, `unsloth==2026.11.6`. The Modal image also builds `causal-conv1d`,
  needed for fast Qwen3.5 linear attention.
- **What's in the repo:** for each run, `runs/modal/<run>/` holds `results.json`, the per-row
  predictions before and after training, and the training log. Model weights are not committed.

Detailed working notes, including every intermediate check, are in
[`notes/writeup_notes.md`](notes/writeup_notes.md).

---

## References

- Manuel, D. et al. *Enhancing Reverse Engineering: Investigating and Benchmarking Large Language
  Models for Vulnerability Analysis in Decompiled Binaries.* arXiv:2411.04981, 2024.
- DeBinVul data and results: github.com/SecureAIAutonomyLab/vuln-decompiled-summarization (no license).
- Unsloth: *Train your own decision model with Unsloth.* unsloth.ai/docs/basics/train-your-own-decision-model-with-unsloth
- Qwen3.5-0.8B: `unsloth/Qwen3.5-0.8B` (Hugging Face).
- MITRE CWE list: cwe.mitre.org
