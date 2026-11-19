# binary-decision-model

This project fine-tunes Qwen3.5-0.8B as an Unsloth decision model on DeBinVul (arXiv:2411.04981), a
benchmark of decompiled, stripped binary functions. It covers two tasks:
- **vulnerability detection** (yes/no);
- **CWE classification** (40 classes).

Each model is compared with the paper's 7–8B generative models on the paper's own test sets.

| Task | Ours (0.8B), paper's test sets | Paper's CodeLlama 7B, same rows |
|---|---|---|
| Yes/no | 0.897 acc / 0.916 F1 | 0.904 / 0.926 |
| CWE (40 classes) | 0.928 acc / 0.928 weighted F1 | 0.835 / 0.822 |

**Full write-up:** [WRITEUP.md](WRITEUP.md). Working notes: [notes/writeup_notes.md](notes/writeup_notes.md).

**Model weights** (private Hugging Face repos; each has a model card with usage):

| Model | Hugging Face repo |
|---|---|
| Vulnerability detection (yes/no) | [gxenos/qwen3.5-0.8b-debinvul-vuln](https://huggingface.co/gxenos/qwen3.5-0.8b-debinvul-vuln) |
| CWE classification | [gxenos/qwen3.5-0.8b-debinvul-cwe](https://huggingface.co/gxenos/qwen3.5-0.8b-debinvul-cwe) |

Each repo holds the merged 16-bit model at its root and the LoRA adapter with the decision head in
`adapter/`.

## Layout

| Path | Contents |
|---|---|
| `scripts/prepare_dataset.py`, `scripts/prepare_cwe.py` | Convert DeBinVul to decision format, matched to the paper's split |
| `scripts/verify_dataset.py`, `scripts/match_paper_tests.py` | Integrity checks; map the paper's test inputs back to the CSV |
| `scripts/experiment.py` | Before/after pipeline: score → train → calibrate → score → save (CUDA or MLX) |
| `scripts/modal_app.py` | Run the experiment on a Modal GPU |
| `scripts/score_table2.py` | Score the saved model on the paper's Table 2 test inputs |
| `data/debinvul/paper_results/` | The paper's released per-sample results |
| `runs/modal/<run>/` | Metrics (`results.json`), per-row predictions, training logs |

The raw dataset, the converted data and the model weights are not committed (the weights are on Hugging Face, linked above). [WRITEUP.md §7](WRITEUP.md#7-reproducing)
explains how to rebuild them.
