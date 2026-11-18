"""Run scripts/experiment.py on a Modal GPU.

Results go to the Modal volume "debinvul-runs" under the run name, then download them with:
    modal volume get debinvul-runs <run-name> runs/

Quick GPU check (speed, ~5-10 min):
    modal run scripts/modal_app.py --run-name gpu_check --extra "--limit 400 --max-steps 30 --no-merged"
Full experiment, keeps running if this laptop disconnects:
    modal run --detach scripts/modal_app.py --run-name qwen0.8b_full
CWE classification task (the later --data overrides the default /data):
    modal run --detach scripts/modal_app.py --run-name cwe_full --extra "--task cwe --data /data_cwe --max-seq-length 3072"
"""

import os
from pathlib import Path

import modal

ROOT = Path(__file__).resolve().parent.parent

image = (
    # CUDA devel image: nvcc is needed to compile causal-conv1d, which Qwen3.5's linear-attention
    # layers use; without it transformers falls back to a much slower PyTorch implementation.
    modal.Image.from_registry("nvidia/cuda:13.0.2-devel-ubuntu24.04", add_python="3.12")
    .apt_install("git", "build-essential", "ninja-build")
    .uv_pip_install("unsloth==2026.11.6", "unsloth-zoo==2026.11.6")
    # Modal's bundled Python defaults to clang; build the CUDA extension with the image's gcc.
    .env({"TORCH_CUDA_ARCH_LIST": "8.0;8.9;9.0", "MAX_JOBS": "8", "CAUSAL_CONV1D_FORCE_BUILD": "TRUE",
          "CC": "gcc", "CXX": "g++"})
    .run_commands("python -m pip install --no-build-isolation causal-conv1d==1.7.0")
    .env({"HF_HUB_ENABLE_HF_TRANSFER": "0", "PYTHONUNBUFFERED": "1"})
    .add_local_dir(ROOT / "data" / "processed", "/data")
    .add_local_dir(ROOT / "data" / "processed_cwe", "/data_cwe")
    .add_local_file(ROOT / "scripts" / "experiment.py", "/root/experiment.py")
)

app = modal.App("debinvul-decision", image=image)
runs = modal.Volume.from_name("debinvul-runs", create_if_missing=True)
hf_cache = modal.Volume.from_name("hf-cache", create_if_missing=True)


GPU = os.environ.get("MODAL_GPU", "L40S")  # e.g. MODAL_GPU=L4 modal run ...


@app.function(
    gpu=GPU,
    timeout=8 * 3600,
    volumes={"/runs": runs, "/root/.cache/huggingface": hf_cache},
)
def run_experiment(run_name: str, extra: str = "") -> dict:
    import shlex
    import subprocess
    import sys

    sys.path.insert(0, "/root")
    subprocess.run(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv"], check=False)
    import experiment

    argv = ["--data", "/data", "--out", f"/runs/{run_name}", *shlex.split(extra)]
    try:
        results = experiment.main(argv)
    finally:
        runs.commit()
        hf_cache.commit()
    return {k: results[k] for k in ("train_seconds", "total_seconds") if k in results}


@app.local_entrypoint()
def main(run_name: str = "qwen0.8b_full", extra: str = ""):
    print(f"GPU: {GPU}")
    print(run_experiment.remote(run_name, extra))
