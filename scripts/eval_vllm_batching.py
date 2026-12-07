"""vLLM batching and prefix-cache benchmark (week 8, complement).

Why this is a script and not a notebook cell: vLLM V1 starts its engine in a
subprocess. Inside a Jupyter kernel, CUDA is already initialised by the earlier
cells, and a forked child cannot re-initialise it:

    RuntimeError: Cannot re-initialize CUDA in forked subprocess.
    To use CUDA with multiprocessing, you must use the 'spawn' start method

Running this file as its own process (``!python scripts/eval_vllm_batching.py``)
gives vLLM a clean CUDA context. If the host still refuses to fork, ``--inproc``
runs the engine inside this process instead (``VLLM_ENABLE_V1_MULTIPROCESSING=0``).

What is measured, per batch size:

* two consecutive identical runs, because vLLM enables prefix caching by
  default: the second run hits the cached prefix. The TTFT difference is the
  serving-level counterpart of the manual ``past_key_values`` reuse measured on
  CPU by ``eval_inference_optim.py``.
* throughput (generated tokens / wall time) and peak GPU memory.

Usage (Colab T4)::

    !python scripts/eval_vllm_batching.py --batch-sizes 1 2 4 8 \
        --out results/week8_inference_optim_gpu.json
    !python scripts/eval_vllm_batching.py --inproc        # if forking fails
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]

PROMPTS = [
    "You are a SOC assistant. Cite the passage number.\n"
    "Q: How do adversaries abuse PowerShell for execution?\nA:",
    "You are a SOC assistant. Cite the passage number.\n"
    "Q: Which technique describes lateral movement over RDP?\nA:",
    "You are a SOC assistant. Cite the passage number.\n"
    "Q: What are the consequences of an SQL injection?\nA:",
    "You are a SOC assistant. Cite the passage number.\n"
    "Q: What does CWE-89 describe?\nA:",
    "You are a SOC assistant. Cite the passage number.\n"
    "Q: How is credential dumping detected in telemetry?\nA:",
    "You are a SOC assistant. Cite the passage number.\n"
    "Q: Which tactic covers data encrypted for impact?\nA:",
    "You are a SOC assistant. Cite the passage number.\n"
    "Q: Which log source reveals scheduled task creation?\nA:",
    "You are a SOC assistant. Cite the passage number.\n"
    "Q: What is the difference between a vulnerability and an exposure?\nA:",
]


def merge_into(path: Path, payload: dict[str, Any]) -> None:
    """Add this run's numbers to the shared results file without losing the rest."""
    existing: dict[str, Any] = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing = {}
    existing.update(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--batch-sizes", type=int, nargs="+", default=[1, 2, 4, 8])
    parser.add_argument("--max-tokens", type=int, default=32)
    parser.add_argument("--gpu-memory-utilization", type=float, default=0.85)
    parser.add_argument("--max-model-len", type=int, default=2048)
    parser.add_argument("--inproc", action="store_true",
                        help="run the engine in-process (VLLM_ENABLE_V1_MULTIPROCESSING=0)")
    parser.add_argument("--out", default=str(_ROOT / "results" / "week8_inference_optim_gpu.json"))
    args = parser.parse_args()

    if args.inproc:
        os.environ["VLLM_ENABLE_V1_MULTIPROCESSING"] = "0"

    import torch  # noqa: PLC0415
    from vllm import LLM, SamplingParams  # noqa: PLC0415

    print(f"GPU : {torch.cuda.get_device_name(0)}")
    print(f"vLLM : {__import__('vllm').__version__} | multiprocessing : "
          f"{'in-process' if args.inproc else 'subprocess'}")

    t0 = time.perf_counter()
    llm = LLM(
        model=args.model,
        dtype="float16",
        gpu_memory_utilization=args.gpu_memory_utilization,
        max_model_len=args.max_model_len,
    )
    load_seconds = round(time.perf_counter() - t0, 2)
    print(f"moteur pret en {load_seconds}s")

    sampling = SamplingParams(temperature=0.0, max_tokens=args.max_tokens)
    rows: list[dict[str, Any]] = []

    for size in args.batch_sizes:
        batch = PROMPTS[:size]
        if len(batch) < size:
            print(f"ATTENTION : lot demande {size}, seulement {len(batch)} prompts")
        torch.cuda.reset_peak_memory_stats()
        for pass_name in ("cold", "warm"):
            t0 = time.perf_counter()
            outputs = llm.generate(batch, sampling)
            elapsed = time.perf_counter() - t0
            produced = sum(len(out.outputs[0].token_ids) for out in outputs)
            ttfts = [
                out.metrics.time_to_first_token * 1000
                for out in outputs
                if getattr(out, "metrics", None) is not None
            ]
            rows.append(
                {
                    "engine": "vllm",
                    "batch_size": len(batch),
                    "pass": pass_name,
                    "wall_seconds": round(elapsed, 3),
                    "generated_tokens_total": produced,
                    "tokens_per_second": round(produced / elapsed, 2) if elapsed else 0.0,
                    "ttft_mean_ms": round(sum(ttfts) / len(ttfts), 1) if ttfts else None,
                    "peak_gpu_mb": round(torch.cuda.max_memory_allocated() / 2**20, 1),
                }
            )
            print(f"  lot {len(batch):>2} ({pass_name}) : {rows[-1]['tokens_per_second']:>8} tok/s "
                  f"| TTFT {rows[-1]['ttft_mean_ms']} ms")

    by_size: dict[int, dict[str, Any]] = {}
    for row in rows:
        by_size.setdefault(row["batch_size"], {})[row["pass"]] = row
    prefix_cache = [
        {
            "batch_size": size,
            "ttft_cold_ms": pair.get("cold", {}).get("ttft_mean_ms"),
            "ttft_warm_ms": pair.get("warm", {}).get("ttft_mean_ms"),
            "ttft_speedup": (
                round(pair["cold"]["ttft_mean_ms"] / pair["warm"]["ttft_mean_ms"], 2)
                if pair.get("cold", {}).get("ttft_mean_ms")
                and pair.get("warm", {}).get("ttft_mean_ms")
                else None
            ),
        }
        for size, pair in sorted(by_size.items())
    ]

    payload = {
        "vllm": {
            "version": __import__("vllm").__version__,
            "model": args.model,
            "device": torch.cuda.get_device_name(0),
            "engine_load_seconds": load_seconds,
            "multiprocessing": "in-process" if args.inproc else "subprocess",
            "batch_rows": rows,
            "prefix_cache": prefix_cache,
            "note": (
                "paire cold/warm = premiere et seconde execution identiques ; vLLM active "
                "le prefix caching par defaut, l'ecart de TTFT mesure donc le cache de prefixe "
                "du moteur de serving"
            ),
        }
    }
    out = Path(args.out)
    merge_into(out, payload)
    print(f"-> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
