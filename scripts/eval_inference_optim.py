"""Inference optimisation measurements (week 8, complement).

The specification asks for 4/8-bit quantisation, KV cache, Flash Attention,
batching, prefix caching and optimised serving (vLLM), with latency, throughput
and memory measured.

What can be measured depends on the machine, and this script refuses to invent
the rest:

* **batching** - throughput and latency for batch sizes 1..N. Measurable on CPU.
* **prefix caching** - a long shared system prefix is prefilled once; each query
  then only prefills its own question. Prefill time (= TTFT proxy) is compared
  with and without reuse. Measurable on CPU with ``past_key_values``.
* **KV cache** - generation with ``use_cache=True`` vs ``False``, plus an
  equality check on the produced text. Measurable on CPU.
* **attention implementation** - ``flash_attention_2`` needs CUDA and the
  ``flash-attn`` package; ``sdpa`` works on CPU. The script tries Flash Attention
  and records the exact reason when unavailable, then measures SDPA instead.
* **vLLM** - requires CUDA. Import is probed; if absent, recorded as skipped.

Every unavailable measurement lands in ``skipped`` with its reason. The JSON
therefore never contains a fabricated number: a real measurement or an explicit
gap.

Usage::

    python scripts/eval_inference_optim.py                 # CPU, quick
    python scripts/eval_inference_optim.py --batch-sizes 1 2 4 --max-new-tokens 32
    python scripts/eval_inference_optim.py --device cuda --dtype float16
"""

from __future__ import annotations

import argparse
import copy
import json
import platform
import time
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = _ROOT / "results"

SYSTEM_PREFIX = (
    "You are a SOC assistant. Use only the retrieved passages to answer. "
    "Every sentence must end with the number of the passage it comes from. "
    "If the passages do not contain the answer, refuse explicitly. "
) * 6  # ~ long shared prefix, the case prefix caching is meant to optimise

#: Eight distinct questions, so a batch-size sweep up to 8 is a real measurement
#: instead of a silently truncated one.
QUESTIONS = [
    "How do adversaries abuse PowerShell for execution?",
    "Which technique describes lateral movement over RDP?",
    "What are the consequences of an SQL injection?",
    "What does CWE-89 describe?",
    "How is credential dumping detected in telemetry?",
    "Which tactic covers data encrypted for impact?",
    "What is the difference between a vulnerability and an exposure?",
    "Which log source reveals scheduled task creation?",
]


def measure_memory() -> dict[str, Any]:
    """RSS of this process and total system memory, when psutil is available."""
    try:
        import psutil  # noqa: PLC0415

        process = psutil.Process()
        return {
            "rss_mb": round(process.memory_info().rss / 2**20, 1),
            "system_total_mb": round(psutil.virtual_memory().total / 2**20, 1),
            "system_available_mb": round(psutil.virtual_memory().available / 2**20, 1),
        }
    except Exception:
        return {}


def probe_attention(requested: str) -> dict[str, Any]:
    """Can the requested attention implementation be used here?"""
    info: dict[str, Any] = {"requested": requested}
    if requested == "flash_attention_2":
        try:
            import flash_attn  # noqa: F401, PLC0415

            info["installed"] = True
        except Exception as exc:
            info["installed"] = False
            info["reason"] = f"flash-attn not importable: {type(exc).__name__}"
            return info
        try:
            import torch  # noqa: PLC0415

            if not torch.cuda.is_available():
                info["reason"] = "Flash Attention requires CUDA; no CUDA device on this host"
                return info
        except Exception as exc:
            info["reason"] = f"torch unavailable: {type(exc).__name__}"
            return info
        info["usable"] = True
    elif requested == "sdpa":
        try:
            import torch  # noqa: PLC0415

            info["usable"] = hasattr(torch.nn.functional, "scaled_dot_product_attention")
        except Exception as exc:
            info["usable"] = False
            info["reason"] = f"torch unavailable: {type(exc).__name__}"
    return info


def probe_vllm() -> dict[str, Any]:
    info: dict[str, Any] = {"requested": "vLLM"}
    try:
        import vllm  # noqa: PLC0415

        info["installed"] = True
        info["version"] = getattr(vllm, "__version__", "unknown")
        try:
            import torch  # noqa: PLC0415

            info["usable"] = bool(torch.cuda.is_available())
            if not info["usable"]:
                info["reason"] = "vLLM serves on GPU; no CUDA device on this host"
        except Exception as exc:
            info["usable"] = False
            info["reason"] = f"torch unavailable: {type(exc).__name__}"
    except Exception as exc:
        info["installed"] = False
        info["usable"] = False
        info["reason"] = f"vllm not importable: {type(exc).__name__}"
    return info


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--device", default="cpu", choices=["cpu", "cuda", "auto"])
    parser.add_argument("--dtype", default="float32", choices=["float32", "float16", "bfloat16"])
    parser.add_argument("--batch-sizes", type=int, nargs="+", default=[1, 2])
    parser.add_argument("--max-new-tokens", type=int, default=24)
    parser.add_argument("--out", default=str(RESULTS_DIR / "week8_inference_optim.json"))
    args = parser.parse_args()

    import torch  # noqa: PLC0415
    from transformers import AutoModelForCausalLM, AutoTokenizer  # noqa: PLC0415

    if args.device == "auto":
        args.device = "cuda" if torch.cuda.is_available() else "cpu"

    dtypes = {"float32": torch.float32, "float16": torch.float16, "bfloat16": torch.bfloat16}
    environment = {
        "host": platform.node(),
        "python": platform.python_version(),
        "torch": torch.__version__,
        "cuda_available": torch.cuda.is_available(),
        "device_used": args.device,
        "cpu_count_logical": torch.get_num_threads(),
        "model": args.model,
        "dtype": args.dtype,
    }

    attention = probe_attention("flash_attention_2")
    attention_sdpa = probe_attention("sdpa")
    vllm = probe_vllm()

    results: dict[str, Any] = {}
    skipped: list[dict[str, str]] = []

    if attention.get("usable"):
        results["flash_attention"] = {"status": "available", **attention}
    else:
        skipped.append(
            {
                "what": "Flash Attention",
                "reason": attention.get("reason", "unavailable"),
                "measured_instead": "sdpa (torch scaled_dot_product_attention)",
            }
        )
    if not vllm.get("usable"):
        skipped.append({"what": "vLLM", "reason": vllm.get("reason", "unavailable")})

    print(f"Chargement de {args.model} sur {args.device} ({args.dtype})...")
    started = time.perf_counter()
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    # Left padding is mandatory for batched generation, otherwise the model continues
    # from padding tokens instead of from the end of each prompt.
    tokenizer.padding_side = "left"
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    model = AutoModelForCausalLM.from_pretrained(
        args.model, dtype=dtypes[args.dtype], attn_implementation="sdpa"
    )
    model.to(args.device).eval()
    load_seconds = round(time.perf_counter() - started, 2)
    print(f"  charge en {load_seconds}s")

    def encode(text: str) -> Any:
        return tokenizer(text, return_tensors="pt").to(args.device)

    def generate(inputs: Any, max_new: int, use_cache: bool = True) -> tuple[str, int, float]:
        t0 = time.perf_counter()
        with torch.no_grad():
            out = model.generate(
                **inputs,
                max_new_tokens=max_new,
                do_sample=False,
                use_cache=use_cache,
                pad_token_id=tokenizer.eos_token_id,
            )
        elapsed = time.perf_counter() - t0
        new_tokens = int(out.shape[1] - inputs["input_ids"].shape[1])
        text = tokenizer.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)
        return text, new_tokens, elapsed

    # ------------------------------------------------------------ 1. batching
    print("1/4 batching...")
    batching: list[dict[str, Any]] = []
    prompts = [f"{SYSTEM_PREFIX}\nQ: {q}\nA:" for q in QUESTIONS]
    for size in args.batch_sizes:
        batch = prompts[:size]
        if len(batch) < size:
            print(f"   ATTENTION : lot demande {size}, seulement {len(batch)} questions "
                  f"disponibles - mesure tronquee")
        enc = tokenizer(batch, return_tensors="pt", padding=True).to(args.device)
        text, new_tokens, elapsed = generate(enc, args.max_new_tokens)
        total_new = new_tokens * len(batch)
        batching.append(
            {
                "requested_batch_size": size,
                "batch_size": len(batch),
                "prompt_tokens": int(enc["input_ids"].shape[1]),
                "generated_tokens_total": total_new,
                "wall_seconds": round(elapsed, 2),
                "tokens_per_second": round(total_new / elapsed, 2) if elapsed else 0.0,
                "seconds_per_query": round(elapsed / len(batch), 2),
                "memory": measure_memory(),
                "sample": text[:120],
            }
        )
        print(f"   batch {len(batch):>2} : {batching[-1]['tokens_per_second']} tok/s "
              f"({batching[-1]['seconds_per_query']} s/requete)")
    results["batching"] = batching

    # ------------------------------------------------------- 2. prefix caching
    print("2/4 prefix caching...")
    prefix_ids = encode(SYSTEM_PREFIX + "\n")["input_ids"]
    t0 = time.perf_counter()
    with torch.no_grad():
        prefix_out = model(prefix_ids, use_cache=True)
    prefix_prefill = time.perf_counter() - t0
    past = prefix_out.past_key_values

    def prefill_with_cache(input_ids: Any, cache: Any) -> None:
        """One forward pass reusing ``cache``; the cache is cloned per call.

        ``DynamicCache`` is mutated in place by ``forward``: sharing one object
        across queries would both corrupt the measurement and the next query.
        ``cache=`` is the transformers>=5 name, ``past_key_values=`` the older one.
        """
        cloned = copy.deepcopy(cache)
        with torch.no_grad():
            try:
                model(input_ids, cache=cloned)
            except TypeError:
                model(input_ids, past_key_values=cloned)

    per_question: list[dict[str, Any]] = []
    total_no_reuse = 0.0
    total_reuse = 0.0
    for question in QUESTIONS[2:6]:
        q_ids = encode(question + "\nA:")["input_ids"]

        # arm A: no reuse - the whole prompt is prefilled for every query
        full_ids = torch.cat([prefix_ids, q_ids], dim=1)
        t0 = time.perf_counter()
        with torch.no_grad():
            model(full_ids, use_cache=True)
        no_reuse_prefill = time.perf_counter() - t0

        # arm B: reuse - only the question is prefilled, the prefix comes from cache
        t0 = time.perf_counter()
        prefill_with_cache(q_ids, past)
        reuse_prefill = time.perf_counter() - t0

        total_no_reuse += no_reuse_prefill
        total_reuse += reuse_prefill
        per_question.append(
            {
                "question": question,
                "prefix_tokens": int(prefix_ids.shape[1]),
                "prefill_seconds_without_reuse": round(no_reuse_prefill, 4),
                "prefill_seconds_with_reuse": round(reuse_prefill, 4),
                "speedup": round(no_reuse_prefill / reuse_prefill, 2) if reuse_prefill else None,
            }
        )
    # The prefix is prefilled once for the whole session: the honest comparison
    # includes that one-off cost, otherwise prefix caching always looks free.
    amortized_reuse = prefix_prefill + total_reuse
    results["prefix_caching"] = {
        "shared_prefix_tokens": int(prefix_ids.shape[1]),
        "queries": len(per_question),
        "prefix_prefill_seconds_once": round(prefix_prefill, 4),
        "per_question": per_question,
        "mean_speedup": round(
            sum(q["speedup"] for q in per_question if q["speedup"]) / len(per_question), 2
        ) if per_question else None,
        "amortized": {
            "total_seconds_without_reuse": round(total_no_reuse, 4),
            "total_seconds_with_reuse_including_prefix_once": round(amortized_reuse, 4),
            "speedup": round(total_no_reuse / amortized_reuse, 2) if amortized_reuse else None,
            "verdict": (
                "prefix caching pays off on this device"
                if amortized_reuse and total_no_reuse / amortized_reuse > 1
                else "prefix caching does not pay off on this device for this prefix length"
            ),
        },
    }
    amortized = results["prefix_caching"]["amortized"]
    print(f"   prefixe partage : {results['prefix_caching']['shared_prefix_tokens']} tokens, "
          f"gain prefill x{results['prefix_caching']['mean_speedup']} | "
          f"amorti x{amortized['speedup']} ({amortized['verdict']})")

    # ------------------------------------------------------------- 3. KV cache
    print("3/4 KV cache...")
    enc = encode(prompts[0])
    text_on, tokens_on, time_on = generate(enc, args.max_new_tokens, use_cache=True)
    text_off, tokens_off, time_off = generate(enc, args.max_new_tokens, use_cache=False)
    results["kv_cache"] = {
        "with_cache_seconds": round(time_on, 2),
        "without_cache_seconds": round(time_off, 2),
        "speedup": round(time_off / time_on, 2) if time_on else None,
        "identical_output": text_on.strip() == text_off.strip(),
        "generated_tokens": tokens_on,
    }
    print(f"   KV cache x{results['kv_cache']['speedup']} "
          f"(sorties identiques: {results['kv_cache']['identical_output']})")

    # ------------------------------------------------- 4. attention / serving
    print("4/4 attention et serving...")
    results["attention"] = {"flash_attention_2": attention, "sdpa": attention_sdpa}
    results["vllm"] = vllm

    payload = {
        "environment": environment,
        "model_load_seconds": load_seconds,
        "results": results,
        "skipped": skipped,
        "notes": [
            "Prefill time is used as the TTFT proxy: it is the forward pass that must "
            "complete before the first token can be emitted.",
            "Quantisation (FP16/INT8/INT4) is measured separately in results/speed_*.json "
            "(week 6) and is not re-run here.",
            "Flash Attention and vLLM are CUDA-only: their numbers must be produced on a GPU "
            "host with notebooks/week8_inference_optim_gpu.ipynb.",
        ],
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    try:  # --out may be relative (Colab: results/xxx.json) while _ROOT is absolute
        shown = out.resolve().relative_to(_ROOT)
    except ValueError:
        shown = out
    print(f"-> {shown}")
    if skipped:
        print("Non mesurable sur cette machine :")
        for item in skipped:
            print(f"  - {item['what']}: {item['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
