#!/usr/bin/env python3
"""Mesure la vitesse et la memoire d'un modele selon la precision et le KV cache (semaine 6).

Pour une precision (FP16, INT8 ou INT4 NF4), avec puis sans KV cache :
  - TTFT : temps pour produire le 1er token (traitement du prompt)
  - latence de generation de N tokens (N force, pour que la comparaison soit equitable) et tokens/s
  - pic de memoire GPU
  - verification : les textes generes avec et sans KV cache sont-ils identiques ?

Exemples (sur Colab, GPU T4) :
  python bench_speed.py --model Qwen/Qwen2.5-3B-Instruct --precision fp16 --tag qwen2.5-3b_fp16
  python bench_speed.py --model Qwen/Qwen2.5-3B-Instruct --precision int8 --tag qwen2.5-3b_int8
  python bench_speed.py --model Qwen/Qwen2.5-3B-Instruct --precision nf4  --tag qwen2.5-3b_nf4
  python bench_speed.py --model Qwen/Qwen2.5-3B-Instruct --precision nf4 --adapter <dossier_adapter> --tag qwen2.5-3b_qlora_3ep_nf4
  python bench_speed.py --model Qwen/Qwen2.5-3B-Instruct --precision fp16 --attn eager --tag qwen2.5-3b_fp16_eager   (attention standard)
  python bench_speed.py --mock --precision fp16 --tag mock                (test sans GPU)

Ecrit results/speed_<tag>.json (utiliser le meme tag que pour evaluate.py).
"""
import argparse
import json
import statistics
import time
from datetime import datetime
from pathlib import Path

from evaluate import SYSTEM_PROMPT, alert_prompt, load_alerts

HERE = Path(__file__).resolve().parent


class Bench:
    """Modele reel : prompt fixe, generation chronometree."""

    def __init__(self, model_id, precision, adapter, attn=None):
        from evaluate import HFModel
        self.m = HFModel(model_id, adapter, merge=(precision == "fp16"),
                         load_4bit=(precision == "nf4"), load_8bit=(precision == "int8"), attn=attn)
        self.torch = self.m.torch
        self.gpu, self.load_time_s, self.vram_after_load_gb = self.m.gpu, self.m.load_time_s, self.m.vram_after_load_gb

    def _inputs(self, text):
        msgs = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": alert_prompt(text)}]
        return self.m.tok.apply_chat_template(msgs, add_generation_prompt=True, return_tensors="pt",
                                              return_dict=True).to(self.m.model.device)

    def prompt_len(self, text):
        return int(self._inputs(text)["input_ids"].shape[1])

    def timed(self, text, n_new, use_cache, force=True):
        """Duree de generation de n_new tokens (force=True : on interdit l'arret anticipe)."""
        inp, torch = self._inputs(text), self.torch
        kw = dict(max_new_tokens=n_new, do_sample=False, use_cache=use_cache)
        if force:
            kw["min_new_tokens"] = n_new
        torch.cuda.synchronize()
        t0 = time.perf_counter()
        with torch.no_grad():
            out = self.m.model.generate(**inp, **kw)
        torch.cuda.synchronize()
        return time.perf_counter() - t0, int(out.shape[1] - inp["input_ids"].shape[1])

    def gen_ids(self, text, n_new, use_cache):
        inp, torch = self._inputs(text), self.torch
        with torch.no_grad():
            out = self.m.model.generate(**inp, max_new_tokens=n_new, do_sample=False, use_cache=use_cache)
        return out[0][inp["input_ids"].shape[1]:].tolist()

    def reset_peak(self):
        self.torch.cuda.reset_peak_memory_stats()

    def peak_vram_gb(self):
        return round(self.torch.cuda.max_memory_allocated() / 1024 ** 3, 2)


class MockBench:
    """Faux modele pour tester le script sans GPU."""
    gpu, load_time_s, vram_after_load_gb = "mock", 0.0, 0.0

    def prompt_len(self, text):
        return 250

    def timed(self, text, n_new, use_cache, force=True):
        t = (0.05 + 0.002 * n_new) * (1 if use_cache else 2.5)
        time.sleep(0.002)
        return t, n_new

    def gen_ids(self, text, n_new, use_cache):
        return list(range(n_new))

    def reset_peak(self):
        pass

    def peak_vram_gb(self):
        return 0.0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="Qwen/Qwen2.5-3B-Instruct")
    ap.add_argument("--precision", choices=["fp16", "int8", "nf4"], required=True)
    ap.add_argument("--adapter", help="adaptateur LoRA (modele fine-tune ; utiliser nf4)")
    ap.add_argument("--attn", choices=["sdpa", "eager"], help="implementation de l'attention (defaut : celle de transformers, sdpa)")
    ap.add_argument("--tag", required=True)
    ap.add_argument("--new-tokens", type=int, default=96, help="tokens generes par mesure")
    ap.add_argument("--repeats", type=int, default=3, help="nombre de mesures par mode")
    ap.add_argument("--check-n", type=int, default=3, help="nb d'alertes pour verifier l'egalite des sorties")
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--data-dir", type=Path, default=HERE / "data")
    ap.add_argument("--out-dir", type=Path, default=HERE.parent / "results")
    args = ap.parse_args()

    alerts = [r["alert"] for r in load_alerts(args.data_dir / "alerts_cyber.jsonl")]
    bench = MockBench() if args.mock else Bench(args.model, args.precision, args.adapter, args.attn)
    n_new = args.new_tokens
    prompt_tokens = bench.prompt_len(alerts[0])

    modes = {}
    for use_cache in (True, False):
        name = "kv_cache" if use_cache else "no_kv_cache"
        print(f"== {args.precision} | {name} ...")
        bench.reset_peak()
        ttft = statistics.median(bench.timed(alerts[0], 1, use_cache, force=False)[0] for _ in range(5))
        bench.timed(alerts[0], n_new, use_cache)  # echauffement
        lats = []
        for _ in range(args.repeats):
            t, n = bench.timed(alerts[0], n_new, use_cache)
            lats.append(t)
        mean = statistics.mean(lats)
        modes[name] = {"ttft_s": round(ttft, 3),
                       "latency_s_mean": round(mean, 3),
                       "latency_s_std": round(statistics.pstdev(lats), 3),
                       "tokens_per_s": round(n_new / mean, 1),
                       "decode_tokens_per_s": round((n_new - 1) / (mean - ttft), 1) if mean > ttft else None,
                       "peak_vram_gb": bench.peak_vram_gb()}
        print("   ", modes[name])

    print("== Verification : memes sorties avec et sans KV cache ?")
    identical, divergences = 0, []
    for text in alerts[:args.check_n]:
        a, b = bench.gen_ids(text, 60, True), bench.gen_ids(text, 60, False)
        if a == b:
            identical += 1
        else:
            divergences.append(next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b))))
    equal = {"identical": identical, "checked": len(alerts[:args.check_n]), "first_divergence_token": divergences}

    gain = modes["kv_cache"]["tokens_per_s"] / modes["no_kv_cache"]["tokens_per_s"]
    result = {"tag": args.tag, "model": "mock" if args.mock else args.model, "precision": args.precision,
              "adapter": args.adapter, "attn": args.attn or "defaut (sdpa)", "gpu": bench.gpu, "date": datetime.now().isoformat(timespec="seconds"),
              "load_time_s": bench.load_time_s, "vram_after_load_gb": bench.vram_after_load_gb,
              "prompt_tokens": prompt_tokens, "new_tokens": n_new, "repeats": args.repeats,
              "modes": modes, "kv_cache_speedup": round(gain, 2), "kv_cache_equal_outputs": equal}
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out = args.out_dir / f"speed_{args.tag}.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    k, nk = modes["kv_cache"], modes["no_kv_cache"]
    print(f"\n{args.precision.upper()} | {bench.gpu} | prompt {prompt_tokens} tokens, {n_new} tokens generes | "
          f"chargement {bench.load_time_s} s | VRAM apres chargement {bench.vram_after_load_gb} Go")
    print(f"avec KV cache : TTFT {k['ttft_s']} s | {k['tokens_per_s']} tokens/s | VRAM pic {k['peak_vram_gb']} Go")
    print(f"sans KV cache : TTFT {nk['ttft_s']} s | {nk['tokens_per_s']} tokens/s | VRAM pic {nk['peak_vram_gb']} Go")
    print(f"gain du KV cache : x{gain:.2f} | sorties identiques : {identical}/{equal['checked']}")
    print(f"Resultats ecrits dans {out}")


if __name__ == "__main__":
    main()
