#!/usr/bin/env python3
"""Tableau de synthese de la semaine 7 : vLLM (concurrence, cache de prefixes) et attention (eager / sdpa).

Lit results/vllm_<tag>.json (cree par vllm_bench.py), results/speed_*.json (bench_speed.py) et, pour
la reference Hugging Face, results/benchmark_qwen2.5-3b_fp16.json. Un fichier manquant est ignore.

Usage : python evaluation/vllm_report.py        -> ecrit results/vllm_summary.md
"""
import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
DASH = "—"
CONFIGS = [("Prompt actuel, alertes répétées, cache activé", "lora16_default_cache_on"),
           ("Prompt actuel, alertes répétées, cache désactivé", "lora16_default_cache_off"),
           ("Consignes longues, alertes répétées, cache activé", "lora16_longprefix_cache_on"),
           ("Consignes longues, alertes répétées, cache désactivé", "lora16_longprefix_cache_off"),
           ("Prompt actuel, alertes toutes différentes, cache activé", "lora16_unique_default_cache_on"),
           ("Prompt actuel, alertes toutes différentes, cache désactivé", "lora16_unique_default_cache_off"),
           ("Consignes longues, alertes toutes différentes, cache activé", "lora16_unique_longprefix_cache_on"),
           ("Consignes longues, alertes toutes différentes, cache désactivé", "lora16_unique_longprefix_cache_off")]
EFFECTS = [("Prompt actuel, alertes répétées", "lora16_default", None),
           ("Consignes longues, alertes répétées", "lora16_longprefix", "lora16_default"),
           ("Prompt actuel, alertes toutes différentes", "lora16_unique_default", None),
           ("Consignes longues, alertes toutes différentes", "lora16_unique_longprefix", "lora16_unique_default")]


def counters(run):
    """(accès au cache réussis, requêtes) cumulés sur le serveur au moment de la mesure."""
    import re
    h = q = None
    for line in (run or {}).get("prefix_cache_metrics", []):
        m = re.match(r'^vllm:prefix_cache_(queries|hits)_total(?:\{[^}]*\})?\s+([0-9.eE+-]+)$', line)
        if m:
            if m.group(1) == "hits":
                h = float(m.group(2))
            else:
                q = float(m.group(2))
    return h, q


def hit_rate(run, previous_run):
    """Taux de réussite du cache pour cette mesure (compteurs cumulés : on retire la mesure précédente du même serveur)."""
    h, q = counters(run)
    if h is None or not q:
        return None
    if previous_run:
        h0, q0 = counters(previous_run)
        if h0 is not None and q0 is not None:
            h, q = h - h0, q - q0
    return h / q if q else None


def load(path):
    return json.load(open(path, encoding="utf-8")) if path.exists() else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, default=HERE.parent / "results")
    args = ap.parse_args()
    d = args.out_dir
    L = ["# Semaine 7 : vLLM, concurrence, cache de prefixes et attention", "",
         "Modèle : Qwen2.5-3B-Instruct + LoRA FP16 fusionné, GPU Tesla T4, décodage déterministe (température 0).", ""]

    runs = [(label, load(d / f"vllm_{tag}.json")) for label, tag in CONFIGS]
    runs = [(l, r) for l, r in runs if r]
    for label, r in runs:
        L += [f"## vLLM : {label}", "",
              f"{r['n_requests']} requêtes par niveau de concurrence, {r['max_tokens']} tokens générés au maximum.", "",
              "| Concurrence | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Latence p95 (s) | Tokens/s (total) | Alertes/s | Erreurs |",
              "|---|---|---|---|---|---|---|---|"]
        for c, v in r["levels"].items():
            L.append(f"| {c} | {v['ttft_p50_s']} | {v['ttft_p95_s']} | {v['latency_mean_s']} | {v['latency_p95_s']} | "
                     f"{v['tokens_per_s_total']} | {v['alerts_per_s']} | {v['errors']} |")
        q = r.get("quality")
        if q and not r["long_prefix"]:
            L += ["", f"Qualité servie par vLLM (n = {q['n']}) : catégorie {q['category_accuracy'] * 100:.1f} %, "
                      f"technique MITRE {q['mitre_accuracy'] * 100:.1f} %, format invalide {q['invalid_format_rate'] * 100:.1f} %."]
        if r.get("prefix_cache_metrics"):
            L += ["", "Métriques du cache de prefixes : " + " ; ".join(r["prefix_cache_metrics"][:4])]
        L.append("")

    for title, base_tag, prev_tag in EFFECTS:
        on, off = load(d / f"vllm_{base_tag}_cache_on.json"), load(d / f"vllm_{base_tag}_cache_off.json")
        if not (on and off):
            continue
        prev_on = load(d / f"vllm_{prev_tag}_cache_on.json") if prev_tag else None
        hr = hit_rate(on, prev_on)
        L += [f"## Effet du cache de préfixes : {title}", ""]
        if hr is not None:
            L += [f"Part des tokens du prompt retrouvés dans le cache (serveur avec cache) : {hr * 100:.1f} %.", ""]
        L += ["| Concurrence | TTFT p50 sans cache (s) | TTFT p50 avec cache (s) | TTFT p95 sans / avec (s) | Alertes/s sans cache | Alertes/s avec cache |",
              "|---|---|---|---|---|---|"]
        for c in on["levels"]:
            if c in off["levels"]:
                a, b = off["levels"][c], on["levels"][c]
                L.append(f"| {c} | {a['ttft_p50_s']} | {b['ttft_p50_s']} | {a['ttft_p95_s']} / {b['ttft_p95_s']} | {a['alerts_per_s']} | {b['alerts_per_s']} |")
        if not on.get("unique"):
            L += ["", "Attention : les mêmes alertes sont renvoyées à chaque niveau de concurrence ; le cache réutilise donc aussi des "
                      "prompts déjà vus en entier, ce qui avantage la configuration avec cache. À lire avec les mesures « toutes différentes »."]
        L.append("")

    hf = load(d / "speed_qwen2.5-3b_lora16_1ep.json")
    base = load(d / "benchmark_qwen2.5-3b_fp16.json") or load(d / "avant_correction" / "benchmark_qwen2.5-3b_fp16.json")
    L += ["## Référence Hugging Face (même GPU)", "", "| Mesure | Valeur |", "|---|---|"]
    if hf:
        k = hf["modes"]["kv_cache"]
        L += [f"| LoRA FP16 fusionné, 1 requête : TTFT | {k['ttft_s']} s |",
              f"| LoRA FP16 fusionné, 1 requête : tokens/s | {k['tokens_per_s']} |"]
    if base and base.get("throughput"):
        for key, t in base["throughput"].items():
            L.append(f"| Base FP16, lot de {key.split('_')[1]} (génération par lots) : tokens/s au total | {t['tokens_per_s']} |")
    if not hf and not (base and base.get("throughput")):
        L.append(f"| {DASH} | {DASH} |")
    L.append("")

    att = [(n, load(d / f"speed_qwen2.5-3b_lora16_1ep_{n}.json")) for n in ("sdpa", "eager")]
    att = [(n, s) for n, s in att if s]
    if att:
        L += ["## Attention : implémentation optimisée (sdpa) contre attention standard (eager)", "",
              "FlashAttention 2 n'est pas disponible sur la Tesla T4 (architecture Turing) : cette comparaison en est une approximation.", "",
              "| Implémentation | TTFT (s) | Tokens/s | VRAM pic (Go) | Sorties identiques avec/sans KV cache |", "|---|---|---|---|---|"]
        for n, s in att:
            k, e = s["modes"]["kv_cache"], s["kv_cache_equal_outputs"]
            L.append(f"| {n} | {k['ttft_s']} | {k['tokens_per_s']} | {k['peak_vram_gb']} | {e['identical']} / {e['checked']} |")
        L.append("")

    text = "\n".join(L)
    out = d / "vllm_summary.md"
    out.write_text(text, encoding="utf-8")
    print(text)
    print(f"Tableau écrit dans {out}")


if __name__ == "__main__":
    main()
