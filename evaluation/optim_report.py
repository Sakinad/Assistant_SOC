#!/usr/bin/env python3
"""Tableau de synthese de la semaine 6 : precision (FP16 / INT8 / INT4) et KV cache.

Lit results/benchmark_<tag>.json (qualite, cree par evaluate.py) et results/speed_<tag>.json
(vitesse et memoire, cree par bench_speed.py). Un fichier manquant donne un tiret.

Usage :
  python evaluation/optim_report.py
  python evaluation/optim_report.py --configs "Base FP16=qwen2.5-3b_fp16" "Base INT8=qwen2.5-3b_int8"
Ecrit results/optimisation_summary.md
"""
import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_CONFIGS = ["Base FP16=qwen2.5-3b_fp16_v2", "Base INT8=qwen2.5-3b_int8_v2", "Base INT4 (NF4)=qwen2.5-3b_nf4_v2",
                   "LoRA FP16 fusionné (1 époque)=qwen2.5-3b_lora16_1ep_v2"]
DASH = "—"


def load(path):
    return json.load(open(path, encoding="utf-8")) if path.exists() else None


def pct(v, ref=None):
    if v is None:
        return DASH
    return f"{v * 100:.1f} %" + ("" if ref is None else f" ({(v - ref) * 100:+.1f})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", nargs="+", default=DEFAULT_CONFIGS, help='"Libelle=tag" ; la 1re est la reference')
    ap.add_argument("--out-dir", type=Path, default=HERE.parent / "results")
    args = ap.parse_args()
    cfgs = []
    for c in args.configs:
        label, tag = c.rsplit("=", 1)
        speed_tag = tag[:-3] if tag.endswith("_v2") else tag  # la vitesse ne depend pas des jeux de test
        cfgs.append((label, load(args.out_dir / f"benchmark_{tag}.json"), load(args.out_dir / f"speed_{speed_tag}.json")))
    L = ["# Optimisation : précision (FP16, INT8, INT4) et KV cache", "",
         "Qwen2.5-3B-Instruct, GPU Tesla T4, décodage déterministe. INT8 = LLM.int8 (bitsandbytes), INT4 = NF4 (bitsandbytes). "
         "Entre parenthèses : écart en points par rapport à la première configuration.", ""]

    L += ["## Mémoire, chargement et vitesse", "",
          "| Configuration | Chargement (s) | VRAM après chargement (Go) | VRAM pic (Go) | TTFT (s) | Tokens/s avec KV cache | Tokens/s sans KV cache | Gain du KV cache |",
          "|---|---|---|---|---|---|---|---|"]
    for label, b, s in cfgs:
        src = s or b
        if src is None:
            L.append(f"| {label} | {DASH} | {DASH} | {DASH} | {DASH} | {DASH} | {DASH} | {DASH} |")
            continue
        if s:
            k, nk = s["modes"]["kv_cache"], s["modes"]["no_kv_cache"]
            row = [k["peak_vram_gb"], k["ttft_s"], k["tokens_per_s"], nk["tokens_per_s"], f"× {s['kv_cache_speedup']}"]
        else:
            row = [b["peak_vram_gb"], DASH, DASH, DASH, DASH]
        L.append(f"| {label} | {src['load_time_s']} | {src['vram_after_load_gb']} | " + " | ".join(str(x) for x in row) + " |")
    L.append("")

    first = next((b for _, b, _ in cfgs if b), None)
    if first:
        L += ["## Qualité : QCM de culture cyber", "", "| Configuration | Accuracy |", "|---|---|"]
        ref = first["mcq"]["accuracy"]
        for label, b, _ in cfgs:
            L.append(f"| {label} | {pct(b['mcq']['accuracy'], ref) if b else DASH} |")
        L.append("")
        for ds in first["alerts"]:
            ref = first["alerts"][ds]
            L += [f"## Qualité : {ds}", "",
                  "| Configuration | Catégorie | Sévérité | Technique MITRE | Hallucination | Format invalide |", "|---|---|---|---|---|---|"]
            for label, b, _ in cfgs:
                a = b["alerts"].get(ds) if b else None
                if not a:
                    L.append(f"| {label} | {DASH} | {DASH} | {DASH} | {DASH} | {DASH} |")
                    continue
                L.append(f"| {label} | {pct(a['category_accuracy'], ref['category_accuracy'])} | "
                         f"{pct(a['severity_accuracy'], ref['severity_accuracy'])} | {pct(a['mitre_accuracy'], ref['mitre_accuracy'])} | "
                         f"{pct(a['hallucination_rate'])} | {pct(a['invalid_format_rate'])} |")
            L.append("")

    L += ["## KV cache : mêmes sorties avec et sans ?", "", "| Configuration | Sorties identiques |", "|---|---|"]
    for label, _, s in cfgs:
        e = s["kv_cache_equal_outputs"] if s else None
        L.append(f"| {label} | {DASH if not e else str(e['identical']) + ' / ' + str(e['checked'])} |")
    L += ["", "Le KV cache est une optimisation de calcul : en théorie, il ne change pas le texte généré. De petites différences "
          "numériques en FP16 peuvent parfois faire diverger un texte long.", ""]
    text = "\n".join(L)
    out = args.out_dir / "optimisation_summary.md"
    out.write_text(text, encoding="utf-8")
    print(text)
    print(f"Tableau écrit dans {out}")


if __name__ == "__main__":
    main()
