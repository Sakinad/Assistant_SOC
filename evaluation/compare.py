#!/usr/bin/env python3
"""Compare deux resultats de evaluate.py et ecrit un tableau Markdown.

Deux usages :
  - deux modeles :        python evaluation/compare.py --a qwen2.5-3b_fp16 --b phi3.5-mini_fp16
  - Base vs Fine-tune :   python evaluation/compare.py --a qwen2.5-3b_fp16 --b qwen2.5-3b_qlora_ft
Lit results/benchmark_<tag>.json et results/benchmark_<tag>_predictions.jsonl,
ecrit results/benchmark_comparison_<a>_vs_<b>.md.
"""
import argparse
import json
import math
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(out_dir, tag):
    res = json.load(open(out_dir / f"benchmark_{tag}.json", encoding="utf-8"))
    preds = [json.loads(l) for l in open(out_dir / f"benchmark_{tag}_predictions.jsonl", encoding="utf-8")]
    return res, preds


def pct(x):
    return f"{x * 100:.1f} %"


def pct_ci(x, ci):
    return f"{x * 100:.1f} % [{ci[0] * 100:.0f}-{ci[1] * 100:.0f}]"


def pts(a, b):
    """Difference B - A en points de pourcentage."""
    return f"{(b - a) * 100:+.1f} pt"


def mcnemar_p(b, c):
    """Test exact de McNemar : b et c = exemples reussis par un seul des deux modeles."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def correct(p, metric):
    if p["task"] == "mcq":
        return p["gold"] == p["pred"]
    if metric == "category":
        return p["gold_category"] == p["pred_category"]
    if metric == "severity":
        return p["gold_severity"] == p["pred_severity"]
    return p["pred_mitre"].split(".")[0] in p["gold_mitre"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True, help="tag du resultat A (ex. le modele de base)")
    ap.add_argument("--b", required=True, help="tag du resultat B (ex. le modele fine-tune)")
    ap.add_argument("--out-dir", type=Path, default=HERE.parent / "results")
    args = ap.parse_args()
    ra, pa = load(args.out_dir, args.a)
    rb, pb = load(args.out_dir, args.b)

    if ra["model"] == rb["model"]:           # meme modele : on compare Base et Fine-tune
        la = "Fine-tuné (LoRA)" if ra.get("adapter") else "Base"
        lb = "Fine-tuné (LoRA)" if rb.get("adapter") else "Base"
        title = f"Benchmark {ra['model']} : {la} vs {lb}"
    else:
        la, lb = ra["model"], rb["model"]
        title = f"Benchmark {la} vs {lb}"

    pa_, pb_ = ra.get("precision", "FP16"), rb.get("precision", "FP16")
    L = [f"# {title}", "",
         f"Précision : {pa_}" + (f" (A) / {pb_} (B)" if pa_ != pb_ else "") + f", décodage déterministe, prompt `{ra['prompt_version']}`, GPU {ra['gpu']}. "
         "Les intervalles [min-max] sont des intervalles de confiance à 95 % (Wilson). "
         "La dernière colonne est la différence B - A en points de pourcentage.", ""]

    def table(heading, rows):
        L.extend([f"## {heading}", "", f"| Métrique | A : {la} | B : {lb} | B - A |", "|---|---|---|---|"])
        L.extend(f"| {r[0]} | {r[1]} | {r[2]} | {r[3] if len(r) > 3 else ''} |" for r in rows)
        L.append("")

    m_a, m_b = ra["mcq"], rb["mcq"]
    table("QCM de culture cyber", [
        ("Accuracy", pct_ci(m_a["accuracy"], m_a["accuracy_ci95"]), pct_ci(m_b["accuracy"], m_b["accuracy_ci95"]),
         pts(m_a["accuracy"], m_b["accuracy"])),
        ("Réponses non interprétées", m_a["unparsed"], m_b["unparsed"]),
        ("Latence moyenne (s)", m_a["latency"]["mean_s"], m_b["latency"]["mean_s"])])

    for name in ra["alerts"]:
        if name not in rb["alerts"]:
            continue
        a, b = ra["alerts"][name], rb["alerts"][name]
        table(f"Classification d'alertes : {name} ({a['n']} alertes)", [
            ("Accuracy de la catégorie", pct_ci(a["category_accuracy"], a["category_accuracy_ci95"]),
             pct_ci(b["category_accuracy"], b["category_accuracy_ci95"]), pts(a["category_accuracy"], b["category_accuracy"])),
            ("Macro-F1 de la catégorie", f"{a['category_macro_f1']:.3f}", f"{b['category_macro_f1']:.3f}"),
            ("Accuracy de la sévérité", pct(a["severity_accuracy"]), pct(b["severity_accuracy"]),
             pts(a["severity_accuracy"], b["severity_accuracy"])),
            ("Accuracy de la technique MITRE", pct(a["mitre_accuracy"]), pct(b["mitre_accuracy"]),
             pts(a["mitre_accuracy"], b["mitre_accuracy"])),
            ("Format de sortie invalide", pct(a["invalid_format_rate"]), pct(b["invalid_format_rate"])),
            ("Technique MITRE inexistante", pct(a["invalid_mitre_rate"]), pct(b["invalid_mitre_rate"]),
             pts(a["invalid_mitre_rate"], b["invalid_mitre_rate"])),
            ("Entités inventées dans l'explication", pct(a["unsupported_entity_rate"]), pct(b["unsupported_entity_rate"])),
            ("**Taux d'hallucination (global)**", pct(a["hallucination_rate"]), pct(b["hallucination_rate"]),
             pts(a["hallucination_rate"], b["hallucination_rate"])),
            ("Latence moyenne / p95 (s)", f"{a['latency']['mean_s']} / {a['latency']['p95_s']}",
             f"{b['latency']['mean_s']} / {b['latency']['p95_s']}"),
            ("Tokens/s (requête unique)", a["latency"]["mean_tokens_per_s"], b["latency"]["mean_tokens_per_s"])])

    mem = [("Temps de chargement (s)", ra["load_time_s"], rb["load_time_s"]),
           ("VRAM après chargement (Go)", ra["vram_after_load_gb"], rb["vram_after_load_gb"]),
           ("VRAM pic, requête unique (Go)", ra["peak_vram_gb"], rb["peak_vram_gb"])]
    for key, ta in ra.get("throughput", {}).items():
        tb = rb.get("throughput", {}).get(key)
        if tb:
            size = key.split("_")[1]
            mem += [(f"Débit, batch {size} (tokens/s)", ta["tokens_per_s"], tb["tokens_per_s"]),
                    (f"Débit, batch {size} (alertes/s)", ta["samples_per_s"], tb["samples_per_s"]),
                    (f"VRAM pic, batch {size} (Go)", ta["peak_vram_gb"], tb["peak_vram_gb"])]
    table("Mémoire et débit", mem)

    L.extend(["## Écarts statistiquement significatifs ?", "",
              "Test exact de McNemar sur les exemples réussis par un seul des deux (QCM : bonne lettre ; "
              "alertes : bonne catégorie, bonne sévérité, bonne technique MITRE).", "",
              f"| Jeu de test | Critère | Réussis par A seulement | Réussis par B seulement | p-value |", "|---|---|---|---|---|"])
    datasets = sorted({p["dataset"] for p in pa})
    for ds in datasets:
        metrics = [("réponse", "mcq")] if ds == "qa_cyber" else [("catégorie", "category"), ("sévérité", "severity"),
                                                                 ("technique MITRE", "mitre")]
        for label, metric in metrics:
            da = {p["id"]: correct(p, metric) for p in pa if p["dataset"] == ds}
            db = {p["id"]: correct(p, metric) for p in pb if p["dataset"] == ds}
            ids = [i for i in da if i in db]
            only_a = sum(da[i] and not db[i] for i in ids)
            only_b = sum(db[i] and not da[i] for i in ids)
            L.append(f"| {ds} | {label} | {only_a} | {only_b} | {mcnemar_p(only_a, only_b):.3f} |")
    L.extend(["", "Une p-value supérieure à 0,05 signifie que l'écart observé peut être dû au hasard "
              "(jeux de test de petite taille)."])

    text = "\n".join(L) + "\n"
    out = args.out_dir / f"benchmark_comparison_{args.a}_vs_{args.b}.md"
    out.write_text(text, encoding="utf-8")
    print(text)
    print(f"Tableau écrit dans {out}")


if __name__ == "__main__":
    main()
